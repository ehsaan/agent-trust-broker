"""The request flow: rules, then the local model, then the owner, then the action.

Requests live in memory only. A restart drops them, so nothing is ever approved by accident
and results are never written to disk.
"""
import asyncio, base64, hashlib, json, logging, secrets, time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .actions import api, derive, document, form
from .assessor import Assessor, Verdict
from .audit import Audit
from .policy import Decision, Denied, Policy, PolicyError
from .redact import redact
from .uploads import Uploads
from .vault import Vault
from .web import WebAccess
from .worker import Worker, WorkerFailed

log = logging.getLogger("trust.engine")
MAX_OPEN = 10            # unfinished requests per client
MAX_BODY = 8000
KEEP_SECONDS = 30 * 60   # how long a finished result can be collected
KEEP_DOCUMENTS = 2 * 3600   # how long the owner can download a filled document
MAX_DOCUMENTS = 10       # per client
MAX_REFUSED = 20         # refusals per client and hour that are recorded


def next_step(tier: str, always_approve: bool, granted: bool, verdict: str) -> str:
    """The whole decision, in one place. The model can only make the outcome stricter."""
    if verdict == "deny":
        return "deny"
    if verdict != "allow" or always_approve:
        return "ask"
    if tier == "low" or (tier == "medium" and granted):
        return "run"
    return "ask"


@dataclass
class Request:
    client: str
    action: str
    items: list[str]
    params: dict
    reason: str
    decision: Decision
    context: dict = field(default_factory=dict, repr=False)   # for the action itself; not shown
    id: str = field(default_factory=lambda: secrets.token_urlsafe(12))
    created: float = field(default_factory=time.time)
    status: str = "assessing"
    verdict: Verdict | None = None
    result: dict | None = None
    expires: float = 0
    finished: float = 0
    done: asyncio.Event = field(default_factory=asyncio.Event)

    @property
    def item(self) -> str:
        return ", ".join(self.items)

    def details(self) -> dict:
        """Exactly what the owner sees and approves."""
        return {"id": self.id, "client": self.client, "action": self.action, "item": self.item,
                "tier": self.decision.tier, "dest": self.decision.dest, "params": self.params,
                "reason": self.reason}

    def hash(self) -> bytes:
        return hashlib.sha256(json.dumps(self.details(), sort_keys=True).encode()).digest()


class Engine:
    def __init__(self, vault: Vault, policy: Policy, assessor: Assessor, audit: Audit,
                 approval_minutes: float = 10, notify=None, worker: Worker | None = None,
                 web: WebAccess | None = None):
        self.vault, self.policy, self.assessor, self.audit = vault, policy, assessor, audit
        self.approval_seconds = approval_minutes * 60
        self.notify = notify or (lambda: None)
        self.worker, self.web = worker, web
        self.requests: dict[str, Request] = {}
        self.uploads = Uploads()               # blank forms
        self.documents: dict[str, dict] = {}   # filled documents, for the owner only
        self.recent: dict[str, deque] = defaultdict(deque)
        self.tasks: set[asyncio.Task] = set()
        for name, rules in vault.rules().items():
            if name in policy.items:   # now in the policy file: do not bring the old rules back if it is removed there
                vault.forget_rules(name)
                audit.write("added item replaced by the policy file", item=name)
                continue
            try:
                policy.add(name, rules["item"], rules["clients"])
            except PolicyError as e:   # its value stays, and can be deleted on the approval site
                log.warning("added item %s is not usable: %s", name, e)

    # For agents
    def list_items(self, client: str) -> list[dict]:
        stored = self.vault.names()
        actions = self.policy.client(client).actions
        out = []
        for i in self.policy.visible(client):
            entry = {"name": i.name, "description": i.description, "tier": i.tier, "stored": i.name in stored}
            if "derive" in actions and i.derive:
                entry["derive"] = {f: o["values"] or [] for f, o in i.derive.items()}
            if "api_call" in actions and i.api:
                entry["api"] = [{"host": r.host, "methods": list(r.methods), "path": r.path} for r in i.api]
            if "fill_form" in actions and i.forms:
                entry["forms"] = [{"host": r.host, "path": r.path, "fields": list(r.fields) or "any"} for r in i.forms]
            if "fill_document" in actions and i.documents:
                entry["documents"] = True
            out.append(entry)
        return out

    def submit(self, client: str, action: str, item: str | list[str], params: dict, reason: str,
               context: dict | None = None) -> Request:
        self.sweep()
        items = [item] if isinstance(item, str) else sorted(set(item))
        try:
            if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 500:
                raise Denied("give a reason of 10 to 500 characters")
            if len(json.dumps(params)) > MAX_BODY:
                raise Denied("the request is too large")
            decision = self.policy.evaluate_all(client, action, items, params)
            self.limit(client)
            if missing := set(items) - self.vault.names():
                raise Denied(f"no value is stored yet for {', '.join(sorted(missing))}; ask the owner to add it")
        except Denied as e:
            # The item name is the agent's text here, so it goes in the cleaned-up detail.
            self.refused(client, action=action, asked_for=", ".join(map(str, items))[:200], why=str(e))
            raise
        # Copy the parameters: what is approved must be what runs.
        r = Request(client, action, items, json.loads(json.dumps(params)), reason.strip(), decision, context or {})
        self.requests[r.id] = r
        self._spawn(self._process(r))
        return r

    async def outcome(self, client: str, id: str, wait: float = 0) -> dict:
        self.sweep()
        r = self.requests.get(id)
        if r is None or r.client != client:
            raise Denied("unknown or expired request")
        try:
            await asyncio.wait_for(r.done.wait(), wait)
        except TimeoutError:
            pass
        self.sweep()
        out = {"request_id": r.id, "status": r.status}
        if r.status == "waiting_for_owner":
            out["note"] = "The owner must approve this on their phone. Tell them, then call get_result."
        elif r.status == "assessing":
            out["note"] = "Under review. Call get_result."
        elif r.result:
            out |= r.result
        return out

    # For the owner
    def waiting(self) -> list[Request]:
        self.sweep()
        return [r for r in self.requests.values() if r.status == "waiting_for_owner"]

    def can_remember(self, r: Request) -> bool:
        """Grants are stored and shown as text, so an address that holds a stored value cannot be one."""
        d = r.decision
        return bool(d.tier == "medium" and not d.always_approve and d.grant and len(d.grant) <= 500
                    and redact(d.grant, self.vault.values()) == d.grant)

    def approve(self, id: str, expected_hash: bytes, remember: bool, by: str = ""):
        """Called only after a passkey signed this request. Works once."""
        r = next((r for r in self.waiting() if r.id == id), None)
        if r is None or r.hash() != expected_hash:
            raise Denied("this request is no longer waiting")
        r.status = "running"
        remember = remember and self.can_remember(r)
        if remember:
            self.vault.grant(r.client, r.item, r.decision.grant)
        self._log(r, "approved", remember=remember, passkey=by)
        self._spawn(self._run(r))

    async def preview(self, id: str, page: int | None) -> dict:
        """A page of the form in a waiting request, from the same bytes that will be filled in. No private value is used."""
        r = next((r for r in self.waiting() if r.id == id and "pdf" in r.context), None)
        if r is None:
            raise Denied("this request is no longer waiting")
        out = await self.worker.call("pdf/preview", pdf=base64.b64encode(r.context["pdf"]).decode(), page=page,
                                     values=r.context["text"], secret=list(r.context["fields"]))
        png, fields = base64.b64decode(out.pop("png")), r.context["fields"]
        r.context["drawn"] = {**dict(list(r.context.get("drawn", {}).items())[-4:]), out["page"]: png}
        out["marks"] = [{**m, "item": fields[m["field"]]} for m in out["marks"]]
        return {**out, "unseen": [f for f in fields if f not in out["seen"]]}

    def add_item(self, name: str, item: dict, clients: list[str], value: str):
        self.policy.add(name, item, clients)
        self.vault.set(name, value)
        self.vault.set_rules(name, {"item": item, "clients": clients})

    def delete_item(self, name: str):
        """Deletes the value and, if the item was added on the approval site, the item itself."""
        for r in self.requests.values():   # they were made under the old rules
            if name in r.items and r.status in ("assessing", "waiting_for_owner"):
                self._log(r, "cancelled: the value was deleted")
                self._finish(r, "denied", {"note": "The owner deleted this item."})
        self.vault.delete(name)
        self.policy.remove_added(name)

    def deny(self, id: str):
        r = next((r for r in self.waiting() if r.id == id), None)
        if r is None:
            raise Denied("this request is no longer waiting")
        self._log(r, "denied by owner")
        self._finish(r, "denied", {"note": "The owner denied this request. Do not retry it."})

    # Internals
    def _spawn(self, coroutine):
        task = asyncio.create_task(coroutine)
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    def _log(self, r: Request, event: str, **detail):
        self.audit.write(event, r.client, r.item, r.decision.dest, request=r.id, **detail)

    def refused(self, client: str, **detail):
        self.audit.some(MAX_REFUSED, "refused", client, **detail)

    def limit(self, client: str):
        times, now = self.recent[client], time.time()
        while times and times[0] < now - 3600:
            times.popleft()
        if len(times) >= self.policy.client(client).rate_per_hour:
            raise Denied("too many requests this hour")
        if sum(r.client == client and not r.finished for r in self.requests.values()) >= MAX_OPEN:
            raise Denied("too many unfinished requests")
        times.append(now)

    def _finish(self, r: Request, status: str, result: dict):
        r.status, r.result, r.finished = status, result, time.time()
        r.done.set()

    def sweep(self):
        now = time.time()
        web_client = self.policy.web_client if not (self.web and self.web.on) else None
        for r in list(self.requests.values()):
            if r.status == "waiting_for_owner" and r.client == web_client:
                self._log(r, "cancelled: web access is off")
                self._finish(r, "denied", {"note": "Web access was turned off."})
            elif r.status == "waiting_for_owner" and now > r.expires:
                self._log(r, "expired")
                self._finish(r, "expired", {"note": "The owner did not respond in time."})
            elif r.finished and now > r.finished + KEEP_SECONDS:
                del self.requests[r.id]
        self.documents = {k: d for k, d in self.documents.items() if d["until"] > now}

    def _keep(self, r: Request, name: str, data: bytes):
        mine = [k for k, d in self.documents.items() if d["client"] == r.client]
        for k in mine[:max(0, len(mine) - MAX_DOCUMENTS + 1)]:   # the oldest make room
            del self.documents[k]
        self.documents[r.id] = {"name": name, "client": r.client, "items": r.item, "data": data,
                                "until": time.time() + KEEP_DOCUMENTS}
        self.notify()

    async def _process(self, r: Request):
        try:
            description = "; ".join(self.policy.items[i].description for i in r.items)
            r.verdict = v = await self.assessor.assess(
                {"client": r.client, "item": r.item, "item_description": description,
                 "tier": r.decision.tier, "action": r.action, "permitted_destination": r.decision.dest},
                {"parameters": r.params, "reason": r.reason})
            if r.finished:   # cancelled meanwhile
                return
            step = next_step(r.decision.tier, r.decision.always_approve,
                             bool(r.decision.grant) and self.vault.granted(r.client, r.item, r.decision.grant), v.verdict)
            self._log(r, "reviewed", verdict=v.verdict, risk=v.risk, reasons=v.reasons, next=step,
                      params=r.params, reason=r.reason)
            if step == "deny":
                self._finish(r, "denied", {"note": "The local review denied this request."})
            elif step == "ask":
                r.expires = time.time() + self.approval_seconds
                r.status = "waiting_for_owner"
                self.notify()
            else:
                r.status = "running"
                await self._run(r)
        except Exception as e:
            log.error("request failed: %s", type(e).__name__)  # no message: it could hold a value
            self._finish(r, "failed", {"note": "Internal error in the broker."})

    async def _run(self, r: Request):
        try:
            values = {i: self.vault.get(i) for i in r.items}
            if None in values.values():
                raise derive.CannotDerive("the value was removed")
            value = values[r.items[0]]
            if r.action == "derive":
                result = derive.run(value, r.params["function"], r.params["argument"])
            elif r.action == "fill_form":
                result = await form.run(self.worker, r.context, values)
            elif r.action == "fill_document":
                name, data = await document.run(self.worker, r.context, values)
                self._keep(r, name, data)
                result = {"note": "The document is ready. Only the owner can download it, on the approval site, "
                                  "within 2 hours. Tell them."}
            else:
                result = await api.run(value, r.decision.rule, r.params, self.vault.values())
            self._log(r, "completed", status=result.get("status"))
            self._finish(r, "completed", {"result": result})
        except (derive.CannotDerive, api.CallFailed, WorkerFailed) as e:
            self._log(r, "failed", why=str(e))
            self._finish(r, "failed", {"note": str(e)})
        except Exception as e:
            log.error("action failed: %s", type(e).__name__)
            self._finish(r, "failed", {"note": "Internal error in the broker."})
