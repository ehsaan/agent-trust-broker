"""The request flow: rules, then the local model, then the owner, then the action.

Requests live in memory only. A restart drops them, so nothing is ever approved by accident
and results are never written to disk.
"""
import asyncio, hashlib, json, logging, secrets, time
from collections import defaultdict, deque
from dataclasses import dataclass, field

from .actions import api, derive
from .assessor import Assessor, Verdict
from .audit import Audit
from .policy import Decision, Denied, Policy
from .vault import Vault

log = logging.getLogger("trust.engine")
MAX_OPEN = 10            # unfinished requests per client
MAX_BODY = 8000
KEEP_SECONDS = 30 * 60   # how long a finished result can be collected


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
    item: str
    params: dict
    reason: str
    decision: Decision
    id: str = field(default_factory=lambda: secrets.token_urlsafe(12))
    created: float = field(default_factory=time.time)
    status: str = "assessing"
    verdict: Verdict | None = None
    result: dict | None = None
    expires: float = 0
    finished: float = 0
    done: asyncio.Event = field(default_factory=asyncio.Event)

    def details(self) -> dict:
        """Exactly what the owner sees and approves."""
        return {"id": self.id, "client": self.client, "action": self.action, "item": self.item,
                "tier": self.decision.tier, "dest": self.decision.dest, "params": self.params,
                "reason": self.reason}

    def hash(self) -> bytes:
        return hashlib.sha256(json.dumps(self.details(), sort_keys=True).encode()).digest()


class Engine:
    def __init__(self, vault: Vault, policy: Policy, assessor: Assessor, audit: Audit,
                 approval_minutes: float = 10, notify=None):
        self.vault, self.policy, self.assessor, self.audit = vault, policy, assessor, audit
        self.approval_seconds = approval_minutes * 60
        self.notify = notify or (lambda: None)
        self.requests: dict[str, Request] = {}
        self.recent: dict[str, deque] = defaultdict(deque)
        self.tasks: set[asyncio.Task] = set()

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
            out.append(entry)
        return out

    def submit(self, client: str, action: str, item: str, params: dict, reason: str) -> Request:
        self.sweep()
        try:
            if not isinstance(reason, str) or not 10 <= len(reason.strip()) <= 500:
                raise Denied("give a reason of 10 to 500 characters")
            if len(json.dumps(params)) > MAX_BODY:
                raise Denied("the request is too large")
            decision = self.policy.evaluate(client, action, item, params)
            self._limit(client)
            if item not in self.vault.names():
                raise Denied("no value is stored for this item yet; ask the owner to add it")
        except Denied as e:
            # The item name is the agent's text here, so it goes in the cleaned-up detail.
            self.audit.write("refused", client, action=action, asked_for=str(item)[:64], why=str(e))
            raise
        # Copy the parameters: what is approved must be what runs.
        r = Request(client, action, item, json.loads(json.dumps(params)), reason.strip(), decision)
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

    def approve(self, id: str, expected_hash: bytes, remember: bool):
        """Called only after a passkey signed this request. Works once."""
        r = next((r for r in self.waiting() if r.id == id), None)
        if r is None or r.hash() != expected_hash:
            raise Denied("this request is no longer waiting")
        r.status = "running"
        remember = remember and r.decision.tier == "medium" and not r.decision.always_approve
        if remember:
            self.vault.grant(r.client, r.item, r.decision.dest)
        self._log(r, "approved", remember=remember)
        self._spawn(self._run(r))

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

    def _limit(self, client: str):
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
        for r in list(self.requests.values()):
            if r.status == "waiting_for_owner" and now > r.expires:
                self._log(r, "expired")
                self._finish(r, "expired", {"note": "The owner did not respond in time."})
            elif r.finished and now > r.finished + KEEP_SECONDS:
                del self.requests[r.id]

    async def _process(self, r: Request):
        try:
            item = self.policy.items[r.item]
            r.verdict = v = await self.assessor.assess(
                {"client": r.client, "item": r.item, "item_description": item.description,
                 "tier": r.decision.tier, "action": r.action, "permitted_destination": r.decision.dest},
                {"parameters": r.params, "reason": r.reason})
            step = next_step(r.decision.tier, r.decision.always_approve,
                             self.vault.granted(r.client, r.item, r.decision.dest), v.verdict)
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
            value = self.vault.get(r.item)
            if value is None:
                raise derive.CannotDerive("the value was removed")
            if r.action == "derive":
                result = derive.run(value, r.params["function"], r.params["argument"])
            else:
                result = await api.run(value, r.decision.rule, r.params, self.vault.values())
            self._log(r, "completed", status=result.get("status"))
            self._finish(r, "completed", {"result": result})
        except (derive.CannotDerive, api.CallFailed) as e:
            self._log(r, "failed", why=str(e))
            self._finish(r, "failed", {"note": str(e)})
        except Exception as e:
            log.error("action failed: %s", type(e).__name__)
            self._finish(r, "failed", {"note": "Internal error in the broker."})
