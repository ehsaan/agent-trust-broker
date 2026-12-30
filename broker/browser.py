"""Browser sessions as agents see them: tied to one agent, with private values removed."""
import base64

from .engine import Engine
from .policy import Denied
from .redact import redact

MAX_OPEN = 2          # sessions per agent
MAX_TEXT = 20_000
MAX_FIELDS = 30


class Browser:
    def __init__(self, engine: Engine):
        self.engine = engine
        self.owners: dict[str, str] = {}   # session -> agent, oldest first

    def _clean(self, value):
        if isinstance(value, str):
            return redact(value, self.engine.vault.values())
        if isinstance(value, list):
            return [self._clean(v) for v in value]
        if isinstance(value, dict):
            return {k: self._clean(v) for k, v in value.items()}
        return value

    def _view(self, out: dict) -> dict:
        view = {k: out[k] for k in ("url", "title", "snapshot", "blocked_hosts")}
        # Until a private value was filled in, the site cannot show one. Masking the page then would only
        # tell the agent which of its own guesses are right.
        if out.get("had_secret", False):
            view = self._clean(view)
        if len(view["snapshot"]) > MAX_TEXT:   # after redaction: a cut could split a value
            view["snapshot"] = view["snapshot"][:MAX_TEXT] + "\n(the rest of the page is not shown)"
        return view

    def _check(self, client: str, session: str):
        if self.owners.get(session) != client:
            raise Denied("unknown browser session")

    async def open(self, client: str, url: str) -> dict:
        try:
            hosts = self.engine.policy.site_hosts(client, url)
            self.engine.limit(client)
        except Denied as e:
            self.engine.audit.write("refused", client, action="browser_open", url=str(url)[:300], why=str(e))
            raise
        mine = [s for s, c in self.owners.items() if c == client]
        for old in mine[:max(0, len(mine) - MAX_OPEN + 1)]:
            await self.close(client, old)
        self.engine.audit.write("browser opened", client, url=url)
        out = await self.engine.worker.call("open", url=url, hosts=hosts)
        self.owners[out["session"]] = client
        return {"session": out["session"], **self._view(out)}

    async def act(self, client: str, session: str, op: str, ref: str | None = None, text: str | None = None) -> dict:
        self._check(client, session)
        if text is not None and len(text) > 5000:
            raise Denied("the text is too long")
        out = await self.engine.worker.call("act", id=session, op=op, ref=ref, text=text)
        if out["had_secret"] and op != "snapshot":
            self.engine.audit.write(f"browser {op}", client, element=out["did"], now_at=out["url"],
                                    **({"text": text} if op == "type" else {}))
        return self._view(out)

    async def describe(self, client: str, session: str, fields: dict[str, str]) -> dict:
        self._check(client, session)
        if not 1 <= len(fields) <= MAX_FIELDS:
            raise Denied(f"name 1 to {MAX_FIELDS} fields")
        page = await self.engine.worker.call("describe", id=session, refs=list(fields))
        if not page.pop("had_secret"):
            return page   # nothing to hide yet, and cleaning would change the size, which the agent can notice
        # The fingerprint covers the original text; what is shown and logged is cleaned.
        return {**page, "page": self._clean(page["page"]), "others": self._clean(page["others"])}

    async def close(self, client: str, session: str) -> dict:
        self._check(client, session)
        del self.owners[session]
        await self.engine.worker.call("close", session=session)
        return {"closed": True}

    async def inspect_pdf(self, data: bytes) -> dict:
        return await self.engine.worker.call("pdf/inspect", pdf=base64.b64encode(data).decode())
