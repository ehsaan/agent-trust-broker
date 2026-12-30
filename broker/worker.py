"""Talks to the browser and PDF worker, which runs as another user."""
import httpx


class WorkerFailed(Exception):
    """The message is shown to the agent, so it must not contain the value."""


class Worker:
    def __init__(self, socket: str, transport=None):
        self.transport = transport or httpx.AsyncHTTPTransport(uds=socket)
        self.http = httpx.AsyncClient(transport=self.transport, base_url="http://worker", timeout=90, trust_env=False)

    async def call(self, path: str, **data) -> dict:
        try:
            r = await self.http.post(f"/{path}", json=data)
            out = r.json()
        except (httpx.HTTPError, ValueError):
            raise WorkerFailed("the browser worker does not answer; the owner should check it") from None
        if r.status_code != 200:
            raise WorkerFailed(str(out.get("error", "the browser worker failed")))
        return out
