"""The worker's private interface. Only the broker's user can open the socket."""
import asyncio, logging, os, socket

from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

from . import pdf
from .sessions import Browser, WorkerError

log = logging.getLogger("trust.worker")


def create(browser: Browser) -> Starlette:
    async def close(session):
        await browser.close(session)
        return {}

    async def health():
        await browser.start()
        return {"ok": True}

    one_at_a_time = asyncio.Lock()   # each PDF job may use a third of the memory

    def job(op):
        async def run(**data):
            async with one_at_a_time:
                return await pdf.run({"op": op, **data})
        return run

    def handler(f):
        async def run(http: Request):
            try:
                return JSONResponse(await f(**await http.json()))
            except WorkerError as e:
                return JSONResponse({"error": str(e)}, 400)
            except Exception as e:
                log.error("failed: %s", type(e).__name__)   # no message: it could hold a value
                return JSONResponse({"error": "internal error in the worker"}, 500)
        return run

    paths = {"open": browser.open, "act": browser.act, "describe": browser.describe, "fill": browser.fill,
             "close": close, "health": health, "pdf/inspect": job("inspect"), "pdf/fill": job("fill"),
             "pdf/preview": job("preview")}
    return Starlette(routes=[Route(f"/{p}", handler(f), methods=["POST"]) for p, f in paths.items()])


async def main():
    import uvicorn
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        raise SystemExit("start this with systemd: systemctl start trust-worker")
    browser = Browser(os.environ["TRUST_BROWSER"])
    server = uvicorn.Server(uvicorn.Config(create(browser), log_level="warning", access_log=False,
                                           timeout_graceful_shutdown=3))

    async def sweep():
        while True:
            await asyncio.sleep(60)
            await browser.sweep()
    sweeper = asyncio.create_task(sweep())
    try:
        await server.serve(sockets=[socket.socket(fileno=3)])
    finally:
        sweeper.cancel()
        await browser.stop()


if __name__ == "__main__":
    logging.basicConfig(level=logging.WARNING, format="%(name)s: %(message)s")
    asyncio.run(main())
