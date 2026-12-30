"""The only way out for a browser session: HTTPS to the hosts it was opened for.

Redirects, web sockets and background requests all pass through here, so the browser's own
rules do not have to be trusted.
"""
import asyncio, re

from broker.actions.api import CallFailed, public_address

CONNECT = re.compile(rb"CONNECT ([A-Za-z0-9.-]{1,253}):(\d{1,5}) HTTP/1\.[01]\r\n")


async def dial(host: str):
    # Connect to the address that was checked, so a second DNS answer cannot redirect us.
    return await asyncio.open_connection(await public_address(host), 443)


async def _pipe(reader, writer):
    try:
        while data := await reader.read(65536):
            writer.write(data)
            await writer.drain()
    finally:
        writer.close()


class Proxy:
    def __init__(self, hosts: set[str], dial=dial):
        self.hosts, self.dial = hosts, dial
        self.blocked: set[str] = set()
        self.tasks: set[asyncio.Task] = set()

    async def start(self) -> str:
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0, limit=16384)
        return f"http://127.0.0.1:{self.server.sockets[0].getsockname()[1]}"

    def stop(self):
        self.server.close()
        for task in self.tasks:
            task.cancel()

    def _block(self, host: str):
        if len(self.blocked) < 30:
            self.blocked.add(host)

    async def _handle(self, reader, writer):
        task = asyncio.current_task()
        self.tasks.add(task)
        out = None
        try:
            async with asyncio.timeout(20):
                head = await reader.readuntil(b"\r\n\r\n")
                m = CONNECT.match(head)
                host = m[1].decode().lower() if m else ""
                if not m or int(m[2]) != 443 or host not in self.hosts:
                    if host:
                        self._block(host)
                    writer.write(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    await writer.drain()
                    return
                remote, out = await self.dial(host)
                writer.write(b"HTTP/1.1 200 OK\r\n\r\n")
            await asyncio.gather(_pipe(reader, out), _pipe(remote, writer))
        except (OSError, CallFailed, TimeoutError, asyncio.IncompleteReadError, asyncio.LimitOverrunError):
            pass
        finally:
            self.tasks.discard(task)
            writer.close()
            if out:
                out.close()
