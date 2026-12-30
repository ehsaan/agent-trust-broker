"""Documents that agents send to be filled in. Kept in memory for a short time."""
import hashlib, secrets, time

from .policy import Denied

MAX_BYTES = 10 * 2**20
KEEP_SECONDS = 60 * 60
MAX_PER_CLIENT = 5


class Uploads:
    def __init__(self):
        self.tickets: dict[str, dict] = {}     # one-time upload addresses
        self.documents: dict[str, dict] = {}

    def _sweep(self):
        now = time.time()
        self.tickets = {k: v for k, v in self.tickets.items() if v["until"] > now}
        self.documents = {k: v for k, v in self.documents.items() if v["until"] > now}

    def ticket(self, client: str, name: str) -> str:
        self._sweep()
        if sum(t["client"] == client for t in self.tickets.values()) >= MAX_PER_CLIENT:
            raise Denied("too many open upload addresses; use one of them, or wait 10 minutes")
        id = secrets.token_urlsafe(24)
        self.tickets[id] = {"client": client, "name": name, "until": time.time() + 600}
        return id

    def take(self, ticket: str) -> dict | None:
        self._sweep()
        return self.tickets.pop(ticket, None)

    def add(self, ticket: dict, data: bytes) -> str:
        mine = [k for k, d in self.documents.items() if d["client"] == ticket["client"]]
        for k in mine[:max(0, len(mine) - MAX_PER_CLIENT + 1)]:
            del self.documents[k]
        id = secrets.token_urlsafe(12)
        self.documents[id] = {"client": ticket["client"], "name": ticket["name"], "data": data,
                              "sha256": hashlib.sha256(data).hexdigest(), "until": time.time() + KEEP_SECONDS}
        return id

    def get(self, client: str, id: str) -> dict:
        self._sweep()
        d = self.documents.get(id)
        if d is None or d["client"] != client:
            raise Denied("unknown or expired document; upload it again")
        return d
