"""PDF forms to be filled in, sent by agents or by the owner. Kept in memory for a limited time."""
import hashlib, secrets, time

from .policy import Denied

MAX_BYTES = 10 * 2**20
KEEP_SECONDS = 60 * 60
MAX_PER_CLIENT = 5
OWNER = None                  # the owner's forms: any agent that may fill in documents can use them
OWNER_KEEP_SECONDS = 24 * 3600
MAX_OWNER = 10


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

    def take(self, ticket: str, only: str | None = None) -> dict | None:
        """Use an upload address, which works once. only: it must belong to this client."""
        self._sweep()
        if only is not None and self.tickets.get(ticket, {}).get("client") != only:
            return None
        return self.tickets.pop(ticket, None)

    def add(self, ticket: dict, data: bytes) -> str:
        return self._store(ticket["client"], ticket["name"], data, MAX_PER_CLIENT, KEEP_SECONDS)

    def add_owned(self, name: str, data: bytes, fields: list[dict]) -> str:
        return self._store(OWNER, name, data, MAX_OWNER, OWNER_KEEP_SECONDS, fields)

    def _store(self, client: str | None, name: str, data: bytes, limit: int, keep: int, fields=()) -> str:
        self._sweep()
        mine = [k for k, d in self.documents.items() if d["client"] == client]
        for k in mine[:max(0, len(mine) - limit + 1)]:   # the oldest make room
            del self.documents[k]
        id = secrets.token_urlsafe(12)
        self.documents[id] = {"client": client, "name": name, "data": data, "fields": list(fields),
                              "sha256": hashlib.sha256(data).hexdigest(), "until": time.time() + keep}
        return id

    def owned(self) -> dict[str, dict]:
        self._sweep()
        return {k: d for k, d in self.documents.items() if d["client"] is OWNER}

    def remove_owned(self, id: str) -> bool:
        return id in self.owned() and bool(self.documents.pop(id))

    def get(self, client: str, id: str) -> dict:
        self._sweep()
        d = self.documents.get(id)
        if d is None or d["client"] not in (client, OWNER):
            raise Denied("unknown or expired document; upload it again")
        return d
