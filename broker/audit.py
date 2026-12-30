"""Append-only record of what happened. Secret values are removed before writing."""
import json, time

from .redact import redact
from .vault import Vault

PAGE = 100
FIELDS = ("id", "ts", "client", "event", "item", "dest", "detail")


class Audit:
    def __init__(self, vault: Vault):
        self.vault = vault
        self.often: dict[tuple, list[float]] = {}

    def write(self, event: str, client: str | None = None, item: str | None = None,
              dest: str | None = None, **detail):
        text = redact(json.dumps(detail, ensure_ascii=False), self.vault.values())
        with self.vault.db as db:
            db.execute("INSERT INTO audit (ts, client, event, item, dest, detail) VALUES (?,?,?,?,?,?)",
                       (time.time(), client, event, item, dest, text))

    def some(self, most: int, event: str, client: str | None = None, **detail):
        """For events that agents or strangers can cause without end: record at most this many per hour."""
        now, key = time.time(), (event, client)
        times = self.often[key] = [t for t in self.often.get(key, []) if t > now - 3600]
        if len(times) < most:
            times.append(now)
            self.write(event, client, **detail,
                       **({"note": "more of these in this hour are not recorded"} if len(times) == most else {}))

    def recent(self, limit: int = PAGE, before: int | None = None) -> list[dict]:
        """The newest events, or the newest of those before an event."""
        rows = self.vault.db.execute(
            "SELECT id, ts, client, event, item, dest, detail FROM audit WHERE id < ? ORDER BY id DESC LIMIT ?",
            (2**63 - 1 if before is None else before, limit))
        return [dict(zip(FIELDS, r)) for r in rows]
