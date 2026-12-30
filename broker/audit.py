"""Append-only record of what happened. Secret values are removed before writing."""
import json, time

from .redact import redact
from .vault import Vault


class Audit:
    def __init__(self, vault: Vault):
        self.vault = vault

    def write(self, event: str, client: str | None = None, item: str | None = None,
              dest: str | None = None, **detail):
        text = redact(json.dumps(detail, ensure_ascii=False), self.vault.values())
        with self.vault.db as db:
            db.execute("INSERT INTO audit (ts, client, event, item, dest, detail) VALUES (?,?,?,?,?,?)",
                       (time.time(), client, event, item, dest, text))

    def recent(self, limit: int = 100) -> list[dict]:
        rows = self.vault.db.execute(
            "SELECT ts, client, event, item, dest, detail FROM audit ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(zip(("ts", "client", "event", "item", "dest", "detail"), r)) for r in rows]
