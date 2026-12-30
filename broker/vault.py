"""SQLite storage. Secret values are encrypted with AES-256-GCM."""
import hashlib, json, os, secrets, sqlite3, time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

SCHEMA = """
CREATE TABLE IF NOT EXISTS sealed (name TEXT PRIMARY KEY, nonce BLOB NOT NULL, data BLOB NOT NULL, updated REAL NOT NULL);
CREATE TABLE IF NOT EXISTS clients (name TEXT PRIMARY KEY, token_hash TEXT UNIQUE NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS passkeys (id BLOB PRIMARY KEY, public_key BLOB NOT NULL, sign_count INTEGER NOT NULL, label TEXT NOT NULL, created REAL NOT NULL);
CREATE TABLE IF NOT EXISTS enroll (code_hash TEXT PRIMARY KEY, expires REAL NOT NULL);
CREATE TABLE IF NOT EXISTS grants (client TEXT, item TEXT, dest TEXT, created REAL NOT NULL, PRIMARY KEY (client, item, dest));
CREATE TABLE IF NOT EXISTS push (endpoint TEXT PRIMARY KEY, data TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, ts REAL NOT NULL, client TEXT, event TEXT NOT NULL, item TEXT, dest TEXT, detail TEXT);
"""


GRANT_SECONDS = 30 * 24 * 3600   # how long "Remember" lasts


class WrongKey(Exception):
    pass


def digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def check_copy(data: bytes, key: bytes) -> tuple[list[str], list[str]]:
    """Open a backup in memory. Returns the names of the items that can be decrypted, and of those that cannot."""
    db, aes, good, bad = sqlite3.connect(":memory:"), AESGCM(key), [], []
    db.deserialize(data)
    for name, nonce, sealed in db.execute("SELECT name, nonce, data FROM sealed ORDER BY name").fetchall():
        try:
            aes.decrypt(nonce, sealed, name.encode())
            good.append(name)
        except InvalidTag:
            bad.append(name)
    if "_check" not in good:
        raise WrongKey("this recovery key does not open this backup")
    return [n[5:] for n in good if n.startswith("item:")], [n.removeprefix("item:") for n in bad]


class Vault:
    """Names starting with '_' are internal; 'item:NAME' entries are the user's secrets, and 'rules:NAME' entries
    say what may be done with an item that was added on the approval site."""

    def __init__(self, path: Path, key: bytes, readonly: bool = False):
        self._aes = AESGCM(key)
        if readonly:
            self.db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        else:
            self.db = sqlite3.connect(path)
            os.chmod(path, 0o600)
            self.db.executescript("PRAGMA secure_delete=ON;" + SCHEMA)
        self.db.execute("PRAGMA busy_timeout=5000")
        try:
            known = self._open("_check")
        except InvalidTag:
            raise WrongKey("this master key does not open this vault") from None
        if known is None and not readonly:
            self._seal("_check", b"ok")

    def _seal(self, name: str, data: bytes):
        nonce = os.urandom(12)
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO sealed VALUES (?,?,?,?)",
                            (name, nonce, self._aes.encrypt(nonce, data, name.encode()), time.time()))

    def _open(self, name: str) -> bytes | None:
        row = self.db.execute("SELECT nonce, data FROM sealed WHERE name=?", (name,)).fetchone()
        return self._aes.decrypt(row[0], row[1], name.encode()) if row else None

    # Secrets
    def set(self, item: str, value: str):
        self._forget(item)
        self._seal(f"item:{item}", value.encode())

    def _forget(self, item: str):
        """What the owner chose to remember was about the old value."""
        with self.db:
            self.db.execute("DELETE FROM grants WHERE item=?", (item,))

    def get(self, item: str) -> str | None:
        data = self._open(f"item:{item}")
        return None if data is None else data.decode()

    def delete(self, item: str):
        self._forget(item)
        with self.db:
            self.db.execute("DELETE FROM sealed WHERE name IN (?,?)", (f"item:{item}", f"rules:{item}"))

    def names(self) -> set[str]:
        return {r[0][5:] for r in self.db.execute("SELECT name FROM sealed WHERE name LIKE 'item:%'")}

    def values(self) -> dict[str, str]:
        return {n: self.get(n) for n in self.names()}

    # Items added on the approval site
    def set_rules(self, item: str, rules: dict):
        self._seal(f"rules:{item}", json.dumps(rules).encode())

    def rules(self) -> dict[str, dict]:
        names = [r[0] for r in self.db.execute("SELECT name FROM sealed WHERE name LIKE 'rules:%' ORDER BY name")]
        return {n[6:]: json.loads(self._open(n)) for n in names}

    def forget_rules(self, item: str):
        with self.db:
            self.db.execute("DELETE FROM sealed WHERE name=?", (f"rules:{item}",))

    def internal(self, name: str, make) -> bytes:
        """An internal secret (such as the push signing key), created on first use."""
        data = self._open(f"_{name}")
        if data is None:
            data = make()
            self._seal(f"_{name}", data)
        return data

    # Agents
    def add_client(self, name: str) -> str:
        """Create a client, or replace its token. Only a hash is stored."""
        token = "tb_" + secrets.token_urlsafe(32)
        with self.db:
            self.db.execute("DELETE FROM grants WHERE client=?", (name,))
            self.db.execute("INSERT OR REPLACE INTO clients VALUES (?,?,?)", (name, digest(token), time.time()))
        return token

    def client_for(self, token: str) -> str | None:
        row = self.db.execute("SELECT name FROM clients WHERE token_hash=?", (digest(token),)).fetchone()
        return row[0] if row else None

    def remove_client(self, name: str) -> bool:
        with self.db:
            self.db.execute("DELETE FROM grants WHERE client=?", (name,))
            return self.db.execute("DELETE FROM clients WHERE name=?", (name,)).rowcount > 0

    def clients(self) -> list[str]:
        return [r[0] for r in self.db.execute("SELECT name FROM clients ORDER BY name")]

    # Passkeys
    def new_enroll_code(self, minutes: int = 60) -> str:
        code = secrets.token_hex(10)
        with self.db:
            self.db.execute("DELETE FROM enroll")
            self.db.execute("INSERT INTO enroll VALUES (?,?)", (digest(code), time.time() + minutes * 60))
        return code

    def enroll_code_valid(self, code: str) -> bool:
        return self.db.execute("SELECT 1 FROM enroll WHERE code_hash=? AND expires>?",
                               (digest(code), time.time())).fetchone() is not None

    def use_enroll_code(self, code: str) -> bool:
        with self.db:
            return self.db.execute("DELETE FROM enroll WHERE code_hash=? AND expires>?",
                                   (digest(code), time.time())).rowcount == 1

    def add_passkey(self, id: bytes, public_key: bytes, sign_count: int, label: str):
        with self.db:
            self.db.execute("INSERT INTO passkeys VALUES (?,?,?,?,?)", (id, public_key, sign_count, label, time.time()))

    def passkey(self, id: bytes):
        return self.db.execute("SELECT public_key, sign_count FROM passkeys WHERE id=?", (id,)).fetchone()

    def passkey_label(self, id: bytes) -> str:
        row = self.db.execute("SELECT label FROM passkeys WHERE id=?", (id,)).fetchone()
        return f"{row[0]} ({id.hex()[:12]})" if row else "removed"

    def passkey_ids(self) -> list[bytes]:
        return [r[0] for r in self.db.execute("SELECT id FROM passkeys")]

    def passkeys(self) -> list[tuple[str, str]]:
        return [(r[0].hex()[:12], r[1]) for r in self.db.execute("SELECT id, label FROM passkeys")]

    def remove_passkey(self, prefix: str) -> int:
        ids = [i for i in self.passkey_ids() if len(prefix) >= 12 and i.hex().startswith(prefix)]
        with self.db:
            for i in ids:
                self.db.execute("DELETE FROM passkeys WHERE id=?", (i,))
        return len(ids)

    def used_passkey(self, id: bytes, sign_count: int):
        with self.db:
            self.db.execute("UPDATE passkeys SET sign_count=? WHERE id=?", (sign_count, id))

    # Destinations approved for medium-tier secrets
    def grant(self, client: str, item: str, dest: str):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO grants VALUES (?,?,?,?)", (client, item, dest, time.time()))

    def granted(self, client: str, item: str, dest: str) -> bool:
        return self.db.execute("SELECT 1 FROM grants WHERE client=? AND item=? AND dest=? AND created>?",
                               (client, item, dest, time.time() - GRANT_SECONDS)).fetchone() is not None

    def grants(self) -> list[dict]:
        return [dict(zip(("client", "item", "dest", "until"), r)) for r in self.db.execute(
            "SELECT client, item, dest, created+? FROM grants WHERE created>? ORDER BY created DESC",
            (GRANT_SECONDS, time.time() - GRANT_SECONDS))]

    def revoke(self, client: str, item: str, dest: str):
        with self.db:
            self.db.execute("DELETE FROM grants WHERE client=? AND item=? AND dest=?", (client, item, dest))

    # Push subscriptions
    def add_push(self, endpoint: str, data: str):
        with self.db:
            self.db.execute("INSERT OR REPLACE INTO push VALUES (?,?)", (endpoint, data))

    def pushes(self) -> list[tuple[str, str]]:
        return self.db.execute("SELECT endpoint, data FROM push").fetchall()

    def remove_push(self, endpoint: str):
        with self.db:
            self.db.execute("DELETE FROM push WHERE endpoint=?", (endpoint,))
