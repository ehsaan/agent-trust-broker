"""Web Push notifications. They say only that something is waiting."""
import asyncio, base64, json, logging
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import ec
from py_vapid import Vapid02
from pywebpush import WebPushException, webpush

from .actions.api import CallFailed, public_address
from .config import Config
from .vault import Vault

log = logging.getLogger("trust.push")


def _new_key() -> bytes:
    return ec.generate_private_key(ec.SECP256R1()).private_bytes(
        s.Encoding.PEM, s.PrivateFormat.PKCS8, s.NoEncryption())


class Push:
    def __init__(self, config: Config, vault: Vault):
        self.vault, self.config = vault, config
        self.key = Vapid02.from_pem(vault.internal("push_key", _new_key))
        point = self.key.public_key.public_bytes(s.Encoding.X962, s.PublicFormat.UncompressedPoint)
        self.public_key = base64.urlsafe_b64encode(point).decode().rstrip("=")
        self.tasks: set[asyncio.Task] = set()

    async def subscribe(self, data):
        if not isinstance(data, dict) or not isinstance(data.get("endpoint"), str):
            raise ValueError("invalid subscription")
        u = urlsplit(data["endpoint"])
        if u.scheme != "https" or not u.hostname or u.port not in (None, 443) or "@" in u.netloc:
            raise ValueError("invalid subscription")
        try:
            await public_address(u.hostname)
        except CallFailed:
            raise ValueError("invalid subscription") from None
        self.vault.add_push(data["endpoint"], json.dumps(data))

    def notify(self):
        for endpoint, data in self.vault.pushes():
            task = asyncio.create_task(asyncio.to_thread(self._send, data))
            self.tasks.add(task)
            task.add_done_callback(lambda t, e=endpoint: self._sent(t, e))

    def _send(self, data: str) -> bool:
        """Return False if the subscription no longer exists."""
        try:
            webpush(json.loads(data), "waiting", vapid_private_key=self.key, ttl=600, timeout=15,
                    vapid_claims={"sub": f"https://{self.config.approve_domain}"}, headers={"Urgency": "high"})
        except WebPushException as e:
            log.warning("push failed: %s", e.response.status_code if e.response is not None else "no response")
            return not (e.response is not None and e.response.status_code in (404, 410))
        return True

    def _sent(self, task: asyncio.Task, endpoint: str):
        self.tasks.discard(task)
        if task.cancelled():
            return
        if task.exception():
            log.warning("push failed: %s", type(task.exception()).__name__)
        elif not task.result():
            self.vault.remove_push(endpoint)
