"""Settings, read from the environment (systemd loads them from trust.env)."""
import os
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Config:
    approve_domain: str
    state_dir: Path
    policy_file: Path
    ollama_url: str = "http://127.0.0.1:11434"
    model: str = "gemma4:31b-it-qat"
    model_digest: str = ""
    model_timeout: float = 120
    approval_minutes: float = 10
    mcp_domain: str = ""   # for agents on other machines; empty means this machine only
    login_domain: str = ""   # Pocket ID, for web access; empty means none
    login_socket: str = "/run/trust-login.sock"
    web_file: Path = Path("/etc/trust-broker/web.json")   # exists while web access is on
    worker_socket: str = "/run/trust-worker.sock"

    @property
    def origin(self) -> str:
        return f"https://{self.approve_domain}"

    @property
    def db(self) -> Path:
        return self.state_dir / "vault.db"


def load() -> Config:
    e = os.environ
    return Config(
        approve_domain=e["APPROVE_DOMAIN"],
        state_dir=Path(e.get("TRUST_STATE_DIR", "/var/lib/trust-broker")),
        policy_file=Path(e.get("TRUST_POLICY", "/etc/trust-broker/policy.yaml")),
        ollama_url=e.get("OLLAMA_URL", Config.ollama_url).rstrip("/"),
        model=e.get("MODEL", Config.model),
        model_digest=e.get("MODEL_DIGEST", ""),
        model_timeout=float(e.get("MODEL_TIMEOUT", Config.model_timeout)),
        approval_minutes=float(e.get("APPROVAL_MINUTES", Config.approval_minutes)),
        mcp_domain=e.get("MCP_DOMAIN", ""),
        login_domain=e.get("LOGIN_DOMAIN", "") if e.get("WEB_ACCESS") == "yes" else "",
        worker_socket=e.get("TRUST_WORKER", Config.worker_socket),
    )


def master_key() -> bytes:
    """The vault key, which systemd unseals with the TPM and passes as a credential."""
    path = os.environ.get("TRUST_KEY_FILE") or os.path.join(
        os.environ["CREDENTIALS_DIRECTORY"], "master-key")
    key = bytes.fromhex(Path(path).read_text().strip())
    if len(key) != 32:
        raise ValueError("the master key must be 32 bytes")
    return key
