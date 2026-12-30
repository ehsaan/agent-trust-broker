"""Command line. Installed as 'trust-broker'; most commands need sudo."""
import argparse, asyncio, logging, os, re, socket, sqlite3, stat, sys
from pathlib import Path

from . import config
from .policy import Policy, PolicyError
from .vault import Vault, WrongKey, check_copy


def systemd_sockets() -> dict[str, socket.socket]:
    """Listeners opened by systemd, so no other local program can take their place."""
    if os.environ.get("LISTEN_PID") != str(os.getpid()):
        return {}
    names = os.environ.get("LISTEN_FDNAMES", "").split(":")
    return {n: socket.socket(fileno=3 + i) for i, n in enumerate(names[:int(os.environ["LISTEN_FDS"])])}


async def serve(cfg: config.Config):
    import uvicorn

    from . import app, approvals
    from .assessor import Assessor
    from .audit import Audit
    from .engine import Engine
    from .push import Push
    from .web import WebAccess
    from .worker import Worker

    sockets = systemd_sockets()
    if set(sockets) != {"mcp", "approve"}:
        raise SystemExit("start this with systemd: systemctl start trust-broker")
    vault = Vault(cfg.db, config.master_key())
    audit, push = Audit(vault), Push(cfg, vault)
    worker = Worker(cfg.worker_socket)
    engine = Engine(vault, Policy.load(cfg.policy_file),
                    Assessor(cfg.ollama_url, cfg.model, cfg.model_digest, cfg.model_timeout),
                    audit, cfg.approval_minutes, push.notify, worker,
                    WebAccess(cfg.web_file, cfg.state_dir / "web-off"))
    sites = {"mcp": app.site(vault, engine, cfg), "approve": approvals.create(cfg, vault, engine, audit, push)}
    servers = {n: uvicorn.Server(uvicorn.Config(a, log_level="warning", access_log=False, server_header=False,
                                                timeout_graceful_shutdown=3)) for n, a in sites.items()}
    audit.write("broker started")

    async def run(name):
        try:
            await servers[name].serve(sockets=[sockets[name]])
        finally:  # if one stops, stop both
            for s in servers.values():
                s.should_exit = True
    await asyncio.gather(*(run(n) for n in servers))


def scan(vault: Vault, folder: Path) -> int:
    """List files that contain a stored value. Compressed files (PDF, Office, zip) are not unpacked."""
    needles = []
    for name, value in vault.values().items():
        chars = [re.escape(c) for c in value if c.isalnum()]
        if len(chars) >= 6:
            needles.append((name, re.compile(r"[\W_]?".join(chars).encode(), re.IGNORECASE)))
        else:
            print(f"skipped {name}: too short to search for reliably", file=sys.stderr)
    found = 0
    for root, _, files in os.walk(folder):
        for f in files:
            path = os.path.join(root, f)
            try:
                fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                with open(fd, "rb") as h:
                    info = os.fstat(fd)
                    if not stat.S_ISREG(info.st_mode):
                        continue
                    if info.st_size > 100 * 2**20:
                        print(f"skipped (over 100 MB): {path!r}", file=sys.stderr)
                        continue
                    data = h.read()
            except OSError:
                continue
            if hits := [n for n, p in needles if p.search(data)]:
                found += 1
                print(f"{', '.join(hits)}: {path!r}")
    print(f"{found} file(s) contain stored values.")
    return 0


def check_backup(data: bytes) -> int:
    key, _, copy = data.partition(b"\n")
    try:
        good, bad = check_copy(copy, bytes.fromhex(key.decode()))
    except (WrongKey, ValueError, sqlite3.Error) as e:
        print(f"error: {e if isinstance(e, WrongKey) else 'this is not a vault backup, or the key is not valid'}", file=sys.stderr)
        return 1
    print(f"The recovery key opens this backup. It holds {len(good)} values: {', '.join(good) or 'none'}")
    if bad:
        print(f"error: damaged: {', '.join(bad)}", file=sys.stderr)
    return 1 if bad else 0


def main() -> int:
    p = argparse.ArgumentParser(prog="trust-broker")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("serve", help="run the service (used by systemd)")
    sub.add_parser("check-policy", help="check the policy file")
    sub.add_parser("enroll-code", help="print a one-time code for adding a passkey")
    sub.add_parser("status", help="list agents, passkeys and which values are stored")
    for name, arg, text in (("client-add", "name", "create an agent token, or replace it"),
                            ("client-remove", "name", "revoke an agent token"),
                            ("passkey-remove", "id", "remove a passkey (see status)"),
                            ("scan", "folder", "list files that contain stored values")):
        sub.add_parser(name, help=text).add_argument(arg)
    sub.add_parser("backup", help="write an encrypted copy of the vault to standard output")
    sub.add_parser("check-backup", help="check a copy: the recovery key on the first line of standard input, then the file")
    a = p.parse_args()
    if a.cmd == "check-backup":   # needs no settings, and runs without access to the real vault
        return check_backup(sys.stdin.buffer.read())
    logging.basicConfig(level=logging.WARNING, format="%(name)s: %(message)s")
    logging.getLogger("httpx").setLevel(logging.WARNING)
    try:
        cfg = config.load()
        policy = Policy.load(cfg.policy_file)
        if a.cmd == "check-policy":
            print(f"ok: {len(policy.items)} items, {len(policy.clients)} clients")
            return 0
        if a.cmd == "serve":
            asyncio.run(serve(cfg))
            return 0
        vault = Vault(cfg.db, config.master_key(), readonly=a.cmd in ("scan", "status", "backup"))
        if a.cmd == "scan":
            return scan(vault, Path(a.folder))
        if a.cmd == "backup":
            sys.stdout.buffer.write(vault.db.serialize())
            return 0
        if a.cmd == "status":
            print("agents:  ", ", ".join(vault.clients()) or "none")
            print("passkeys:", ", ".join(f"{label} ({id})" for id, label in vault.passkeys()) or "none")
            print("stored:  ", ", ".join(sorted(vault.names())) or "none")
        elif a.cmd == "enroll-code":
            print(vault.new_enroll_code())
        elif a.cmd == "client-add":
            if a.name not in policy.clients:
                raise PolicyError(f"add {a.name} to the clients section of {cfg.policy_file} first")
            if policy.clients[a.name].web:
                raise PolicyError(f"{a.name} signs in on the web and has no token; see: sudo trust-broker web status")
            print(vault.add_client(a.name))
        elif a.cmd == "client-remove":
            print("removed" if vault.remove_client(a.name) else "no such agent")
        elif a.cmd == "passkey-remove":
            print(f"removed {vault.remove_passkey(a.id)}")
    except (PolicyError, WrongKey) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
