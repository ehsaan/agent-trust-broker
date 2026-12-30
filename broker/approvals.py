"""The owner's website: passkey sign-in, approvals, entering secrets, history."""
import base64, hashlib, hmac, ipaddress, json, logging, re, secrets, time, unicodedata
from pathlib import Path

import webauthn
from starlette.applications import Starlette
from starlette.requests import Request as Http
from starlette.responses import FileResponse, JSONResponse, Response
from starlette.routing import Route
from webauthn.helpers import base64url_to_bytes, options_to_json_dict
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria, PublicKeyCredentialDescriptor,
                                      ResidentKeyRequirement, UserVerificationRequirement)

from .audit import Audit
from .config import Config
from .engine import Engine
from .policy import Denied, Policy, PolicyError
from .push import Push
from .redact import redact
from .uploads import MAX_BYTES
from .vault import Vault
from .worker import WorkerFailed

log = logging.getLogger("trust.approvals")
STATIC = Path(__file__).parent / "static"
FILES = {"/": ("index.html", "text/html"), "/app.js": ("app.js", "text/javascript"),
         "/style.css": ("style.css", "text/css"), "/sw.js": ("sw.js", "text/javascript"),
         "/manifest.json": ("manifest.json", "application/manifest+json"), "/icon.png": ("icon.png", "image/png")}
COOKIE = "__Host-session"
SESSION_SECONDS = 15 * 60
CHALLENGE_SECONDS = 5 * 60
MAX_BODY = 32 * 1024
MAX_FAILED = 20      # failed passkeys and codes per hour that are recorded
HEADERS = {
    "Content-Security-Policy": "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
                               "connect-src 'self'; manifest-src 'self'; worker-src 'self'; "
                               "base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
    "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store",
    "Cross-Origin-Opener-Policy": "same-origin",
}


class Refused(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


LOOKALIKE = re.compile(r"[^\W\d_]+")
OTHER_ALPHABETS = ("CYRILLIC", "GREEK", "ARMENIAN", "CHEROKEE", "COPTIC")


def _mixed(word: re.Match) -> str:
    """Show the odd letters of a word that mixes alphabets, such as a Cyrillic a in 'paypal'."""
    if not re.search("[A-Za-z]", word[0]):
        return word[0]
    return "".join(f"\\u{{{ord(c):x}}}" if unicodedata.name(c, "").startswith(OTHER_ALPHABETS) else c for c in word[0])


def visible(value):
    """Show invisible, direction-changing and lookalike characters, so agent text cannot disguise itself."""
    if isinstance(value, str):
        value = LOOKALIKE.sub(_mixed, value)
        return "".join(c if c == "\n" or unicodedata.category(c)[0] != "C" else f"\\u{{{ord(c):x}}}" for c in value)
    if isinstance(value, dict):
        return {visible(k): visible(v) for k, v in value.items()}
    if isinstance(value, list):
        return [visible(v) for v in value]
    return value


class Challenges:
    """Single-use passkey challenges."""

    def __init__(self):
        self.open: dict[str, tuple] = {}

    def add(self, kind: str, challenge: bytes, data=None) -> str:
        now = time.time()
        self.open = {k: v for k, v in self.open.items() if v[3] > now}
        if len(self.open) >= 500:
            raise Refused("too many sign-in attempts; wait a few minutes", 429)
        id = secrets.token_urlsafe(18)
        self.open[id] = (kind, challenge, data, now + CHALLENGE_SECONDS)
        return id

    def take(self, kind: str, id) -> tuple[bytes, object]:
        found = self.open.pop(id, None) if isinstance(id, str) else None
        if not found or found[0] != kind or found[3] < time.time():
            raise Refused("this step has expired; try again")
        return found[1], found[2]


class SignIns:
    """Challenges for signing in. Anyone may ask for one, so nothing is stored until a passkey has signed it:
    otherwise strangers could use up the space and keep the owner out."""

    def __init__(self):
        self.key, self.used = secrets.token_bytes(32), {}

    def _mac(self, data: bytes) -> bytes:
        return hmac.digest(self.key, data, "sha256")

    def new(self) -> tuple[str, bytes]:
        data = int(time.time() + CHALLENGE_SECONDS).to_bytes(8, "big") + secrets.token_bytes(16)
        return (data + self._mac(data)).hex(), self._mac(b"challenge" + data)

    def check(self, id) -> bytes:
        try:
            raw = bytes.fromhex(id)
        except (TypeError, ValueError):
            raw = b""
        data, now = raw[:24], time.time()
        if len(raw) != 56 or not hmac.compare_digest(raw[24:], self._mac(data)) \
                or int.from_bytes(data[:8], "big") < now or data in self.used:
            raise Refused("this step has expired; try again")
        return self._mac(b"challenge" + data)

    def use(self, id: str):
        """Called once a passkey was accepted, so that the same answer does not work twice."""
        now = time.time()
        self.used = {d: t for d, t in self.used.items() if t > now}
        self.used[bytes.fromhex(id)[:24]] = now + CHALLENGE_SECONDS


def approval_challenge(request_hash: bytes, remember: bool, nonce: bytes) -> bytes:
    """What the passkey signs: this exact request, this choice, once."""
    return hashlib.sha256(b"approve\0" + request_hash + bytes([remember]) + nonce).digest()


def create(config: Config, vault: Vault, engine: Engine, audit: Audit, push: Push) -> Starlette:
    challenges, signins = Challenges(), SignIns()
    sessions: dict[str, tuple[float, bytes]] = {}   # cookie -> until when, and the passkey that signed in

    def signed_in(http: Http):
        until, passkey = sessions.get(http.cookies.get(COOKIE, ""), (0, b""))
        if until < time.time() or vault.passkey(passkey) is None:   # removing a passkey ends its sessions
            raise Refused("sign in first", 401)

    def address(http: Http) -> dict:
        """Where a visitor comes from. Only Caddy can reach this site, and it puts the real address last."""
        try:
            return {"address": str(ipaddress.ip_address(http.headers.get("x-forwarded-for", "").split(",")[-1].strip()))}
        except ValueError:
            return {}

    async def raw_body(http: Http, limit: int) -> bytes:
        if http.headers.get("origin") != config.origin:
            raise Refused("wrong origin", 403)
        raw = bytearray()
        async for chunk in http.stream():
            raw += chunk
            if len(raw) > limit:
                raise Refused("too large", 413)
        return bytes(raw)

    async def body(http: Http) -> dict:
        raw = await raw_body(http, MAX_BODY)
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
        if not isinstance(data, dict):
            raise Refused("invalid request")
        return data

    def text(data: dict, name: str, limit: int = 200) -> str:
        value = data.get(name)
        if not isinstance(value, str) or not value or len(value) > limit:
            raise Refused(f"invalid {name}")
        return value

    def passkey_options(challenge: bytes) -> dict:
        return options_to_json_dict(webauthn.generate_authentication_options(
            rp_id=config.approve_domain, challenge=challenge,
            allow_credentials=[PublicKeyCredentialDescriptor(id=i) for i in vault.passkey_ids()],
            user_verification=UserVerificationRequirement.REQUIRED))

    def check_passkey(http: Http, purpose: str, credential, challenge: bytes) -> bytes:
        id = None
        try:
            id = base64url_to_bytes(credential["rawId"])
            public_key, count = vault.passkey(id)
            done = webauthn.verify_authentication_response(
                credential=credential, expected_challenge=challenge, expected_rp_id=config.approve_domain,
                expected_origin=config.origin, credential_public_key=public_key,
                credential_current_sign_count=count, require_user_verification=True)
        except Exception as e:
            log.warning("passkey refused: %s", type(e).__name__)
            # Counted apart, so that strangers with made-up passkeys cannot hide a try with a real one.
            known = id is not None and vault.passkey(id) is not None
            audit.some(MAX_FAILED, "passkey refused" if known else "unknown passkey refused", purpose=purpose,
                       **({"passkey": vault.passkey_label(id)} if known else {}), **address(http))
            raise Refused("the passkey was not accepted", 403) from None
        vault.used_passkey(id, done.new_sign_count)
        return id

    # Enrolling and signing in
    async def enroll_start(http):
        data = await body(http)
        code = text(data, "code").strip().lower()
        if not vault.enroll_code_valid(code):
            audit.some(MAX_FAILED, "wrong code for adding a passkey", **address(http))
            raise Refused("the code is wrong or has expired", 403)
        options = webauthn.generate_registration_options(
            rp_id=config.approve_domain, rp_name="Trust broker", user_name="owner", user_id=b"owner",
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.PREFERRED,
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=i) for i in vault.passkey_ids()])
        return {"id": challenges.add("enroll", options.challenge, code), "options": options_to_json_dict(options)}

    async def enroll_finish(http):
        data = await body(http)
        challenge, code = challenges.take("enroll", data.get("id"))
        label = text(data, "label", 60)
        try:
            done = webauthn.verify_registration_response(
                credential=data.get("credential"), expected_challenge=challenge, expected_origin=config.origin,
                expected_rp_id=config.approve_domain, require_user_verification=True)
        except Exception as e:
            log.warning("registration refused: %s", type(e).__name__)
            raise Refused("the passkey was not accepted", 403) from None
        if not vault.use_enroll_code(code):
            raise Refused("the code has already been used", 403)
        vault.add_passkey(done.credential_id, done.credential_public_key, done.sign_count, label)
        audit.write("passkey added", label=label, **address(http))
        return {"ok": True}

    async def login_start(http):
        await body(http)
        id, challenge = signins.new()
        return {"id": id, "options": passkey_options(challenge)}

    async def login_finish(http):
        data = await body(http)
        passkey = check_passkey(http, "signing in", data.get("credential"), signins.check(data.get("id")))
        signins.use(data["id"])
        audit.write("signed in", passkey=vault.passkey_label(passkey), **address(http))
        now = time.time()
        for token in [t for t, (until, _) in sessions.items() if until < now]:
            del sessions[token]
        token = secrets.token_urlsafe(32)
        sessions[token] = now + SESSION_SECONDS, passkey
        response = JSONResponse({"ok": True})
        response.set_cookie(COOKIE, token, max_age=SESSION_SECONDS, path="/", secure=True, httponly=True,
                            samesite="strict")
        return response

    async def logout(http):
        await body(http)
        sessions.pop(http.cookies.get(COOKIE, ""), None)
        return {"ok": True}

    # Overview
    async def state(http):
        signed_in(http)
        stored = vault.names()
        return visible({
            "waiting": [{**r.details(), "expires": r.expires,
                         "can_remember": engine.can_remember(r), "covers": r.decision.grant,
                         "sends": r.params.get("method", "GET") != "GET",
                         "review": {"verdict": r.verdict.verdict, "risk": r.verdict.risk,
                                    "reasons": r.verdict.reasons}} for r in engine.waiting()],
            "items": [{"name": i.name, "description": i.description, "tier": i.tier, "stored": i.name in stored,
                       "added": i.clients is not None, "clients": [c for c in i.clients or () if c in engine.policy.clients]}
                      for i in engine.policy.items.values()],
            "clients": [{"name": c.name, "all": "*" in c.items} for c in engine.policy.clients.values()],
            "orphans": sorted(stored - set(engine.policy.items)),
            "documents": [{"id": k, **{n: d[n] for n in ("name", "client", "items", "until")}}
                          for k, d in reversed(engine.documents.items())],
            "forms": [{"id": k, "name": d["name"], "fields": len(d["fields"]), "until": d["until"]}
                      for k, d in engine.uploads.owned().items()],
            "web": engine.web.on if config.login_domain else None, "grants": vault.grants(), "history": audit.recent(), "push_key": push.public_key})

    async def history(http):
        signed_in(http)
        before = http.query_params.get("before", "")
        if not re.fullmatch("[0-9]{1,18}", before):
            raise Refused("invalid request")
        return visible({"history": audit.recent(before=int(before))})

    # Approving
    async def approve_start(http):
        signed_in(http)
        data = await body(http)
        r = next((r for r in engine.waiting() if r.id == data.get("request")), None)
        if r is None:
            raise Refused("this request is no longer waiting", 404)
        remember = data.get("remember") is True
        challenge = approval_challenge(r.hash(), remember, secrets.token_bytes(32))
        return {"id": challenges.add("approve", challenge, (r.id, r.hash(), remember)),
                "options": passkey_options(challenge)}

    async def approve_finish(http):
        signed_in(http)
        data = await body(http)
        challenge, (id, hash, remember) = challenges.take("approve", data.get("id"))
        passkey = check_passkey(http, "approving", data.get("credential"), challenge)
        engine.approve(id, hash, remember, vault.passkey_label(passkey))
        return {"ok": True}

    async def preview(http):
        signed_in(http)
        page = http.query_params.get("page", "")
        if not re.fullmatch("[0-9]{0,5}", page):
            raise Refused("invalid request")
        try:
            return visible(await engine.preview(http.path_params["id"], int(page or 0) or None))
        except WorkerFailed as e:
            raise Refused(str(e)) from None

    async def drawing(http):
        signed_in(http)
        r = next((r for r in engine.waiting() if r.id == http.path_params["id"]), None)
        png = r and r.context.get("drawn", {}).get(http.path_params["page"])
        if not png or not png.startswith(b"\x89PNG"):
            raise Refused("this page is not ready", 404)
        return Response(png, media_type="image/png")

    async def deny(http):
        signed_in(http)
        engine.deny(text(await body(http), "request"))
        return {"ok": True}

    async def revoke(http):
        signed_in(http)
        data = await body(http)
        grant = [text(data, k, 500) for k in ("client", "item", "dest")]
        vault.revoke(*grant)
        audit.write("grant revoked", *grant)
        return {"ok": True}

    async def web_off(http):
        signed_in(http)
        await body(http)
        engine.web.turn_off()
        engine.sweep()   # cancels what web agents asked for
        audit.write("web access turned off")
        return {"ok": True}

    # Secrets: they go in, but there is no way to read them back. Each change needs a passkey, for this
    # name and value only: a session alone must not be able to swap a bank account number.
    def change(data: dict, delete: bool) -> tuple[str, str | None, bytes]:
        name = text(data, "name")
        if delete:
            if name not in vault.names():
                raise Refused("no value is stored for this item", 404)
            value = None
        else:
            value = text(data, "value", 10_000)
            if name not in engine.policy.items:
                raise Refused("this item is not in the policy file")
        return name, value, hashlib.sha256(json.dumps([name, value]).encode()).digest()

    def start_change(kind: str):
        async def start(http):
            signed_in(http)
            digest = change(await body(http), kind == "delete")[2]
            challenge = hashlib.sha256(kind.encode() + b"\0" + digest + secrets.token_bytes(32)).digest()
            return {"id": challenges.add(kind, challenge, digest), "options": passkey_options(challenge)}
        return start

    def finish_change(kind: str):
        async def finish(http):
            signed_in(http)
            data = await body(http)
            challenge, approved = challenges.take(kind, data.get("id"))
            name, value, digest = change(data, kind == "delete")
            if digest != approved:
                raise Refused("this is not what the passkey was asked for", 403)
            by = vault.passkey_label(check_passkey(http, "changing a value", data.get("credential"), challenge))
            if value is None:
                engine.delete_item(name)
            else:
                vault.set(name, value)
            audit.write("value deleted" if value is None else "value stored", item=name, passkey=by)
            return {"ok": True}
        return finish

    # New items: the passkey is asked for the value together with everything agents may do with it.
    def new_item(data: dict) -> tuple[str, dict, list, str, bytes]:
        name, value, item, clients = text(data, "name", 64), text(data, "value", 10_000), data.get("item"), data.get("clients")
        if name in vault.names():
            raise Refused("a value is already stored under this name; delete it first")
        try:
            Policy({}).add(name, item, clients)   # only checks it
            if name in engine.policy.items:
                raise PolicyError(f"there is already an item called {name}")
        except PolicyError as e:
            raise Refused(str(e)) from None
        if unknown := set(clients) - set(engine.policy.clients):
            raise Refused(f"no such agent: {', '.join(sorted(unknown))}")
        # Agents see the name and description.
        shown = f"{name}\n{item.get('description', '')}"
        if value.strip().casefold() in shown.casefold() or redact(shown, {"value": value}) != shown:
            raise Refused("the name or description contains the value, and agents can see those")
        return name, item, clients, value, hashlib.sha256(json.dumps([name, item, clients, value]).encode()).digest()

    async def add_start(http):
        signed_in(http)
        digest = new_item(await body(http))[-1]
        challenge = hashlib.sha256(b"add\0" + digest + secrets.token_bytes(32)).digest()
        return {"id": challenges.add("add", challenge, digest), "options": passkey_options(challenge)}

    async def add_finish(http):
        signed_in(http)
        data = await body(http)
        challenge, approved = challenges.take("add", data.get("id"))
        name, item, clients, value, digest = new_item(data)
        if digest != approved:
            raise Refused("this is not what the passkey was asked for", 403)
        by = vault.passkey_label(check_passkey(http, "adding an item", data.get("credential"), challenge))
        engine.add_item(name, item, clients, value)
        audit.write("item added", item=name, passkey=by, rules=item, clients=clients)
        return {"ok": True}

    async def subscribe(http):
        signed_in(http)
        await push.subscribe((await body(http)).get("subscription"))
        audit.write("notifications turned on", **address(http))
        push.notify()
        return {"ok": True}

    async def download(http):
        signed_in(http)
        engine.sweep()
        d = engine.documents.get(http.path_params["id"])
        if d is None:
            raise Refused("this document has expired", 404)
        audit.write("document downloaded", d["client"], d["items"])
        # Always a download, never a page: an agent supplied the original.
        return Response(d["data"], media_type="application/octet-stream",
                        headers={"Content-Disposition": f'attachment; filename="{d["name"]}"'})

    # Blank PDF forms, for agents to fill in
    async def add_form(http):
        signed_in(http)
        name = http.query_params.get("name", "").strip()[:100]
        data = await raw_body(http, MAX_BYTES)
        try:
            found = await engine.worker.call("pdf/inspect", pdf=base64.b64encode(data).decode())
        except WorkerFailed as e:
            raise Refused(str(e)) from None
        if not found["fields"]:
            raise Refused("this PDF has no fields to fill in; it may be a scan")
        engine.uploads.add_owned(name or "form.pdf", data, found["fields"])
        audit.write("form uploaded", name=name, fields=len(found["fields"]))
        return {"ok": True}

    async def delete_form(http):
        signed_in(http)
        if not engine.uploads.remove_owned(text(await body(http), "id")):
            raise Refused("this form has expired", 404)
        audit.write("form deleted")
        return {"ok": True}

    def api(handler):
        async def run(http):
            try:
                result = await handler(http)
                response = result if isinstance(result, Response) else JSONResponse(result)
            except Refused as e:
                response = JSONResponse({"error": str(e)}, e.status)
            except (Denied, ValueError) as e:
                response = JSONResponse({"error": str(e) if isinstance(e, Denied) else "invalid request"}, 400)
            except Exception as e:
                log.error("request failed: %s", type(e).__name__)
                response = JSONResponse({"error": "internal error"}, 500)
            response.headers.update(HEADERS)
            return response
        return run

    def file(name, kind):
        async def serve(_):
            return FileResponse(STATIC / name, media_type=kind, headers=HEADERS)
        return serve

    posts = {"enroll/start": enroll_start, "enroll/finish": enroll_finish, "login/start": login_start,
             "login/finish": login_finish, "logout": logout, "approve/start": approve_start,
             "approve/finish": approve_finish, "deny": deny, "revoke": revoke,
             "items/add/start": add_start, "items/add/finish": add_finish,
             "items/set/start": start_change("set"), "items/set/finish": finish_change("set"),
             "items/delete/start": start_change("delete"), "items/delete/finish": finish_change("delete"), "push": subscribe,
             "web/off": web_off, "forms/add": add_form, "forms/delete": delete_form}
    return Starlette(routes=[
        *(Route(path, file(*f)) for path, f in FILES.items()),
        Route("/api/state", api(state)),
        Route("/api/history", api(history)),
        Route("/api/documents/{id}", api(download)),
        Route("/api/preview/{id}", api(preview)),
        Route("/api/preview/{id}/{page:int}", api(drawing)),
        *(Route(f"/api/{path}", api(h), methods=["POST"]) for path, h in posts.items())])
