import hashlib, json, os
from pathlib import Path

import httpx
import pytest
from conftest import POLICY, REASON, SSN, TOKEN, VALUES, settle
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url, encode_cbor

from broker import approvals
from broker.config import Config
from broker.engine import Engine
from broker.policy import Denied, Policy
from broker.push import Push

DOMAIN = "approve.example.net"
LAST4 = {"function": "last4", "argument": None}


class Phone:
    """A software passkey."""
    def __init__(self, origin=f"https://{DOMAIN}", flags=0x05):
        self.key, self.id = ec.generate_private_key(ec.SECP256R1()), os.urandom(16)
        self.origin, self.flags, self.count = origin, flags, 0

    def _client(self, kind, challenge):
        return json.dumps({"type": kind, "challenge": challenge, "origin": self.origin}).encode()

    def _auth(self, extra=0):
        self.count += 1
        return hashlib.sha256(DOMAIN.encode()).digest() + bytes([self.flags | extra]) + self.count.to_bytes(4, "big")

    def _credential(self, response):
        id = bytes_to_base64url(self.id)
        return {"id": id, "rawId": id, "type": "public-key", "response": {k: bytes_to_base64url(v) for k, v in response.items()}}

    def register(self, options):
        n = self.key.public_key().public_numbers()
        cose = encode_cbor({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        auth = self._auth(0x40) + bytes(16) + len(self.id).to_bytes(2, "big") + self.id + cose
        return self._credential({"clientDataJSON": self._client("webauthn.create", options["challenge"]),
                                 "attestationObject": encode_cbor({"fmt": "none", "attStmt": {}, "authData": auth})})

    def sign(self, options):
        client, auth = self._client("webauthn.get", options["challenge"]), self._auth()
        signature = self.key.sign(auth + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return self._credential({"clientDataJSON": client, "authenticatorData": auth, "signature": signature})


@pytest.fixture
async def site(engine, vault):
    config = Config(DOMAIN, Path("/x"), Path("/x"))
    push = Push(config, vault)
    app = approvals.create(config, vault, engine, engine.audit, push)
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app), base_url=f"https://{DOMAIN}",
                                 headers={"Origin": f"https://{DOMAIN}"}) as http:
        yield http


async def post(site, path, data, status=200):
    r = await site.post("/api/" + path, json=data)
    assert r.status_code == status, r.text
    return r.json()


async def enroll(site, vault, phone, status=200):
    start = await post(site, "enroll/start", {"code": vault.new_enroll_code()})
    return await post(site, "enroll/finish", {"id": start["id"], "label": "Phone", "credential": phone.register(start["options"])}, status)


async def login(site, phone, status=200):
    start = await post(site, "login/start", {})
    return await post(site, "login/finish", {"id": start["id"], "credential": phone.sign(start["options"])}, status)


async def change(site, phone, kind, status=200, start=None, **data):
    begun = await post(site, f"items/{kind}/start", start or data)
    return await post(site, f"items/{kind}/finish", {**data, "id": begun["id"], "credential": phone.sign(begun["options"])}, status)


async def test_full_flow(site, vault, engine):
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    r = engine.submit("claude", "derive", "ssn", LAST4, REASON + "\u202e")
    await settle(engine)
    state = (await site.get("/api/state")).json()
    assert state["waiting"][0]["id"] == r.id and "\\u{202e}" in state["waiting"][0]["reason"]
    assert not any(v in json.dumps(state, ensure_ascii=False) for v in VALUES.values())
    start = await post(site, "approve/start", {"request": r.id, "remember": False})
    finish = {"id": start["id"], "credential": phone.sign(start["options"])}
    await post(site, "approve/finish", finish)
    await post(site, "approve/finish", finish, 400)  # replay
    await settle(engine)
    assert r.result == {"result": {"answer": "6789"}}


async def test_approval_is_for_one_request_only(site, vault, engine):
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    a = engine.submit("claude", "derive", "ssn", LAST4, REASON)
    b = engine.submit("claude", "derive", "ssn", LAST4, REASON + " Again.")
    await settle(engine)
    sa = await post(site, "approve/start", {"request": a.id})
    sb = await post(site, "approve/start", {"request": b.id})
    await post(site, "approve/finish", {"id": sb["id"], "credential": phone.sign(sa["options"])}, 403)
    signin = await post(site, "login/start", {})  # a sign-in cannot be used as an approval
    await post(site, "approve/finish", {"id": signin["id"], "credential": phone.sign(signin["options"])}, 400)
    late = await post(site, "approve/start", {"request": a.id})
    a.expires = 1
    await post(site, "approve/finish", {"id": late["id"], "credential": phone.sign(late["options"])}, 400)
    assert (a.status, b.status) == ("expired", "waiting_for_owner")
    await post(site, "deny", {"request": b.id})
    assert b.status == "denied"


async def test_needs_sign_in_and_origin(site, vault):
    assert (await site.get("/api/state")).status_code == 401
    for path in ("approve/start", "approve/finish", "deny", "revoke", "items/set/start", "items/set/finish", "items/add/start", "items/add/finish", "items/delete/start",
                 "items/delete/finish", "push"):
        await post(site, path, {"name": "ssn", "value": "x"}, 401)
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    r = await site.post("/api/items/set/start", json={"name": "ssn", "value": "x"}, headers={"Origin": "https://evil.example"})
    assert r.status_code == 403 and vault.get("ssn") == SSN


async def test_bad_passkeys(site, vault):
    good = Phone()
    await enroll(site, vault, good)
    await login(site, Phone(), 403)                       # unknown
    fake = Phone(); fake.id = good.id
    await login(site, fake, 403)                          # wrong key
    good.flags = 0x01
    await login(site, good, 403)                          # no fingerprint, face or PIN
    good.flags, good.origin = 0x05, "https://evil.example"
    await login(site, good, 403)                          # phishing site
    good.origin, good.count = f"https://{DOMAIN}", 0
    await login(site, good, 403)                          # counter went back: cloned


async def test_enroll_code(site, vault):
    await post(site, "enroll/start", {"code": "0" * 20}, 403)
    start = await post(site, "enroll/start", {"code": vault.new_enroll_code()})
    for status in (200, 400):
        await post(site, "enroll/finish", {"id": start["id"], "label": "P", "credential": Phone().register(start["options"])}, status)
    assert len(vault.passkey_ids()) == 1


async def test_items(site, vault):
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    await change(site, phone, "set", name="empty", value="new-value-1")
    assert vault.get("empty") == "new-value-1"
    await post(site, "items/set/start", {"name": "unknown", "value": "x"}, 400)
    await change(site, phone, "delete", name="empty")
    assert "empty" not in vault.names()
    await post(site, "push", {"subscription": {"endpoint": "https://127.0.0.1/x"}}, 400)
    await post(site, "logout", {})
    assert (await site.get("/api/state")).status_code == 401
    page = await site.get("/")
    assert "script-src 'self'" in page.headers["content-security-policy"]


KEY = "sk-Fake+Key/998877"
API_KEY = {"name": "mail_key", "value": KEY, "clients": ["claude"], "item": {
    "description": "Mail service", "tier": "low", "documents": False, "derive": {"last4": {}}, "forms": [], "api": [
        {"host": "api.mail.example", "methods": ["GET"], "path": "/v1/*", "header": "Authorization", "format": "Bearer {value}", "returns": "body"}]}}


async def signed_in(site, vault):
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    return phone


async def test_add_an_item(site, vault, engine):
    phone = await signed_in(site, vault)
    await change(site, phone, "add", **API_KEY)
    assert vault.get("mail_key") == KEY
    entry = next(i for i in engine.list_items("claude") if i["name"] == "mail_key")
    assert entry["api"] == [{"host": "api.mail.example", "methods": ["GET"], "path": "/v1/*"}] and entry["stored"]
    assert not any(i["name"] == "mail_key" for c in ("remote", "limited") for i in engine.list_items(c))   # '*' does not cover it
    with pytest.raises(Denied):
        engine.submit("remote", "derive", "mail_key", LAST4, REASON)
    with pytest.raises(Denied):
        engine.submit("claude", "api_call", "mail_key", {"method": "GET", "url": "https://other.example/v1/a", "body": None}, REASON)
    r = engine.submit("claude", "derive", "mail_key", LAST4, REASON)
    await settle(engine)
    assert r.result == {"result": {"answer": "8877"}}
    state = (await site.get("/api/state")).json()
    assert KEY not in json.dumps(state) and "item added" in [h["event"] for h in state["history"]]
    assert next(i for i in state["items"] if i["name"] == "mail_key")["clients"] == ["claude"]
    assert KEY.encode() not in vault.db.serialize()

    # It is still there after a restart, and gone, with its rules, after deleting it.
    fresh = lambda: Engine(vault, Policy(POLICY), engine.assessor, engine.audit)
    assert "mail_key" in [i["name"] for i in fresh().list_items("claude")]
    await change(site, phone, "set", name="mail_key", value="sk-Other-112233")
    assert vault.get("mail_key") == "sk-Other-112233" and "mail_key" in engine.policy.items
    await change(site, phone, "delete", name="mail_key")
    assert "mail_key" not in engine.policy.items and "mail_key" not in fresh().policy.items and not vault.rules()


async def test_items_that_cannot_be_added(site, vault, engine):
    phone = await signed_in(site, vault)
    item = API_KEY["item"]
    api = item["api"][0]
    vault.set("orphan", "old value")
    for wrong in ({"name": "ssn"}, {"name": "empty"}, {"name": "orphan"}, {"name": "Mail Key"}, {"name": "mail_key\n"}, {"value": ""},
                  {"clients": ["nobody"]}, {"clients": "claude"}, {"clients": None}, {"item": None}, {"item": {**item, "tier": "none"}},
                  {"item": {**item, "extra": 1}}, {"item": {**item, "api": [{**api, "host": "*.example"}]}},
                  {"item": {**item, "api": [{**api, "format": "Bearer"}]}}, {"item": {**item, "description": f"my key {KEY}"}}):
        await post(site, "items/add/start", {**API_KEY, **wrong}, 400)
    # The passkey covers everything: who may use it, the rules and the value.
    for other in ({"clients": ["claude", "remote"]}, {"value": "x-other-value"}, {"item": {**item, "tier": "medium"}}, {"name": "other"}):
        await change(site, phone, "add", 403, start=API_KEY, **{**API_KEY, **other})
    begun = await post(site, "items/add/start", API_KEY)
    await post(site, "items/add/finish", {**API_KEY, "id": begun["id"], "credential": Phone().sign(begun["options"])}, 403)
    begun = await post(site, "items/set/start", {"name": "empty", "value": "x"})   # nor is it a permission to add
    await post(site, "items/add/finish", {**API_KEY, "id": begun["id"], "credential": phone.sign(begun["options"])}, 400)
    assert "mail_key" not in engine.policy.items and "mail_key" not in vault.names() and not vault.rules()


async def test_the_policy_file_wins_over_an_added_item(site, vault, engine):
    await change(site, await signed_in(site, vault), "add", **API_KEY)
    in_file = {**POLICY, "items": {**POLICY["items"], "mail_key": {"tier": "high"}}}
    after = Engine(vault, Policy(in_file), engine.assessor, engine.audit)
    assert after.policy.items["mail_key"].tier == "high" and not after.policy.items["mail_key"].api
    assert not vault.rules() and vault.get("mail_key") == KEY
    vault.set_rules("broken", {"item": {"tier": "gone"}, "clients": []})      # does not stop the broker from starting
    assert "broken" not in Engine(vault, Policy(POLICY), engine.assessor, engine.audit).policy.items


async def test_deleting_an_item_cancels_its_requests(site, vault, engine):
    phone = await signed_in(site, vault)
    waiting = engine.submit("claude", "derive", "ssn", LAST4, REASON)
    await settle(engine)
    early = engine.submit("claude", "derive", "ssn", LAST4, REASON)           # the model has not answered yet
    engine.delete_item("ssn")
    await settle(engine)
    assert (waiting.status, early.status) == ("denied", "denied") and not engine.waiting()
    await change(site, phone, "set", name="ssn", value=SSN)                   # an item in the file stays


# Attacks from the threat model
async def test_a_session_alone_cannot_change_values(site, vault):
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    begun = await post(site, "items/set/start", {"name": "ssn", "value": "999-99-9999"})
    await post(site, "items/set/finish", {"name": "ssn", "value": "999-99-9999", "id": begun["id"], "credential": Phone().sign(begun["options"])}, 403)
    await change(site, phone, "set", 403, start={"name": "ssn", "value": "one"}, name="ssn", value="two")   # not what was asked
    await change(site, phone, "set", 403, start={"name": "ssn", "value": "one"}, name="address", value="one")
    begun = await post(site, "items/delete/start", {"name": "ssn"})
    await post(site, "items/set/finish", {"name": "ssn", "value": "x", "id": begun["id"], "credential": phone.sign(begun["options"])}, 400)
    signin = await post(site, "login/start", {})
    await post(site, "items/set/finish", {"name": "ssn", "value": "x", "id": signin["id"], "credential": phone.sign(signin["options"])}, 400)
    assert vault.get("ssn") == SSN


async def test_strangers_cannot_block_sign_in(site, vault):
    phone = Phone()
    await enroll(site, vault, phone)
    for _ in range(1500):
        await post(site, "login/start", {})
    start = await post(site, "login/start", {})
    finish = {"id": start["id"], "credential": phone.sign(start["options"])}
    for changed in ("00" + start["id"][2:], start["id"][:-2] + "00", start["id"] + "00", "zz", None, "", 5):
        if changed != start["id"]:
            await post(site, "login/finish", {**finish, "id": changed}, 400)
    await post(site, "login/finish", finish)
    await post(site, "login/finish", finish, 400)   # works once


async def test_sign_in_expires(site, vault, monkeypatch):
    phone = Phone()
    await enroll(site, vault, phone)
    monkeypatch.setattr(approvals, "CHALLENGE_SECONDS", -5)
    await login(site, phone, 400)


async def test_removing_a_passkey_ends_its_session(site, vault, engine):
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    assert (await site.get("/api/state")).status_code == 200
    assert engine.audit.recent()[0]["event"] == "signed in" and phone.id.hex()[:12] in engine.audit.recent()[0]["detail"]
    vault.remove_passkey(phone.id.hex())
    assert (await site.get("/api/state")).status_code == 401


def test_lookalike_letters_are_shown():
    assert approvals.visible("p\u0430ypal \u041f\u0440\u0438\u0432\u0435\u0442 caf\u00e9") == "p\\u{430}ypal \u041f\u0440\u0438\u0432\u0435\u0442 caf\u00e9"


async def test_failed_passkeys_are_in_the_history(site, vault, engine):
    phone = Phone()
    await post(site, "enroll/start", {"code": "wrong"}, 403)
    await enroll(site, vault, phone)
    site.headers["X-Forwarded-For"] = "6.6.6.6, 203.0.113.9"     # Caddy puts the real one last
    for _ in range(30):
        await login(site, Phone(), 403)                          # strangers
    phone.flags = 0x01
    await login(site, phone, 403)                                # still recorded after all those
    phone.flags = 0x05
    await login(site, phone)
    events = engine.audit.recent()
    assert [e["event"] for e in events].count("unknown passkey refused") == approvals.MAX_FAILED
    assert [e["event"] for e in events[:2]] == ["signed in", "passkey refused"] and events[-1]["event"] == "wrong code for adding a passkey"
    assert all(json.loads(e["detail"])["address"] == "203.0.113.9" for e in events[:20])
    assert "not recorded" in events[2]["detail"] and phone.id.hex()[:12] in events[1]["detail"]


async def test_older_history(site, vault, engine):
    for n in range(250):
        engine.audit.write("event", n=n)
    assert (await site.get("/api/history?before=100")).status_code == 401
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    seen = (await site.get("/api/state")).json()["history"]
    while more := (await site.get(f"/api/history?before={seen[-1]['id']}")).json()["history"]:
        seen += more
    assert [e["id"] for e in seen] == list(range(252, 0, -1))
    for bad in ("", "?before=x", "?before=-1", "?before=" + "9" * 30):
        assert (await site.get("/api/history" + bad)).status_code == 400
