import itertools

import pytest
from conftest import REASON, SSN, TOKEN, VALUES, settle

from broker import engine as engine_module
from broker.engine import next_step
from broker.policy import Denied, Policy

LAST4 = {"function": "last4", "argument": None}
COUNTRY = {"function": "country", "argument": None}


def test_the_model_can_only_make_it_stricter():
    strict = {"run": 0, "ask": 1, "deny": 2}
    for tier, always, granted in itertools.product(("low", "medium", "high"), (True, False), (True, False)):
        base = strict[next_step(tier, always, granted, "allow")]
        for verdict in ("escalate", "deny", "", "ALLOW", "nonsense"):
            assert strict[next_step(tier, always, granted, verdict)] >= max(base, 1)
        if tier == "high" or always or (tier == "medium" and not granted):
            assert base == 1


async def test_low_tier_runs(engine):
    r = engine.submit("claude", "derive", "address", COUNTRY, REASON)
    assert await engine.outcome("claude", r.id, 5) == {
        "request_id": r.id, "status": "completed", "result": {"answer": "Netherlands"}}


async def test_high_tier_waits_then_runs_once(engine):
    r = engine.submit("claude", "derive", "ssn", LAST4, REASON)
    await settle(engine)
    assert (await engine.outcome("claude", r.id))["status"] == "waiting_for_owner"
    engine.approve(r.id, r.hash(), True)
    with pytest.raises(Denied):
        engine.approve(r.id, r.hash(), True)
    await settle(engine)
    assert (await engine.outcome("claude", r.id))["result"] == {"answer": "6789"}
    assert engine.vault.grants() == []  # high tier is never remembered
    assert engine.submit("claude", "derive", "ssn", LAST4, REASON)
    await settle(engine)
    assert len(engine.waiting()) == 1


async def test_medium_tier_is_remembered_only_for_that_destination(engine, monkeypatch):
    async def fake(*a, **k): return {"status": 200}
    monkeypatch.setattr(engine_module.api, "run", fake)
    accounts = {"method": "GET", "url": "https://api.example.com/v1/accounts/1", "body": None}
    r = engine.submit("claude", "api_call", "bank_token", accounts, REASON)
    await settle(engine)
    engine.approve(r.id, r.hash(), True)
    await settle(engine)
    again = engine.submit("claude", "api_call", "bank_token", accounts, REASON)
    other = engine.submit("claude", "api_call", "bank_token", {**accounts, "url": "https://api.example.com/quiet"}, REASON)
    await settle(engine)
    assert (again.status, other.status) == ("completed", "waiting_for_owner")


@pytest.mark.parametrize("verdict,status", [("deny", "denied"), ("escalate", "waiting_for_owner"),
                                            (RuntimeError(SSN), "failed")])
async def test_review_outcomes(engine, assessor, verdict, status, caplog):
    assessor.verdict = verdict
    r = engine.submit("claude", "derive", "address", COUNTRY, REASON)
    await settle(engine)
    assert r.status == status and SSN not in caplog.text


async def test_always_approve(engine):
    r = engine.submit("remote", "derive", "address", COUNTRY, REASON)
    await settle(engine)
    assert r.status == "waiting_for_owner"


async def test_altered_expired_and_foreign_requests(engine):
    params = dict(LAST4)
    r = engine.submit("claude", "derive", "ssn", params, REASON)
    signed = r.hash()
    params["function"] = "country"
    assert r.hash() == signed  # the caller cannot change it afterwards
    await settle(engine)
    with pytest.raises(Denied):
        await engine.outcome("remote", r.id)
    r.params["function"] = "other"
    with pytest.raises(Denied):
        engine.approve(r.id, signed, False)
    r.expires = 1
    with pytest.raises(Denied):
        engine.approve(r.id, r.hash(), False)
    assert r.status == "expired"


async def test_limits(engine):
    for _ in range(2):
        engine.submit("limited", "derive", "address", COUNTRY, REASON)
    with pytest.raises(Denied, match="this hour"):
        engine.submit("limited", "derive", "address", COUNTRY, REASON)
    with pytest.raises(Denied, match="reason"):
        engine.submit("claude", "derive", "ssn", LAST4, "please")
    with pytest.raises(Denied, match="no value"):
        engine.submit("claude", "derive", "empty", LAST4, REASON)
    await settle(engine)


async def test_model_and_log_never_get_values(engine, assessor, tmp_path):
    # An agent that somehow knows a value must not get it written to the log.
    with pytest.raises(Denied):
        engine.submit("claude", "derive", "123456789", LAST4, f"SSN is {SSN}")
    engine.submit("claude", "derive", "ssn", LAST4, f"The number is 123 45 6789 and {TOKEN}")
    await settle(engine)
    facts = str([f for f, _ in assessor.seen]) + str(engine.list_items("claude"))
    disk = b"".join(p.read_bytes() for p in tmp_path.iterdir())
    for value in [*VALUES.values(), "123 45 6789", "123456789"]:
        assert value not in facts and value.encode() not in disk
    assert engine.audit.recent()


# Attacks from the threat model
async def test_remembering_ends_with_the_value_or_token(engine):
    vault, grant = engine.vault, ("claude", "bank_token", "x")
    for undo in (lambda: vault.set("bank_token", "new"), lambda: vault.delete("bank_token"), lambda: vault.add_client("claude")):
        vault.grant(*grant)
        undo()
        assert not vault.granted(*grant)


async def test_documents_are_never_remembered(engine):
    for n in (1, 2):
        t = f"Letter {n}: {{{{address}}}}"
        r = engine.submit("claude", "fill_document", ["address"], {"template": t}, REASON, {"name": "t", "template": t})
        await settle(engine)
        assert r.status == "waiting_for_owner"
        engine.approve(r.id, r.hash(), True)
        await settle(engine)
    first = next(iter(engine.documents))
    for n in range(12):
        other = engine_module.Request("other", "fill_document", ["address"], {}, REASON, r.decision)
        engine._keep(other, "x", b"")
    assert first in engine.documents and len(engine.documents) == 2 + engine_module.MAX_DOCUMENTS


async def test_refusals_cannot_push_out_the_history(engine):
    engine.audit.write("important")
    for _ in range(150):
        with pytest.raises(Denied):
            engine.submit("limited", "derive", "nope", LAST4, REASON)
    events = [e["event"] for e in engine.audit.recent()]
    assert "important" in events and events.count("refused") == engine_module.MAX_REFUSED


async def test_remember_covers_one_exact_request_for_30_days(engine, monkeypatch):
    async def fake(*a, **k): return {"status": 200}
    monkeypatch.setattr(engine_module.api, "run", fake)

    async def ask(url, method="GET", body=None):
        r = engine.submit("claude", "api_call", "bank_token", {"method": method, "url": url, "body": body}, REASON)
        await settle(engine)
        return r
    url = "https://api.example.com/v1/accounts/1?from=may"
    r = await ask(url)
    engine.approve(r.id, r.hash(), True)
    await settle(engine)
    assert (await ask(url)).status == "completed"
    for other in ("https://api.example.com/v1/accounts/2?from=may", url + "x", "https://api.example.com/v1/accounts/1"):
        assert (await ask(other)).status == "waiting_for_owner"
    engine.vault.db.execute("UPDATE grants SET created=created-30*24*3600")
    assert (await ask(url)).status == "waiting_for_owner" and engine.vault.grants() == []
    # An address that holds a stored value is not written down.
    r = await ask(f"https://api.example.com/v1/accounts/1?q={SSN}")
    engine.approve(r.id, r.hash(), True)
    await settle(engine)
    assert engine.vault.grants() == []


@pytest.mark.parametrize("setting,asks", [({}, True), ({"remember_sending": True}, False)])
async def test_sending_is_remembered_only_if_the_policy_says_so(engine, monkeypatch, setting, asks):
    async def fake(*a, **k): return {"status": 200}
    monkeypatch.setattr(engine_module.api, "run", fake)
    engine.policy = Policy({"clients": {"claude": {"items": ["*"], "actions": ["api_call"]}}, "items": {"bank_token": {
        "tier": "medium", "api": [{"host": "push.example.com", "methods": ["POST"], "path": "/send", "json_field": "token", **setting}]}}})
    for n in (1, 2):
        r = engine.submit("claude", "api_call", "bank_token",
                          {"method": "POST", "url": "https://push.example.com/send", "body": {"message": f"Build {n}"}}, REASON)
        await settle(engine)
        if n == 1 or asks:
            assert r.status == "waiting_for_owner" and engine.can_remember(r) != asks
            engine.approve(r.id, r.hash(), True)
            await settle(engine)
        assert r.status == "completed"


async def test_forms_are_never_remembered(engine):
    page = {"page": "https://form.example.com/apply", "fields": [{"item": "address", "field": "Address"}]}
    engine.policy.items["address"] = Policy({"items": {"address": {"tier": "medium", "forms": [
        {"host": "form.example.com", "path": "/apply", "fields": ["Address"]}]}}}).items["address"]
    d = engine.policy.evaluate("claude", "fill_form", "address", page)
    assert d.always_approve and d.grant is None
