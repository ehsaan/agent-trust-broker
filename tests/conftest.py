import asyncio, os

import pytest

from broker.assessor import Verdict
from broker.audit import Audit
from broker.engine import Engine
from broker.policy import Policy
from broker.vault import Vault

SSN, TOKEN, BORN = "123-45-6789", "tok_S3cr3t+Value/abc987", "1980-02-29"
ADDRESS = "12 Example Street\n1234 AB Utrecht\nNetherlands"
VALUES = {"ssn": SSN, "bank_token": TOKEN, "birth_date": BORN, "address": ADDRESS}
REASON = "The user asked for their account balance."
POLICY = {
    "items": {
        "ssn": {"tier": "high", "derive": {"last4": {}}, "api": [
            {"host": "tax.example.com", "methods": ["POST"], "path": "/file", "json_field": "ssn"}],
            "documents": True, "forms": [{"host": "form.example.com", "path": "/apply", "fields": ["Social security number"],
                                          "also": ["cdn.example.com"]}]},
        "bank_token": {"tier": "medium", "api": [
            {"host": "api.example.com", "methods": ["GET"], "path": "/v1/accounts/*", "header": "Authorization", "format": "Bearer {value}"},
            {"host": "api.example.com", "methods": ["GET"], "path": "/quiet", "header": "X-Key", "returns": "status"}]},
        "birth_date": {"tier": "high", "derive": {"age_over": {"tier": "low", "values": [18]}}},
        "address": {"tier": "medium", "documents": True, "forms": [{"host": "form.example.com", "path": "/**"}], "derive": {"country": {"tier": "low"}, "in_eu": {"tier": "low"}}},
        "empty": {"tier": "low", "derive": {"last4": {}}},
    },
    "clients": {
        "claude": {"items": ["*"], "actions": ["derive", "api_call", "fill_form", "fill_document"]},
        "limited": {"items": ["address"], "actions": ["derive"], "rate_per_hour": 2},
        "remote": {"items": ["*"], "actions": ["derive"], "always_approve": True},
    },
}


class FakeAssessor:
    def __init__(self, verdict="allow"):
        self.verdict, self.seen = verdict, []

    async def assess(self, facts, untrusted):
        self.seen.append((facts, untrusted))
        if isinstance(self.verdict, Exception):
            raise self.verdict
        return Verdict(self.verdict, 1, "test")


@pytest.fixture
def vault(tmp_path):
    v = Vault(tmp_path / "vault.db", os.urandom(32))
    for name, value in VALUES.items():
        v.set(name, value)
    return v


@pytest.fixture
def policy():
    return Policy(POLICY)


@pytest.fixture
def assessor():
    return FakeAssessor()


@pytest.fixture
def engine(vault, policy, assessor):
    return Engine(vault, policy, assessor, Audit(vault))


async def settle(engine):
    while engine.tasks:
        await asyncio.gather(*engine.tasks)
