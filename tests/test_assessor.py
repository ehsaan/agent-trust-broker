import json

import httpx
import pytest

from broker.assessor import Assessor

GOOD = {"verdict": "allow", "risk": 1, "reasons": "fine"}


def make(answer=GOOD, digests=("d", "d"), status=200, pin="d", error=None):
    left = list(digests)

    def handle(request):
        if request.url.path == "/api/tags":
            return httpx.Response(200, json={"models": [{"name": "m", "digest": left.pop(0)}]})
        if error:
            raise error
        content = answer if isinstance(answer, str) else json.dumps(answer)
        return httpx.Response(status, json={"message": {"content": content}})
    return Assessor("http://o", "m", pin, 1, httpx.MockTransport(handle))


async def test_allow():
    assert (await make().assess({}, {})).verdict == "allow"
    assert (await make({**GOOD, "verdict": "deny"}).assess({}, {})).verdict == "deny"


@pytest.mark.parametrize("kwargs", [
    {"answer": "not json"}, {"answer": "[]"}, {"answer": {"verdict": "allow"}}, {"answer": {**GOOD, "verdict": "yes"}},
    {"answer": {**GOOD, "risk": "1"}}, {"answer": {**GOOD, "risk": 99}}, {"answer": {**GOOD, "risk": 5}}, {"status": 500},
    {"digests": ("x", "d")}, {"digests": ("d", "x")}, {"pin": ""}, {"error": httpx.ReadTimeout("slow")},
    {"error": httpx.ConnectError("down")}])
async def test_anything_wrong_escalates(kwargs):
    assert (await make(**kwargs).assess({}, {})).verdict == "escalate"


async def test_too_long_escalates():
    assert (await make().assess({}, {"body": "x" * 5000})).verdict == "escalate"
