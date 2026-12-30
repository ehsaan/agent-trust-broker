import copy

import pytest
from conftest import POLICY

from broker.policy import Denied, Policy, PolicyError, check_url


def api(url, method="GET", body=None):
    return {"method": method, "url": url, "body": body}


@pytest.mark.parametrize("client,action,item,params", [
    ("nobody", "derive", "ssn", {"function": "last4", "argument": None}),
    ("claude", "read", "ssn", {}),
    ("claude", "derive", "nothing", {"function": "last4", "argument": None}),
    ("claude", "derive", "address", {"function": "last4", "argument": None}),
    ("claude", "derive", "birth_date", {"function": "age_over", "argument": 19}),
    ("claude", "derive", "birth_date", {"function": "age_over", "argument": True}),
    ("claude", "derive", "ssn", {"function": "last4", "argument": 3}),
    ("limited", "derive", "ssn", {"function": "last4", "argument": None}),
    ("limited", "api_call", "address", api("https://api.example.com/v1/accounts/1")),
    ("claude", "api_call", "bank_token", api("https://evil.com/v1/accounts/1")),
    ("claude", "api_call", "bank_token", api("https://api.example.com.evil.com/v1/accounts/1")),
    ("claude", "api_call", "bank_token", api("https://api.example.com/v1/transfers")),
    ("claude", "api_call", "bank_token", api("https://api.example.com/v1/accounts/")),
    ("claude", "api_call", "bank_token", api("https://api.example.com/v1/accounts/1/close")),
    ("claude", "api_call", "bank_token", api("https://api.example.com/v1/accounts/1", "POST")),
    ("claude", "api_call", "bank_token", api("https://api.example.com/v1/accounts/1", body={})),
    ("claude", "api_call", "ssn", api("https://tax.example.com/file", "POST")),
    ("claude", "api_call", "ssn", api("https://tax.example.com/file", "POST", {"ssn": "x"})),
])
def test_not_listed_is_denied(policy, client, action, item, params):
    with pytest.raises(Denied):
        policy.evaluate(client, action, item, params)


@pytest.mark.parametrize("url", [
    "http://a.com/", "https://u:p@a.com/", "https://a.com:8443/", "https://a.com/../x", "https://a.com/%2e%2e/x",
    "https://a.com//x", "https://a.com/a\\b", "https://a.com/#x", "https://a.com/a b", "https://a.com/\n", "ftp://a",
    "https://a.com:x/", "https://", "https://xn--é.com/", None, 5])
def test_bad_urls(url):
    with pytest.raises(Denied):
        check_url(url)


def test_allowed(policy):
    d = policy.evaluate("claude", "api_call", "bank_token", api("https://api.example.com/v1/accounts/7?a=b"))
    assert (d.tier, d.dest) == ("medium", "GET https://api.example.com/v1/accounts/*")
    assert policy.evaluate("claude", "derive", "ssn", {"function": "last4", "argument": None}).tier == "high"
    assert policy.evaluate("claude", "derive", "birth_date", {"function": "age_over", "argument": 18}).tier == "low"


@pytest.mark.parametrize("path,value", [
    (("items", "ssn", "tier"), "lo"), (("items", "ssn", "tire"), "low"),
    (("items", "ssn", "derive"), {"reveal": {}}), (("items", "birth_date", "derive"), {"age_over": {}}),
    (("items", "ssn", "api", 0, "host"), "*.example.com"), (("items", "ssn", "api", 0, "host"), "10.0.0.1"),
    (("items", "ssn", "api", 0, "header"), "X"), (("items", "bank_token", "api", 0, "header"), "Host"),
    (("items", "bank_token", "api", 0, "format"), "none"), (("clients", "claude", "actions"), ["all"]),
    (("clients", "claude", "always_approve"), "no"), (("clients", "claude", "items"), ["typo"])])
def test_mistakes_in_the_policy_are_errors(path, value):
    data = copy.deepcopy(POLICY)
    target = data
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    with pytest.raises(PolicyError):
        Policy(data)
