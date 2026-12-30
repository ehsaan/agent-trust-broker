import base64, json, os, stat
from html import escape
from urllib.parse import quote

import pytest
from conftest import ADDRESS, SSN, TOKEN, VALUES

from broker.actions import derive
from broker.redact import redact, redact_response
from broker.vault import Vault, WrongKey


def test_vault(tmp_path):
    key, path = os.urandom(32), tmp_path / "v.db"
    v = Vault(path, key)
    v.set("ssn", SSN)
    assert Vault(path, key).get("ssn") == SSN and Vault(path, key, readonly=True).values() == {"ssn": SSN}
    assert SSN.encode() not in path.read_bytes() and stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(WrongKey):
        Vault(path, os.urandom(32))
    # Values cannot be swapped between items inside the file
    v.set("other", "x")
    v.db.execute("UPDATE sealed SET nonce=(SELECT nonce FROM sealed WHERE name='item:ssn'), "
                 "data=(SELECT data FROM sealed WHERE name='item:ssn') WHERE name='item:other'")
    with pytest.raises(Exception):
        v.get("other")


def test_tokens_and_codes(vault):
    old = vault.add_client("claude")
    new = vault.add_client("claude")
    assert vault.client_for(old) is None and vault.client_for(new) == "claude"
    assert vault.remove_client("claude") and vault.client_for(new) is None
    code = vault.new_enroll_code()
    assert vault.use_enroll_code(code) and not vault.use_enroll_code(code)
    assert not vault.use_enroll_code(vault.new_enroll_code(minutes=-1))


@pytest.mark.parametrize("shown", [
    SSN, "123456789", "123 45 6789", "123.45.6789", "1-2-3-4-5-6-7-8-9", quote(TOKEN, safe=""), TOKEN.upper(), TOKEN[::-1],
    TOKEN.encode().hex(), escape(ADDRESS), "1234 ab  utrecht", "12 example street",
    *(base64.b64encode(p + TOKEN.encode() + b"tail").decode() for p in (b"", b"u", b"us", b"user:")),
    base64.urlsafe_b64encode(TOKEN.encode()).decode()])
def test_redaction(shown):
    out = redact(f"before {shown} after", VALUES)
    assert "[" in out and shown not in out and out.startswith("before") and out.endswith("after")


def test_json_escapes_do_not_hide_values():
    hidden = '{"a": "' + "".join(f"\\u{ord(c):04x}" for c in SSN) + '", "n": 123456789}'
    out = redact_response(hidden, VALUES)
    assert "6789" not in out and json.dumps("ordinary") == redact_response('"ordinary"', VALUES)


def test_derive(monkeypatch):
    assert derive.last4(SSN) == "6789"
    assert derive.country("NL91 ABNA 0417 1643 00") == "NL" and derive.country(ADDRESS) == "Netherlands"
    assert derive.in_eu(ADDRESS) and not derive.in_eu("1 Road, London, United Kingdom")
    assert derive.age_over("1980-02-29", 18) and not derive.age_over("2020-01-01", 18)
    for fn, bad in ((derive.last4, "1234567"), (derive.country, "secret"), (derive.country, "Street 1\n1234 AB")):
        with pytest.raises(derive.CannotDerive) as e:
            fn(bad)
        assert bad not in str(e.value)
    with pytest.raises(derive.CannotDerive):
        derive.age_over("31/12/1990", 18)
