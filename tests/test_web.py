"""Web access: which logins count, and that it can be turned off."""
import json, os, re, shutil, subprocess, time
from pathlib import Path

import httpx2
import pytest
from conftest import POLICY, REASON, settle
from cryptography.hazmat.primitives.asymmetric import rsa
from joserfc import jwt as jose
from joserfc.jwk import RSAKey
from test_approvals import Phone, enroll, login, post, site  # noqa: F401
from test_remote import HELLO, VIA_CADDY, hello, running

from broker import app
from broker.config import Config
from broker.policy import Denied, Policy, PolicyError
from broker.web import SCOPE, WebAccess
from broker import web as web_module

MCP, LOGIN = "mcp.example.net", "login.example.net"
INTERNET = {**VIA_CADDY, "X-Trust-Remote": "web"}
KEY = RSAKey.import_key(rsa.generate_private_key(65537, 2048))
CLAIMS = {"iss": f"https://{LOGIN}", "aud": [f"https://{MCP}/mcp"], "sub": "owner-id", "client_id": "claude-web", "scope": SCOPE}
WEB_POLICY = {**POLICY, "clients": {**POLICY["clients"],
              "laptop": {"items": ["address"], "actions": ["derive"], "remote": True},
              "web": {"items": ["address"], "actions": ["derive", "fill_document"], "web": True}}}
COUNTRY = {"function": "country", "argument": None}


def token(key=KEY, **changes):
    claims = {**CLAIMS, "exp": int(time.time()) + 600, "iat": int(time.time()), **changes}
    return jose.encode({"alg": "RS256", "kid": "k", "typ": "at+jwt"}, claims, key)


@pytest.fixture
def web(tmp_path, engine):
    engine.web = WebAccess(tmp_path / "web.json", tmp_path / "web-off")
    engine.web.on_file.write_text('{"subject": "owner-id"}')
    engine.policy = Policy(WEB_POLICY)
    return engine.web


@pytest.fixture
async def http(vault, engine, web, monkeypatch):
    keys = {"keys": [{**KEY.as_dict(private=False), "kid": "k", "alg": "RS256", "use": "sig"}]}
    monkeypatch.setattr(web_module.httpx2, "AsyncHTTPTransport",
                        lambda **_: httpx2.MockTransport(lambda _: httpx2.Response(200, json=keys)))
    config = Config("a.example.net", Path("/x"), Path("/x"), mcp_domain=MCP, login_domain=LOGIN)
    async with running(app.site(vault, engine, config)) as c:
        yield c


async def test_only_the_right_login_counts(http, vault):
    assert (await hello(http, token(), INTERNET)).status_code == 200
    other = RSAKey.import_key(rsa.generate_private_key(65537, 2048))
    for bad in (token(sub="someone"), token(client_id="other"), token(iss="https://evil.example"), token(scope="openid"),
                token(aud=[f"https://{LOGIN}"]), token(aud="claude-web"), token(exp=int(time.time()) - 60), token(other),
                token().rsplit(".", 1)[0] + ".", "x"):
        assert (await hello(http, bad, INTERNET)).status_code == 401, bad
    for name in ("claude", "laptop", "web"):   # broker tokens are not accepted from the internet
        assert (await hello(http, vault.add_client(name), INTERNET)).status_code == 401
    assert (await hello(http, vault.add_client("web"))).status_code == 401   # a web client has no token at all
    assert (await http.put("/documents/x", headers=INTERNET, content=b"x")).status_code == 401


async def test_claude_can_find_the_login(http):
    r = await http.post("/mcp", headers=INTERNET, json=HELLO)
    where = re.search(r'resource_metadata="([^"]+)"', r.headers["www-authenticate"])[1]
    assert r.status_code == 401 and where.startswith(f"https://{MCP}/.well-known/")
    about = (await http.get(where.removeprefix(f"https://{MCP}"), headers=INTERNET)).json()
    assert about["resource"] == f"https://{MCP}/mcp" and about["scopes_supported"] == [SCOPE]
    assert [s.rstrip("/") for s in about["authorization_servers"]] == [f"https://{LOGIN}"]


async def test_always_asks_and_off_stops_everything(http, web, engine, vault):
    r = engine.submit("web", "derive", "address", COUNTRY, REASON)
    local = engine.submit("claude", "derive", "ssn", {"function": "last4", "argument": None}, REASON)
    await settle(engine)
    assert r.status == "waiting_for_owner"   # low tier, but from the web
    valid = token()
    assert (await hello(http, valid, INTERNET)).status_code == 200
    web.turn_off()
    assert (await hello(http, valid, INTERNET)).status_code == 401
    with pytest.raises(Denied):
        engine.approve(r.id, r.hash(), False)
    assert (r.status, local.status) == ("denied", "waiting_for_owner")
    assert (await hello(http, vault.add_client("claude"))).status_code == 200


@pytest.mark.parametrize("content", ["", "{}", "[]", '{"subject": ""}', '{"subject": null}'])
def test_a_damaged_file_means_off(web, content):
    web.on_file.write_text(content)
    assert not web.on


def test_policy():
    p = Policy({**POLICY, "clients": {"w": {"items": ["*"], "actions": ["derive"], "web": True, "always_approve": False}}})
    assert p.clients["w"].always_approve
    one = {"items": ["*"], "actions": [], "web": True}
    for clients in ({"a": one, "b": one}, {"a": {**one, "remote": True}}, {"a": {**one, "web": "yes"}}):
        with pytest.raises(PolicyError):
            Policy({**POLICY, "clients": clients})


async def test_button(site, vault, engine, web):  # noqa: F811
    await post(site, "web/off", {}, 401)
    assert web.on
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    assert (await site.get("/api/state")).json()["web"] is None   # this test site has no login domain
    await post(site, "web/off", {})
    assert not web.on and web.off_file.stat().st_mode & 0o777 == 0o600


STUBS = {
    "systemctl": '''echo "$*" >> "$T/log"
[[ -e $T/broken-$1 ]] && exit 1
now=""; for a; do [[ $a == --now ]] && now=1; done
for u in "$@"; do case $u in trust-login.*)
  case $1 in
    is-active) [[ -e $T/active ]]; exit ;; is-enabled) [[ -e $T/enabled ]]; exit ;;
    restart) touch "$T/active" ;; enable) touch "$T/enabled" ;; stop) rm -f "$T/active" ;;
    disable) rm -f "$T/enabled"; [[ -z $now ]] || rm -f "$T/active" ;;
  esac ;; esac; done; exit 0''',
    "curl": '''for a; do last=$a; done
case $last in
  http://login/*) [[ -e $T/active ]] ;;
  *openid-configuration) echo '{"issuer": "https://login.example.net"}' ;;
  *) [[ -e $T/caddy/trust.d/login.caddy ]] ;;
esac''',
    "getent": "exit 0", "sleep": "exit 0", "install": 'for a; do last=$a; done; : > "$last"', "id": "echo 0"}


@pytest.fixture
def switch(tmp_path):
    """web-access.sh with its folders moved and systemd replaced. Caddy, if installed, is real."""
    t = tmp_path / "t"
    for d in ("bin", "etc", "state", "run", "caddy/trust.d", "app/web"):
        (t / d).mkdir(parents=True)
    script = (Path(__file__).parent.parent / "web/web-access.sh").read_text()
    for name, d in (("APP", "app"), ("ETC", "etc"), ("STATE", "state"), ("CADDY", "caddy"), ("RUN", "run")):
        script, n = re.subn(rf"(?m)^{name}=/.*$", f"{name}={t / d}", script)
        assert n == 1
    script = script.replace("[[ $EUID -eq 0 ]]", "true")
    (t / "web.sh").write_text(script)
    for name, body in STUBS.items():
        (t / "bin" / name).write_text("#!/bin/bash\n" + body + "\n")
        (t / "bin" / name).chmod(0o755)
    if not shutil.which("caddy"):
        (t / "bin/caddy").write_text("#!/bin/bash\n")
        (t / "bin/caddy").chmod(0o755)
    (t / "app/web/provision.py").write_text(
        'import os, json\nassert os.environ["PROVISION_KEY"]\nprint(json.dumps({"client_id": "claude-web", "subject": "s1", "secret": "S3"}))')
    (t / "caddy/Caddyfile").write_text(f"import {t}/caddy/trust.d/*.caddy\n")
    (t / "etc/policy.yaml").write_text("")

    def settings(access):
        (t / "etc/trust.env").write_text(f"WEB_ACCESS={access}\nMCP_DOMAIN={MCP}\nLOGIN_DOMAIN={LOGIN}\nMCP_PORT=8090\n"
                                         "MCP_ALLOW=private_ranges\nWEB_ALLOW=160.79.104.0/21\nTRUST_USER=u\n")

    def run(*args, code=0):
        r = subprocess.run(["bash", t / "web.sh", *args], capture_output=True, text=True, timeout=50,
                           env={"PATH": f"{t}/bin:{os.environ['PATH']}", "T": str(t), "HOME": str(t)})
        assert r.returncode == code, r.stdout + r.stderr
        return r.stdout + r.stderr

    def state():
        sites = (t / "caddy/trust.d/mcp.caddy").read_text()
        return {"broker": (t / "etc/web.json").exists() and not (t / "state/web-off").exists(), "caddy": "@web" in sites,
                "login": (t / "caddy/trust.d/login.caddy").exists(), "pocket": (t / "active").exists() or (t / "enabled").exists()}
    settings("yes")
    return type("Switch", (), {"run": staticmethod(run), "state": staticmethod(state), "settings": staticmethod(settings), "t": t})


ON, OFF = dict.fromkeys(("broker", "caddy", "login", "pocket"), True), dict.fromkeys(("broker", "caddy", "login", "pocket"), False)


def test_switch(switch):
    out = switch.run("apply")   # first installation
    assert switch.state() == ON and "S3" in out and json.loads((switch.t / "etc/web.json").read_text()) == {"subject": "s1"}
    assert not (switch.t / "run/trust-login.env").exists()   # the admin key is gone
    switch.run("off")
    assert switch.state() == OFF
    switch.run("apply")         # an update does not turn it on again
    assert switch.state() == OFF
    assert "OFF" in switch.run("status")
    switch.run("on")
    assert switch.state() == ON
    (switch.t / "state/web-off").touch()   # the button on the approval site
    assert not switch.state()["broker"]
    switch.run("apply")
    assert switch.state() == OFF
    switch.settings("no")
    assert "WEB_ACCESS" in switch.run("on", code=1)
    assert switch.state() == OFF


def test_off_goes_on_after_a_failure_and_reports_it(switch):
    switch.run("on")
    (switch.t / "broken-restart").touch()   # Caddy does not restart
    out = switch.run("off", code=1)
    assert "FAIL" in out and switch.state() == OFF
    (switch.t / "broken-restart").unlink()
    switch.run("on")
    (switch.t / "caddy/Caddyfile").write_text("not valid {")
    if shutil.which("caddy"):
        assert "FAIL" in switch.run("off", code=1) and switch.state() == OFF
        switch.run("on", code=1)            # and a failed 'on' ends up off
        assert switch.state() == OFF
