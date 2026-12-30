"""The whole web login with the real Pocket ID: link, passkey, consent, token, broker.

Set TRUST_POCKET_ID to the program (see LOGIN_URL in setup-trust.sh) and TRUST_BROWSER to run it.
"""
import asyncio, base64, hashlib, json, os, subprocess, sys
from pathlib import Path
from urllib.parse import parse_qs, urlencode, urlsplit

import httpx
import pytest
from playwright.async_api import async_playwright
from test_browser import FOUND
from test_remote import VIA_CADDY, hello, running
from test_web import INTERNET, LOGIN, MCP, WEB_POLICY

from broker import app
from broker.config import Config
from broker.policy import Policy
from broker.web import SCOPE, WebAccess

PROGRAM = os.environ.get("TRUST_POCKET_ID")
pytestmark = pytest.mark.skipif(not (PROGRAM and FOUND), reason="needs TRUST_POCKET_ID and a browser")
CALLBACK = "https://claude.ai/api/mcp/auth_callback"


async def test_login(tmp_path, vault, engine):
    sock = tmp_path / "s"
    (tmp_path / "key").write_text("k" * 64)
    # The same settings as setup-trust.sh writes, apart from the paths.
    setup = (Path(__file__).parent.parent / "setup-trust.sh").read_text()
    lines = setup.split('write_file "$ETC/login.env" 644 <<EOF\n')[1].split("\nEOF")[0].replace("$LOGIN_DOMAIN", LOGIN)
    env = {k: v.strip("'\"") for k, v in (x.split("=", 1) for x in lines.replace("/var/lib/trust-login", str(tmp_path)).split("\n"))}
    env |= {"ENCRYPTION_KEY_FILE": str(tmp_path / "key"), "UNIX_SOCKET": str(sock), "CLUSTER_PORT": "14140"}
    pocket = httpx.AsyncClient(transport=httpx.AsyncHTTPTransport(uds=str(sock)), base_url="http://login")

    started = []

    async def start(**extra):
        p = subprocess.Popen([PROGRAM], env={**env, **extra}, cwd=tmp_path, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(p)
        for _ in range(100):
            try:
                if (await pocket.get("/.well-known/jwks.json")).status_code == 200:   # 503 while starting
                    return p
            except httpx.HTTPError:
                pass
            await asyncio.sleep(0.1)
        raise AssertionError("Pocket ID did not start")

    try:
        p = await start(STATIC_API_KEY="provision-key-123456")
        out = subprocess.run([sys.executable, "-I", Path(__file__).parent.parent / "web/provision.py", sock, f"https://{MCP}/mcp"],
                             env={"PROVISION_KEY": "provision-key-123456"}, capture_output=True, text=True)
        assert out.returncode == 0, out.stderr
        made = json.loads(out.stdout)
        p.terminate(); p.wait()
        p = await start()
        link = subprocess.run([PROGRAM, "one-time-access-token", "owner"], env=env, cwd=tmp_path, capture_output=True, text=True)
        link = next(w for w in (link.stdout + link.stderr).split() if w.startswith(f"https://{LOGIN}/lc/"))
        async with async_playwright() as play:
            browser = await play.chromium.launch(executable_path=FOUND, chromium_sandbox=False)
            page = await (await browser.new_context()).new_page()
            done = asyncio.get_running_loop().create_future()

            async def serve(route):   # what Caddy does
                r, u = route.request, urlsplit(route.request.url)
                if r.url.startswith(CALLBACK):
                    done.done() or done.set_result(parse_qs(u.query))
                    return await route.fulfill(body="ok")
                if u.hostname != LOGIN:
                    return await route.abort()
                got = await pocket.request(r.method, u.path + (f"?{u.query}" if u.query else ""), content=r.post_data_buffer,
                                           headers={**await r.all_headers(), "host": LOGIN, "x-real-ip": "203.0.113.7"}, timeout=30)
                headers = {k: "\n".join(got.headers.get_list(k)) for k in got.headers
                           if k not in ("content-encoding", "content-length")}
                if r.is_navigation_request() and got.is_redirect:   # a redirect would escape this function
                    headers = {k: v for k, v in headers.items() if k == "set-cookie"} | {"content-type": "text/html"}
                    to = json.dumps(str(got.headers["location"]))
                    return await route.fulfill(body=f"<script>location.replace({to})</script>", headers=headers)
                await route.fulfill(status=got.status_code, body=got.content, headers=headers)
            await page.route("**/*", serve)
            cdp = await page.context.new_cdp_session(page)
            await cdp.send("WebAuthn.enable")
            key = await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
                "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
                "isUserVerified": True, "automaticPresenceSimulation": True}})

            async def press(*names, until):
                """Click whichever of these buttons shows up, until the condition holds."""
                for _ in range(24):
                    if await until():
                        return
                    for n in names:
                        b = page.get_by_role("button", name=n, exact=True)
                        if await b.count() and await b.first.is_visible() and await b.first.is_enabled():
                            await b.first.click()
                            break
                    await page.wait_for_timeout(250)
                shot = os.environ.get("TRUST_SHOT")
                if shot:
                    await page.screenshot(path=shot)
                raise AssertionError(f"stuck at {page.url}: " + (await page.inner_text("body"))[:600])

            async def credentials():
                return bool((await cdp.send("WebAuthn.getCredentials", {"authenticatorId": key["authenticatorId"]}))["credentials"])
            await page.goto(link)
            await press("Sign in", "Continue", until=lambda: signed_in(page))
            await page.goto(f"https://{LOGIN}/settings/account")
            await press("Add passkey", until=credentials)
            await page.wait_for_timeout(1000)   # let it be stored

            verifier = "v" * 64
            challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip("=")
            await page.goto(f"https://{LOGIN}/authorize?" + urlencode({
                "response_type": "code", "client_id": made["client_id"], "redirect_uri": CALLBACK, "state": "a-long-enough-state", "scope": SCOPE,
                "resource": f"https://{MCP}/mcp", "code_challenge": challenge, "code_challenge_method": "S256"}))

            async def finished(): return done.done()
            await press("Continue with passkey", "Continue to Claude", until=finished)
            await browser.close()
        assert "code" in done.result(), done.result()
        r = await pocket.post("/api/oidc/token", auth=(made["client_id"], made["secret"]), data={
            "grant_type": "authorization_code", "code": done.result()["code"][0], "redirect_uri": CALLBACK, "code_verifier": verifier})
        tokens = r.json()
        assert r.status_code == 200 and 590 < tokens["expires_in"] <= 600

        engine.policy = Policy(WEB_POLICY)
        engine.web = WebAccess(tmp_path / "web.json", tmp_path / "web-off")
        engine.web.on_file.write_text(json.dumps({"subject": made["subject"]}))
        config = Config("a.example.net", Path("/x"), Path("/x"), mcp_domain=MCP, login_domain=LOGIN, login_socket=str(sock))
        async with running(app.site(vault, engine, config)) as broker:
            assert (await hello(broker, tokens["access_token"], INTERNET)).status_code == 200
            assert (await hello(broker, tokens["access_token"], VIA_CADDY)).status_code == 200
            assert "refresh_token" in tokens
            again = await pocket.post("/api/oidc/token", auth=(made["client_id"], made["secret"]), data={
                "grant_type": "refresh_token", "refresh_token": tokens["refresh_token"]})
            assert (await hello(broker, again.json()["access_token"], INTERNET)).status_code == 200
            engine.web.turn_off()
            assert (await hello(broker, again.json()["access_token"], INTERNET)).status_code == 401
    finally:
        for p in started:
            p.terminate(); p.wait()
        await pocket.aclose()


async def signed_in(page):
    return await page.evaluate("fetch('/api/users/me').then((r) => r.ok)")
