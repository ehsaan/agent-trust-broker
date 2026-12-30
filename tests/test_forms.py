"""Blank forms that the owner uploads, and a web chat that fills one in."""
import io, json, re

import httpx
import pytest
from conftest import SSN, settle
from pypdf import PdfReader, PdfWriter
from test_approvals import Phone, enroll, login, post, site  # noqa: F401
from test_documents import make_pdf
from test_remote import hello
from test_web import INTERNET, http, token, web  # noqa: F401

from broker import uploads
from broker.policy import Policy
from broker.worker import Worker
from browser_worker.__main__ import create
from browser_worker.sessions import Browser
from test_web import WEB_POLICY


@pytest.fixture
def worker(engine):
    engine.worker = Worker("", httpx.ASGITransport(create(Browser())))   # PDFs need no browser


async def upload(site, data, name="tax form.pdf", status=200, **kw):  # noqa: F811
    r = await site.post("/api/forms/add", params={"name": name}, content=data, **kw)
    assert r.status_code == status, r.text
    return r.json()


async def test_web_chat_fills_the_owners_form(site, http, vault, engine, worker):  # noqa: F811
    clients = {**WEB_POLICY["clients"], "web": {"items": ["ssn"], "actions": ["fill_document"], "web": True}}
    engine.policy = Policy({**WEB_POLICY, "clients": clients})
    phone, login_token = Phone(), token()
    await enroll(site, vault, phone)
    await login(site, phone)
    await upload(site, make_pdf(hostile=True))
    first = await hello(http, login_token, INTERNET)
    headers, seen = {**INTERNET, "Mcp-Session-Id": first.headers["mcp-session-id"]}, []

    async def tool(tool_name, /, **args):
        r = await hello(http, login_token, headers, {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                                                     "params": {"name": tool_name, "arguments": args}})
        text = r.text if r.text.startswith("{") else next(x[6:] for x in r.text.splitlines() if x.startswith("data: {"))
        seen.append(text)
        out = json.loads(text)["result"]
        return out["content"][0]["text"] if out.get("isError") else out["structuredContent"]

    # Claude's sandbox can send a file itself, from any address, but only while web access is on.
    anyone = {**INTERNET, "X-Trust-Remote": "upload"}
    address = (await tool("document_upload", name="a.pdf"))["address"]
    path = address.removeprefix("https://mcp.example.net")
    assert re.fullmatch(r"/documents/[A-Za-z0-9_-]{32}", path)   # what Caddy lets through
    engine.web.turn_off()
    assert (await http.put(path, headers=anyone, content=make_pdf())).status_code == 401
    engine.web.off_file.unlink()
    r = await http.put(path, headers=anyone, content=make_pdf())
    assert r.status_code == 200 and [f["name"] for f in r.json()["fields"]] == ["ssn", "year"]
    assert engine.uploads.get("web", r.json()["document"]) and len(engine.uploads.owned()) == 1   # only the owner's
    assert (await http.put(path, headers=anyone, content=make_pdf())).status_code == 404   # works once
    local = "/documents/" + engine.uploads.ticket("claude", "b.pdf")
    assert (await http.put(local, headers=anyone, content=make_pdf())).status_code == 404  # not from a web chat
    assert (await http.put(local, content=make_pdf())).status_code == 200                  # still good on this machine
    for method, where in (("POST", "/mcp"), ("GET", path), ("PUT", "/mcp")):
        r = await http.request(method, where, headers={**anyone, "Authorization": f"Bearer {login_token}"})
        assert r.status_code == 401

    listed = (await tool("list_documents"))["documents"]
    assert [(d["name"], d["fields"]) for d in listed] == [("tax form.pdf", 2)]
    id = listed[0]["document_id"]
    assert [f["name"] for f in (await tool("list_documents", document_id=id))["fields"]] == ["ssn", "year"]
    assert "unknown" in await tool("list_documents", document_id="x")

    from broker import app
    app.WAIT, wait = 0.3, app.WAIT
    try:
        r = await tool("fill_document", reason="The user asked to fill in this form.", document_id=id,
                       fields={"ssn": "ssn"}, text={"year": "2026"})
    finally:
        app.WAIT = wait
    assert r["status"] == "waiting_for_owner"
    start = await post(site, "approve/start", {"request": r["request_id"]})
    await post(site, "approve/finish", {"id": start["id"], "credential": phone.sign(start["options"])})
    await settle(engine)
    assert (await tool("get_result", request_id=r["request_id"]))["status"] == "completed"
    got = await site.get(f"/api/documents/{r['request_id']}")
    assert PdfReader(io.BytesIO(got.content)).get_fields()["ssn"]["/V"] == "123456789" and b"evil" not in got.content
    assert SSN not in str(seen) and "123456789" not in str(seen)

    await post(site, "forms/delete", {"id": id})
    assert (await tool("list_documents"))["documents"] == []
    events = [e["event"] for e in engine.audit.recent()]
    assert events.count("forms listed") == 1      # asked twice; once an hour is enough
    assert {"upload address given", "form received", "form fields read", "form deleted"} <= set(events)


async def test_upload_checks(site, vault, engine, worker, monkeypatch):  # noqa: F811
    await upload(site, make_pdf(), status=401)
    await post(site, "forms/delete", {"id": "x"}, 401)
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    await upload(site, make_pdf(), status=403, headers={"Origin": "https://evil.example"})
    await upload(site, b"not a pdf", status=400)
    blank = PdfWriter()
    blank.add_blank_page(100, 100)
    out = io.BytesIO()
    blank.write(out)
    assert "scan" in (await upload(site, out.getvalue(), status=400))["error"]
    from broker import approvals
    monkeypatch.setattr(approvals, "MAX_BYTES", 1000)
    await upload(site, b"x" * 1001, status=413)
    assert not engine.uploads.owned()
    await post(site, "forms/delete", {"id": "x"}, 404)


def test_owner_and_agents_do_not_mix():
    u = uploads.Uploads()
    mine = u.add({"client": "claude", "name": "a"}, b"a")
    form = u.add_owned("b", b"b", [])
    assert list(u.owned()) == [form] and not u.remove_owned(mine)
    assert u.get("claude", form)["data"] == u.get("web", form)["data"] == b"b"
    for _ in range(uploads.MAX_OWNER + 2):
        u.add_owned("c", b"c", [])
    assert len(u.owned()) == uploads.MAX_OWNER and u.get("claude", mine)
