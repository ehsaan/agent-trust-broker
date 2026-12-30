"""Agents on other machines, as Caddy passes their requests on."""
import asyncio, socket
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
import uvicorn
from conftest import POLICY

from broker import app
from broker.config import Config
from broker.policy import Policy, PolicyError

DOMAIN = "mcp.example.net"
VIA_CADDY = {"X-Trust-Remote": "1", "X-Forwarded-Proto": "https", "Host": DOMAIN}
HELLO = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
    "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}}


@asynccontextmanager
async def running(site):
    s = socket.create_server(("127.0.0.1", 0))
    server = uvicorn.Server(uvicorn.Config(site, log_level="error"))
    task = asyncio.create_task(server.serve(sockets=[s]))
    while not server.started:
        await asyncio.sleep(0.01)
    async with httpx.AsyncClient(base_url=f"http://127.0.0.1:{s.getsockname()[1]}") as c:
        yield c
    server.should_exit = True
    await task


@pytest.fixture
async def http(vault, engine):
    engine.policy = Policy({**POLICY, "clients": {**POLICY["clients"], "laptop": {
        "items": ["address"], "actions": ["derive", "fill_document"], "remote": True}}})
    config = Config("a.example.net", Path("/x"), Path("/x"), mcp_domain=DOMAIN)
    async with running(app.site(vault, engine, config)) as c:
        yield c


async def hello(http, token, headers={}, message=HELLO):
    return await http.post("/mcp", json=message, headers={
        "Authorization": f"Bearer {token}", "Accept": "application/json, text/event-stream", **headers})


async def test_only_remote_clients_work_from_elsewhere(http, vault):
    laptop, claude = vault.add_client("laptop"), vault.add_client("claude")
    assert (await hello(http, laptop, VIA_CADDY)).status_code == 200
    assert (await hello(http, claude, VIA_CADDY)).status_code == 401
    assert (await hello(http, claude, {**VIA_CADDY, "X-Trust-Remote": ""})).status_code == 401
    assert (await hello(http, "tb_wrong", VIA_CADDY)).status_code == 401
    assert (await http.post("/mcp", headers=VIA_CADDY)).status_code == 401
    assert (await hello(http, claude)).status_code == 200                       # on this machine
    assert (await hello(http, laptop, {**VIA_CADDY, "Host": "evil.example"})).status_code == 421
    assert (await http.put("/documents/unknown", headers=VIA_CADDY, content=b"x")).status_code == 404
    vault.remove_client("laptop")
    assert (await hello(http, laptop, VIA_CADDY)).status_code == 401


async def test_upload_address_is_the_public_one(http, vault):
    laptop = vault.add_client("laptop")
    r = await hello(http, laptop, VIA_CADDY)
    session = {**VIA_CADDY, "Mcp-Session-Id": r.headers["mcp-session-id"]}
    r = await hello(http, laptop, session, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": "document_upload", "arguments": {"name": "a.pdf"}}})
    assert f"https://{DOMAIN}/documents/" in r.text


def test_remote_must_be_true_or_false():
    with pytest.raises(PolicyError):
        Policy({"clients": {"a": {"items": ["*"], "actions": [], "remote": "yes"}}})
