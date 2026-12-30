"""The picture of a form that the owner sees before approving."""
import base64, io, json, subprocess, sys, zlib
from pathlib import Path

import pytest
from conftest import REASON, SSN, VALUES, settle
from pypdf import PdfReader, PdfWriter
from pypdf.generic import ArrayObject, FloatObject, NameObject, NumberObject
from test_approvals import Phone, enroll, login, site  # noqa: F401
from test_documents import b64, make_pdf

from broker.policy import Denied
from browser_worker import pdf, preview
from browser_worker.sessions import WorkerError

ROOT = Path(__file__).parent.parent


def edit(data, change):
    w = PdfWriter(clone_from=PdfReader(io.BytesIO(data)))
    change(w)
    out = io.BytesIO()
    w.write(out)
    return out.getvalue()


async def show(data, page=None, values=None, secret=("ssn",)):
    return await pdf.run({"op": "preview", "pdf": b64(data), "values": values or {}, "secret": list(secret), "page": page})


def pixels(png):
    """Dark pixels as (x, y), in parts of the whole."""
    raw = base64.b64decode(png)
    width, height = int.from_bytes(raw[16:20]), int.from_bytes(raw[20:24])
    data, step = zlib.decompress(raw[raw.index(b"IDAT") + 4:-16]), width * 3 + 1
    return [(x / width, y / height) for y in range(height) for x in range(0, width) if data[y * step + 1 + x * 3] < 100]


async def test_shows_the_agents_text_but_no_private_value():
    empty, filled = await show(make_pdf()), await show(make_pdf(), values={"year": "2026"})
    assert not pixels(empty["png"]) and (dark := pixels(filled["png"]))
    assert all(.125 <= x <= .625 and .325 <= y <= .375 for x, y in dark)      # inside the year field
    assert filled["marks"] == [{"field": "ssn", "x": .125, "y": .2, "w": .5, "h": .05}]


@pytest.mark.parametrize("turn,crop,mark", [
    (90, None, (.75, .125, .05, .5)), (180, None, (.375, .75, .5, .05)), (270, None, (.2, .375, .05, .5)),
    (0, (0, 200, 400, 400), (.125, .4, .5, .1))])
async def test_marks_on_turned_and_cut_pages(turn, crop, mark):
    def change(w):
        w.pages[0].rotation = turn
        if crop:
            w.pages[0].cropbox.lower_left, w.pages[0].cropbox.upper_right = crop[:2], crop[2:]
    m = (await show(edit(make_pdf(), change)))["marks"][0]
    assert (m["x"], m["y"], m["w"], m["h"]) == pytest.approx(mark, abs=.01)


@pytest.mark.parametrize("key,value", [("/F", NumberObject(2)), ("/F", NumberObject(32)), ("/Rect", ArrayObject(map(FloatObject, (900, 900, 999, 920)))),
                                       ("/Rect", ArrayObject(map(FloatObject, (50, 50, 51, 51)))), ("/Rect", ArrayObject())])
async def test_hidden_fields_are_reported(key, value):
    def change(w): w.pages[0]["/Annots"][0].get_object()[NameObject(key)] = value
    out = await show(edit(make_pdf(), change))
    assert out["seen"] == out["marks"] == out["private_pages"] == [] and out["page"] == 1


async def test_opens_at_the_page_with_private_values():
    def change(w):
        w.insert_blank_page(400, 400, 0)
        w.add_blank_page(50_000, 10)
    data = edit(make_pdf(), change)
    out = await show(data)
    assert (out["page"], out["pages"], out["private_pages"]) == (2, 3, [2]) and out["marks"]
    assert (await show(data, 1))["marks"] == [] and (await show(data, 3))["png"]
    for bad in (4, -1):
        with pytest.raises(WorkerError):
            await show(data, bad)
    with pytest.raises(WorkerError):
        await show(b"%PDF-1.7\n" + b"[" * 1000)


def test_the_process_gives_up_its_rights():
    """What a PDF that takes over PDFium could still do."""
    attempts = {
        "open": "open('/etc/hostname')", "write": "open('/tmp/x', 'w')", "network": "socket.socket()",
        "local socket": "socket.socket(socket.AF_UNIX)", "program": "os.posix_spawn('/bin/true', ['true'], {})", "fork": "os.fork()",
        "thread": "threading.Thread(target=int).start()", "signal": "os.kill(os.getppid(), 0)",
        "memory of others": "libc_call(310, os.getppid(), 0, 0, 0, 0, 0)", "trace": "libc_call(101, 16, os.getppid(), 0, 0)",
        "undo": "libc_call(157, 22, 0, 0, 0, 0)"}
    code = ("import ctypes, json, os, socket, sys, threading\nfrom browser_worker import preview\nlibc = ctypes.CDLL(None, use_errno=True)\n"
            "def libc_call(*a):\n    if libc.syscall(*map(ctypes.c_long, a)) < 0: raise OSError(ctypes.get_errno())\n"
            "preview.lock()\nout = {}\nfor name, what in json.load(sys.stdin).items():\n"
            "    try: eval(what); out[name] = 'ALLOWED'\n    except (OSError, RuntimeError): out[name] = 'refused'\nprint(json.dumps(out), flush=True)")
    r = subprocess.run([sys.executable, "-c", code], input=json.dumps(attempts), capture_output=True, text=True, cwd=ROOT, timeout=20)
    assert json.loads(r.stdout) == dict.fromkeys(attempts, "refused"), r.stderr


async def test_no_preview_without_the_limits(monkeypatch):
    monkeypatch.setattr(preview.platform, "machine", lambda: "other")
    with pytest.raises(OSError):
        preview.draw(make_pdf(), [], None)


class FakeWorker:
    def __init__(self): self.jobs = []
    async def call(self, path, **data):
        self.jobs.append((path, data))
        return await pdf.run({"op": path.removeprefix("pdf/"), **data})


async def test_owner_sees_what_is_approved(site, vault, engine):  # noqa: F811
    engine.worker, data = FakeWorker(), make_pdf()
    r = engine.submit("claude", "fill_document", ["ssn"], {"document": "a.pdf"}, REASON,
                      {"name": "a.pdf", "pdf": data, "fields": {"ssn": "ssn"}, "text": {"year": "2026"}})
    await settle(engine)
    url = f"/api/preview/{r.id}"
    assert (await site.get(url)).status_code == (await site.get(url + "/1")).status_code == 401
    phone = Phone()
    await enroll(site, vault, phone)
    await login(site, phone)
    assert (await site.get(url + "/1")).status_code == 404
    out = (await site.get(url)).json()
    assert out["marks"][0]["item"] == "ssn" and out["unseen"] == [] and "png" not in out
    image = await site.get(url + "/1")
    assert image.headers["content-type"] == "image/png" and image.content.startswith(b"\x89PNG")
    assert not any(v in str(engine.worker.jobs) for v in (*VALUES.values(), "123456789"))
    assert (await site.get(url + "?page=x")).status_code == 400 and (await site.get("/api/preview/other")).status_code == 400
    engine.approve(r.id, r.hash(), False)
    await settle(engine)
    assert base64.b64decode(engine.worker.jobs[0][1]["pdf"]) == base64.b64decode(engine.worker.jobs[-1][1]["pdf"]) == data
    with pytest.raises(Denied):
        await engine.preview(r.id, None)
    assert SSN.replace("-", "").encode() in engine.documents[r.id]["data"]
