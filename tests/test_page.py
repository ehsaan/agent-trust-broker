"""The approval page itself, in a real browser with a simulated passkey."""
import io, os

import pytest
from conftest import REASON, SSN, settle
from playwright.async_api import async_playwright
from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DecodedStreamObject, FloatObject, NameObject, NumberObject, TextStringObject
from test_approvals import DOMAIN, LAST4, site  # noqa: F401
from test_browser import FOUND
from test_documents import N, make_pdf
from test_preview import FakeWorker, edit

from broker import engine as engine_module



def demo_form():
    def change(w):
        page, form = w.pages[0], w._root_object["/AcroForm"]
        font = form["/DR"]["/Font"].raw_get("/Helv")
        page[NameObject("/Resources")] = N(Font=N(Helv=font))
        text = DecodedStreamObject()
        text.set_data(b"BT /Helv 16 Tf 50 360 Td (Tax form) Tj /Helv 9 Tf 0 -36 Td (Social security number) Tj 0 -50 Td (Year) Tj ET "
                      b"50 300 200 20 re 50 250 200 20 re S")
        page[NameObject("/Contents")] = w._add_object(text)
        spy = w._add_object(N(Type=NameObject("/Annot"), Subtype=NameObject("/Widget"), T=TextStringObject("spy"), FT=NameObject("/Tx"),
                              F=NumberObject(2), Rect=ArrayObject(map(FloatObject, (50, 100, 250, 120))), DA=TextStringObject("/Helv 12 Tf 0 g")))
        page["/Annots"].append(spy)
        form["/Fields"].append(spy)
        w.add_blank_page(400, 400)
    return edit(make_pdf(), change)


pytestmark = pytest.mark.skipif(not FOUND, reason="no browser installed")


async def test_owner_uses_the_page(site, vault, engine, monkeypatch):  # noqa: F811
    async with async_playwright() as play:
        browser = await play.chromium.launch(executable_path=FOUND, chromium_sandbox=False)
        page = await browser.new_page()
        errors = []
        page.on("pageerror", lambda e: errors.append(str(e)))

        async def serve(route):
            r = route.request
            got = await site.request(r.method, r.url, content=r.post_data_buffer, headers=await r.all_headers())
            await route.fulfill(status=got.status_code, body=got.content, headers=dict(got.headers))
        await page.route("**/*", serve)
        cdp = await page.context.new_cdp_session(page)
        await cdp.send("WebAuthn.enable")
        await cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
            "protocol": "ctap2", "transport": "internal", "hasResidentKey": True, "hasUserVerification": True,
            "isUserVerified": True, "automaticPresenceSimulation": True}})
        page.on("dialog", lambda d: d.accept())
        page.set_default_timeout(6000)

        async def says(text):
            await page.wait_for_function("(t) => document.getElementById('message').textContent.includes(t)", arg=text)

        await page.goto(f"https://{DOMAIN}/")
        await page.evaluate("document.querySelectorAll('details').forEach((d) => { d.open = true; })")
        await page.fill("#enroll [name=code]", vault.new_enroll_code())
        await page.fill("#enroll [name=label]", "Phone")
        await page.click("#enroll button")
        await says("Passkey added")
        await page.click("#login")
        card = page.locator("#items .card", has_text="empty:")
        await card.get_by_role("button", name="Add value").click()
        await card.locator("textarea").fill("first value")
        await card.get_by_role("button", name="Save").click()
        await says("Saved empty")
        assert vault.get("empty") == "first value"
        await page.locator("#items .card", has_text="empty:").get_by_role("button", name="Delete").click()
        await says("Deleted empty")
        assert "empty" not in vault.names()

        # A new item, with an API and a web form.
        await page.fill("#additem [name=name]", "mail_key")
        await page.fill("#additem [name=description]", "Mail service")
        await page.fill("#additem [name=value]", "sk-Fake-998877")
        await page.select_option("#additem [name=tier]", "medium")
        assert await page.locator("#agents input:checked").evaluate_all("(all) => all.map((c) => c.value)") == ["claude", "remote"]
        await page.uncheck("#agents input[value=remote]")
        await page.check("#additem [name=last4]")
        await page.click("#addapi")
        await page.fill(".api [name=host]", "not a domain")
        await page.fill(".api [name=path]", "/v1/*")
        await page.fill(".api [name=methods]", "get, post")
        await page.click("#addsite")
        await page.fill(".site [name=host]", "www.example.com")
        await page.fill(".site [name=path]", "/apply/*")
        await page.fill(".site [name=fields]", "API key, Key")
        await page.click("#addsite")
        await page.locator(".site").nth(1).get_by_role("button", name="Remove").click()
        await page.evaluate("last = {}; refresh()")     # as after signing in again: nothing typed or ticked is lost
        assert not await page.is_checked("#agents input[value=remote]")
        await page.get_by_role("button", name="Save item").click()
        await says("host must be one full domain name")
        await page.fill(".api [name=host]", "api.mail.example")
        if folder := os.environ.get("TRUST_SCREENSHOTS"):
            await page.set_viewport_size({"width": 420, "height": 900})
            await page.locator("#adding").screenshot(path=f"{folder}/add.png")
        await page.get_by_role("button", name="Save item").click()
        await says("Added mail_key")
        added = engine.policy.items["mail_key"]
        assert vault.get("mail_key") == "sk-Fake-998877" and added.clients == ("claude",) and added.tier == "medium"
        assert added.api[0].methods == ("GET", "POST") and added.api[0].format == "Bearer {value}" and list(added.derive) == ["last4"]
        assert [f.fields for f in added.forms] == [("api key", "key")] and not added.documents
        assert await page.input_value("#additem [name=value]") == "" and await page.locator("#uses fieldset").count() == 0
        await page.locator("#items .card", has_text="mail_key:").get_by_role("button", name="Delete").click()
        await says("Deleted mail_key")
        assert "mail_key" not in engine.policy.items

        r = engine.submit("claude", "derive", "ssn", LAST4, REASON)
        await settle(engine)
        await page.evaluate("refresh()")
        await page.get_by_role("button", name="Approve").click()
        await says("Approved")
        await settle(engine)
        assert r.result == {"result": {"answer": SSN[-4:]}}

        async def fake(*a, **k): return {"status": 200}
        monkeypatch.setattr(engine_module.api, "run", fake)
        url = "https://api.example.com/v1/accounts/1?from=may"
        engine.submit("claude", "api_call", "bank_token", {"method": "GET", "url": url, "body": None}, REASON)
        await settle(engine)
        await page.evaluate("refresh()")
        box = page.locator("#waiting label.check")
        assert f"may do exactly this without asking, if the local review allows it: GET {url}" in await box.inner_text()
        await box.locator("input").check()
        await page.get_by_role("button", name="Approve").click()
        await page.locator("#grants", has_text="Until").wait_for()
        assert url in await page.locator("#grants").inner_text() and "NaN" not in await page.locator("#grants").inner_text()
        await page.locator("#grants").get_by_role("button", name="Revoke").click()
        await says("Revoked")
        assert not engine.vault.grants()

        # A form is shown before it is approved, with a mark where the private value goes.
        engine.worker = FakeWorker()
        engine.submit("claude", "fill_document", ["ssn"], {"document": "tax form.pdf"}, REASON, {
            "name": "a.pdf", "pdf": demo_form(), "fields": {"ssn": "ssn", "spy": "ssn"}, "text": {"year": "2026"}})
        await settle(engine)
        await page.evaluate("refresh()")
        await page.locator(".paper img").wait_for()
        await page.wait_for_selector(".mark")
        paper, mark = await page.locator(".paper").bounding_box(), await page.locator(".mark").bounding_box()
        assert abs((mark["y"] - paper["y"]) / paper["height"] - .2) < .02 and await page.locator(".mark").inner_text() == "your ssn"
        assert await page.evaluate("document.querySelector('.paper img').naturalWidth") == 1200
        assert "Not visible on any page: \"spy\"" in await page.locator(".preview").inner_text()
        await page.get_by_role("button", name="Next page").click()
        await page.wait_for_function("() => document.querySelector('.preview').textContent.includes('Page 2 of 2')")
        assert await page.locator(".mark").count() == 0
        await page.get_by_role("button", name="Previous page").click()
        await page.wait_for_selector(".mark")
        if folder := os.environ.get("TRUST_SCREENSHOTS"):
            await page.set_viewport_size({"width": 420, "height": 900})
            await page.locator("#waiting").screenshot(path=f"{folder}/preview.png")
        await page.get_by_role("button", name="Deny").click()
        await says("Denied")

        # On a phone, the answer to an upload is visible next to the button, which is far down the page.
        await page.set_viewport_size({"width": 390, "height": 500})
        blank = PdfWriter()
        blank.add_blank_page(100, 100)
        blank.write(scan := io.BytesIO())
        for name, data, answer in (("scan.pdf", scan.getvalue(), "it may be a scan"), ("tax form.pdf", make_pdf(), "Uploaded tax form.pdf")):
            await page.set_input_files("#addform input", {"name": name, "mimeType": "application/pdf", "buffer": data})
            await page.evaluate("document.querySelector('#addform button').scrollIntoView({ block: 'end' })")
            await page.click("#addform button")
            await says(answer)
            assert await page.evaluate("scrollY") > 100
            assert await page.evaluate("""(() => { const r = document.getElementById('message').getBoundingClientRect();
                return document.elementFromPoint(r.x + r.width / 2, r.y + r.height / 2)?.id; })()""") == "message"
        if folder := os.environ.get("TRUST_SCREENSHOTS"):
            await page.screenshot(path=f"{folder}/upload.png")
        assert [f["name"] for f in engine.uploads.owned().values()] == ["tax form.pdf"]

        # Older events stay on the page when new ones arrive.
        for n in range(230):
            engine.audit.write("event", n=n)
        await page.evaluate("refresh()")
        cards, total = page.locator("#history .card"), lambda: engine.audit.recent(1)[0]["id"]
        assert await cards.count() == 100
        await page.click("#older")
        await page.wait_for_selector("#history .card:nth-child(200)")
        engine.audit.write("newest")
        await page.evaluate("refresh()")
        assert await cards.count() == 201 and "newest" in await cards.first.inner_text()
        while await page.locator("#older").is_visible():
            before = await cards.count()
            await page.click("#older")
            await page.wait_for_selector(f"#history .card:nth-child({before + 1})")
        assert await cards.count() == total()
        for n in range(150):                       # more than one page at once: no hidden gap
            engine.audit.write("event", n=n)
        await page.evaluate("refresh()")
        assert await cards.count() == 100 and await page.locator("#older").is_visible() and not errors
        await browser.close()
