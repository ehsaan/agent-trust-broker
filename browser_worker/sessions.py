"""Browser sessions. Error messages here reach the agent and the log, so they never include
Playwright's own text: it quotes the value that was being typed."""
import asyncio, hashlib, json, re, secrets, time
from urllib.parse import urlsplit

from playwright.async_api import Error, async_playwright

from .fit import DoesNotFit, fit
from .proxy import Proxy, dial

MAX_SESSIONS = 6
MAX_ACTIONS = 300
IDLE_SECONDS = 20 * 60   # longer than an approval may take
MAX_SECONDS = 60 * 60
# Once a private value is filled in, stored values are masked in what the agent sees. Text that the agent supplied
# would then show which guesses are right, so a session that holds a private value allows only this much of it.
MAX_TYPED, MAX_TYPED_DIGITS = 4000, 200
ARGS = ["--force-webrtc-ip-handling-policy=disable_non_proxied_udp", "--disable-quic",
        "--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1"]   # only the proxy looks up names

# Runs in the page. Describes form fields the way the owner should see them.
JS = """
const clean = (s) => (s || "").replace(/\\s+/g, " ").trim().slice(0, 200);
const words = (n) => { const c = n.cloneNode(true);
  c.querySelectorAll("input,select,textarea,button,script,style").forEach((x) => x.remove()); return c.textContent; };
const label = (e) => clean((e.getAttribute("aria-labelledby") || "").split(/\\s+/).filter(Boolean)
    .map((i) => document.getElementById(i)).filter(Boolean).map(words).join(" "))
  || clean(e.getAttribute("aria-label")) || clean([...(e.labels || [])].map(words).join(" "))
  || clean(e.placeholder) || clean(e.title) || clean(e.name) || clean(e.id) || "(no label)";
const shown = (e) => e.checkVisibility({ opacityProperty: true, visibilityProperty: true })
  && e.getBoundingClientRect().width > 1 && e.getBoundingClientRect().height > 1;
"""
ONE = "(e) => {" + JS + """
  const type = e.tagName === "INPUT" ? e.type : e.tagName.toLowerCase();
  return { label: label(e), type, usable: shown(e) && !e.disabled && !e.readOnly, max: e.maxLength > 0 ? e.maxLength : null };
}"""
OTHERS = "(skip) => {" + JS + """
  const out = [];
  for (const e of document.querySelectorAll("input,select,textarea,[contenteditable]")) {
    if (skip.includes(e) || ["hidden", "submit", "button", "image", "reset"].includes(e.type)) continue;
    let value = ["checkbox", "radio"].includes(e.type) ? (e.checked ? "selected" : "")
      : e.tagName === "SELECT" ? [...e.selectedOptions].map((o) => o.text).join(", ")
      : "value" in e ? e.value : e.textContent;
    if (!value) continue;
    if (e.type === "radio") value = "selected: " + clean(e.value);
    out.push({ field: label(e), value: value + (shown(e) ? "" : " (not visible on the page)") });
  }
  return out;
}"""
CHANGES_FORM = """(e) => !!e.closest(`label,select,option,textarea,[contenteditable],[role=checkbox],[role=radio],
  [role=switch],[role=option],[role=combobox],[role=slider],[role=spinbutton],[role=textbox]`)
  || !!e.closest("input:not([type=submit]):not([type=button]):not([type=image])")"""
TEXT_TYPES = {"text", "password", "tel", "email", "number", "search", "url", "date", "textarea"}


class WorkerError(Exception):
    """The message is shown to the agent, so it must not contain a value."""


class Session:
    def __init__(self, context, page, proxy):
        self.context, self.page, self.proxy = context, page, proxy
        self.lock = asyncio.Lock()
        self.created = self.used = time.time()
        self.actions = 0
        self.filled: list[tuple] = []   # (element, ref, item) still on the page
        self.had_secret = False
        self.document = None            # the page that was filled in; it stays locked
        self.typed = self.digits = 0

    def count(self, text: str):
        self.typed += len(text)
        self.digits += sum(c.isdigit() for c in text)

    def check_typed(self):
        """Depends only on how much was typed, never on whether it matches a stored value."""
        if self.typed > MAX_TYPED or self.digits > MAX_TYPED_DIGITS:
            raise WorkerError("too much text was typed in this session to use private values in it. "
                              "Open the page again, and type only what the form needs")

    async def _document(self):
        return await self.page.evaluate("() => performance.timeOrigin")   # differs for each page load

    async def locked(self) -> bool:
        """The owner approved the form as it was, so it stays locked until another page has loaded,
        also while the filled fields are hidden or replaced."""
        if self.document is None:
            return False
        try:
            if await self._document() == self.document:
                return True
        except Error:
            return True   # not certain, so locked
        self.document = None
        return False

    async def on_page(self):
        """Forget filled fields that are gone."""
        still = []
        for entry in self.filled:
            try:
                if await entry[0].evaluate("(e) => e.isConnected"):
                    still.append(entry)
            except Error:
                pass
        self.filled = still

    def find(self, ref: str):
        if not isinstance(ref, str) or not re.fullmatch(r"(f\d{1,4})?e\d{1,6}", ref):
            raise WorkerError("invalid ref; use one from the last snapshot, such as e12")
        return self.page.locator(f"aria-ref={ref}")

    async def settle(self):
        try:
            await self.page.wait_for_timeout(300)
            await self.page.wait_for_load_state("domcontentloaded", timeout=15000)
            await self.page.wait_for_load_state("networkidle", timeout=2500)
        except Error:
            pass

    async def view(self) -> dict:
        await self.on_page()
        for attempt in range(3):   # the page may be moving on
            try:
                text = await self.page.aria_snapshot(mode="ai", timeout=10000)
                title = await self.page.title()
                break
            except Error:
                if attempt == 2:
                    raise WorkerError("the page could not be read; try browser_snapshot again") from None
                await self.settle()
        return {"url": self.page.url, "title": title, "snapshot": mask(text, {r: i for _, r, i in self.filled}),
                "blocked_hosts": sorted(self.proxy.blocked)}

    async def describe(self, refs: list[str]) -> tuple[dict, list]:
        """What the owner approves: the page, the fields to fill, and everything else in the form."""
        self.check_typed()
        await self.on_page()   # forget fields of an earlier page
        fields, elements = [], []
        for ref in refs:
            try:
                element = await self.find(ref).element_handle(timeout=3000)
                if await element.owner_frame() != self.page.main_frame:
                    raise WorkerError("secrets cannot be put in an embedded frame")
                info = await element.evaluate(ONE)
            except Error:
                raise WorkerError(f"{ref} is not on the page; take a new snapshot") from None
            if info["type"] not in TEXT_TYPES or not info["usable"]:
                raise WorkerError(f"{ref} is not a visible text field that can be filled")
            fields.append({"ref": ref, **info})
            elements.append(element)
        earlier = [e for e, _, _ in self.filled]
        try:
            handle = await self.page.evaluate_handle("(all) => all", elements + earlier)
            others = await handle.evaluate(OTHERS)
        except Error:
            raise WorkerError("the page changed; take a new snapshot") from None
        others += [{"field": (await e.evaluate(ONE))["label"], "value": f"[{item}]"}
                   for e, r, item in self.filled if r not in refs]
        page = {"page": self.page.url, "fields": fields, "others": others}
        page["print"] = hashlib.sha256(json.dumps(page, sort_keys=True).encode()).hexdigest()
        return page, elements


def mask(snapshot: str, filled: dict[str, str]) -> str:
    """Hide the contents of filled fields, whatever their length."""
    out, deeper_than = [], None
    for line in snapshot.split("\n"):
        indent = len(line) - len(line.lstrip())
        if deeper_than is not None and indent > deeper_than:
            continue
        deeper_than = None
        m = re.search(r"\[ref=((?:f\d+)?e\d+)\]", line)
        if m and m[1] in filled:
            line, deeper_than = f"{line[:m.end()]}: '[{filled[m[1]]}]'", indent
        out.append(line)
    return "\n".join(out)


class Browser:
    def __init__(self, executable: str | None = None, sandbox: bool = True, dial=dial, **context_options):
        self.executable, self.sandbox, self.dial = executable, sandbox, dial
        self.context_options = context_options
        self.sessions: dict[str, Session] = {}
        self.driver = self.browser = None
        self.starting = asyncio.Lock()

    async def start(self):
        async with self.starting:
            if self.browser and self.browser.is_connected():
                return
            for id in list(self.sessions):
                await self.close(id)
            try:
                self.driver = self.driver or await async_playwright().start()
                self.browser = await self.driver.chromium.launch(
                    executable_path=self.executable, chromium_sandbox=self.sandbox, args=ARGS)
            except Error:
                raise WorkerError("the browser could not start; the owner should check: journalctl -u trust-worker") from None

    async def stop(self):
        for id in list(self.sessions):
            await self.close(id)
        if self.browser:
            await self.browser.close()
        if self.driver:
            await self.driver.stop()

    async def close(self, id: str):
        if s := self.sessions.pop(id, None):
            s.proxy.stop()
            try:
                await s.context.close()
            except Error:
                pass

    async def sweep(self):
        now = time.time()
        for id, s in list(self.sessions.items()):
            if now > s.used + IDLE_SECONDS or now > s.created + MAX_SECONDS:
                await self.close(id)

    def get(self, id) -> Session:
        s = self.sessions.get(id)
        if s is None:
            raise WorkerError("this browser session has ended; open the page again")
        s.used = time.time()
        s.actions += 1
        if s.actions > MAX_ACTIONS:
            raise WorkerError("too many actions in this session")
        return s

    async def open(self, url: str, hosts: list[str]) -> dict:
        await self.sweep()
        await self.start()
        if len(self.sessions) >= MAX_SESSIONS:
            raise WorkerError("too many open browser sessions; close one first")
        allowed = {h.lower() for h in hosts}
        proxy = Proxy(allowed, self.dial)
        # Chromium skips the proxy for local addresses unless told not to.
        context = await self.browser.new_context(
            proxy={"server": await proxy.start(), "bypass": "<-loopback>"}, service_workers="block",
            accept_downloads=False, **self.context_options)

        async def guard(route):   # a second check; the proxy is the real one
            u = urlsplit(route.request.url)
            if u.scheme in ("data", "blob") or (u.scheme == "https" and (u.hostname or "") in allowed):
                await route.continue_()
            else:
                proxy._block(u.hostname or u.scheme)
                await route.abort()
        await context.route("**/*", guard)
        page = await context.new_page()
        context.on("page", lambda other: asyncio.ensure_future(other.close()))   # no pop-ups
        id = secrets.token_urlsafe(18)
        self.sessions[id] = s = Session(context, page, proxy)
        s.count(url)
        async with s.lock:
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=30000)
            except Error:
                await self.close(id)
                raise WorkerError("the page did not load. Hosts that are not in the policy are blocked: "
                                  + (", ".join(sorted(proxy.blocked)) or "none so far")) from None
            await s.settle()
            return {"session": id, **await s.view()}

    async def act(self, id: str, op: str, ref: str | None = None, text: str | None = None) -> dict:
        s = self.get(id)
        async with s.lock:
            did = None
            if op != "snapshot":
                target = s.find(ref)
                try:
                    locked = await s.locked()
                    info = await target.evaluate(ONE, timeout=3000)
                    changes = op == "type" or await target.evaluate(CHANGES_FORM, timeout=3000)
                    if locked and changes:
                        raise WorkerError("the owner approved this form as it was, so it cannot be changed now. "
                                          "You can click buttons and links")
                    if op == "type":
                        s.count(text)
                        if s.had_secret:
                            s.check_typed()
                    if op == "click":
                        await target.click(timeout=8000)
                    elif info["type"] == "select":
                        await target.select_option(label=text, timeout=5000)
                    else:
                        await target.fill(text, timeout=5000)
                except Error:
                    raise WorkerError(f"could not {op} {ref}; take a new snapshot and check it") from None
                did = info["label"] if info["label"] != "(no label)" else ref
                await s.settle()
            return {**await s.view(), "did": did, "had_secret": s.had_secret}

    async def describe(self, id: str, refs: list[str]) -> dict:
        s = self.get(id)
        async with s.lock:
            return {**(await s.describe(refs))[0], "had_secret": s.had_secret}

    async def fill(self, id: str, print: str, values: dict[str, list[str]]) -> dict:
        """values: ref -> [item name, value]. Only if the page is still what the owner approved."""
        s = self.get(id)
        async with s.lock:
            page, elements = await s.describe(list(values))
            if page["print"] != print:
                raise WorkerError("the page changed after the request was made, so nothing was filled")
            try:
                texts = [fit(values[f["ref"]][1], f["max"], f["type"] == "textarea") for f in page["fields"]]
            except DoesNotFit:
                raise WorkerError("a stored value does not fit in its field, so nothing was filled") from None
            try:
                s.document = await s._document()
            except Error:
                raise WorkerError("the page changed; take a new snapshot") from None
            s.had_secret = True
            for field, element, value in zip(page["fields"], elements, texts):
                s.filled.append((element, field["ref"], values[field["ref"]][0]))   # before filling: fail closed
                try:
                    await element.fill(value, timeout=5000)
                except Error:
                    raise WorkerError(f"the field {field['label']!r} did not accept the value") from None
            return {"filled": [f["label"] for f in page["fields"]]}
