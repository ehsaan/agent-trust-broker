"use strict";
const $ = (id) => document.getElementById(id);
const say = (text) => { $("message").textContent = text; };

// Everything is added as text, never as HTML: much of it was written by agents.
function el(tag, text, className) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = text;
  if (className) e.className = className;
  return e;
}
function button(text, className, action) {
  const b = el("button", text, className);
  b.type = "button";
  b.onclick = () => attempt(b, action);
  return b;
}
async function attempt(b, action) {
  b.disabled = true; say("");
  try { await action(); } catch (e) { say(e.name === "NotAllowedError" ? "Cancelled." : e.message); }
  b.disabled = false;
}
async function call(path, data) {
  const r = await fetch("/api/" + path, data === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(data) });
  const out = await r.json();
  if (r.status === 401) show(false);
  if (!r.ok) throw new Error(out.error);
  return out;
}
async function usePasskey(kind, data) {
  const start = await call(kind + "/start", data);
  const credential = await navigator.credentials.get({
    publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(start.options) });
  return call(kind + "/finish", { ...data, id: start.id, credential: credential.toJSON() });
}

function show(signedIn) {
  $("signin").hidden = signedIn; $("home").hidden = !signedIn; $("logout").hidden = !signedIn;
}

function requestCard(r) {
  const card = el("div", undefined, "card");
  card.append(el("h3", `${r.client} wants to use ${r.item}`));
  const list = el("dl");
  const add = (name, value, cls) => list.append(el("dt", name), el("dd", value, cls));
  add("Sensitivity", r.tier, r.tier === "high" ? "high" : "");
  add("Allowed by rule", r.dest);
  // Form fields read better as lines than as JSON.
  const line = (f) => `${JSON.stringify(f.field)}: ${f.item ? `your ${f.item}` : JSON.stringify(f.value)}`;
  const names = { page: "Page", fields: "Will be filled in", others: "Already in the form, not checked by the broker" };
  for (const [k, v] of Object.entries(r.params)) {
    if (v === null || (Array.isArray(v) && !v.length)) continue;
    const lines = Array.isArray(v) && v.every((f) => f && typeof f === "object" && "field" in f);
    add(names[k] || `Request: ${k}`, lines ? v.map(line).join("\n") : typeof v === "string" ? v : JSON.stringify(v, null, 2), "agent");
  }
  if (r.action === "fill_form") add("If you approve", "The agent can submit this form as shown. The website receives the real values.");
  add("Reason given by the agent (not verified)", r.reason, "agent");
  add("Local review", `${r.review.verdict}${r.review.risk === null ? "" : `, risk ${r.review.risk} of 10`}. ${r.review.reasons}`);
  add("Expires", new Date(r.expires * 1000).toLocaleTimeString());
  card.append(list);
  if (r.action === "fill_document" && r.params.document) card.append(formPreview(r));
  let remember;
  if (r.can_remember) {
    const label = el("label", undefined, "check");
    remember = el("input"); remember.type = "checkbox";
    label.append(remember, el("span", `Remember for 30 days: ${r.client} may do exactly this without asking, if the local review allows it: ${r.covers}`
      + (r.sends ? ". What it sends can be different each time" : "")));
    card.append(label);
  }
  const row = el("div", undefined, "row");
  row.append(
    button("Approve", "", async () => {
      await usePasskey("approve", { request: r.id, remember: !!remember?.checked });
      await refresh(); say("Approved.");
    }),
    button("Deny", "bad", async () => { await call("deny", { request: r.id }); await refresh(); say("Denied."); }));
  card.append(row);
  return card;
}

// The form as the agent sent it, with its text filled in. Boxes show where private values will go.
function formPreview(r) {
  const box = el("div", undefined, "preview"), row = el("div", undefined, "row"), state = el("p", "Loading the form...");
  const paper = el("div", undefined, "paper"), note = el("p", undefined, "high");
  const load = async (page) => {
    try {
      const p = await call(`preview/${encodeURIComponent(r.id)}?page=${page || ""}`), image = el("img");
      image.alt = `Page ${p.page} of the form`;
      image.src = `/api/preview/${encodeURIComponent(r.id)}/${p.page}`;
      paper.replaceChildren(image, ...p.marks.map((m) => {
        const mark = el("div", `your ${m.item}`, "mark");
        for (const [side, size] of [["left", m.x], ["top", m.y], ["width", m.w], ["height", m.h]]) mark.style[side] = `${size * 100}%`;
        return mark;
      }));
      state.textContent = `Page ${p.page} of ${p.pages}. ` + (p.private_pages.length
        ? `Your private values go on page ${p.private_pages.join(", ")}, in the marked places.` : "");
      note.textContent = p.unseen.length ? `Not visible on any page: ${p.unseen.map((f) => JSON.stringify(f)).join(", ")}. `
        + "A hidden field can be a trick. Deny this if you did not expect it." : "";
      const turn = (label, n) => { const b = button(label, "quiet", () => load(n)); b.disabled = n < 1 || n > p.pages; return b; };
      row.replaceChildren(...(p.pages > 1 ? [turn("Previous page", p.page - 1), turn("Next page", p.page + 1)] : []));
    } catch (e) {
      paper.replaceChildren(); state.textContent = "";
      note.textContent = `The form cannot be shown: ${e.message}. Approve only if you know this form.`;
    }
  };
  box.append(state, note, paper, row); load(); return box;
}

function itemCard(i) {
  const card = el("div", undefined, "card");
  card.append(el("h3", `${i.name}: ${i.stored ? "stored" : "no value yet"}`),
    el("div", [i.description, i.tier && `Sensitivity: ${i.tier}`].filter(Boolean).join(". ")));
  if (i.added) card.append(el("div", `Added here. Agents that may use it: ${i.clients.join(", ") || "none"}`));
  const row = el("div", undefined, "row");
  if (i.tier) row.append(button(i.stored ? "Replace value" : "Add value", "quiet", async () => {
    if (card.querySelector("form")) return;
    const form = el("form"), label = el("label", "New value"), input = el("textarea"), save = el("button", "Save");
    input.required = true; input.autocomplete = "off"; input.spellcheck = false; input.rows = 3;
    label.append(input); form.append(label, save);
    form.onsubmit = (e) => { e.preventDefault(); attempt(save, async () => {
      await usePasskey("items/set", { name: i.name, value: input.value.trim() });
      input.value = ""; form.remove(); await refresh(); say(`Saved ${i.name}.`);
    }); };
    card.append(form); input.focus();
  }));
  if (i.stored) row.append(button("Delete", "bad", async () => {
    if (!confirm(i.added ? `Delete ${i.name}, with its value and what is allowed?` : `Delete the stored value of ${i.name}?`)) return;
    await usePasskey("items/delete", { name: i.name }); await refresh(); say(`Deleted ${i.name}.`);
  }));
  card.append(row);
  return card;
}

// Adding an item: each API or web form is a block of fields.
function field(name, text, options = {}) {
  const label = el("label", text), input = el(options.choices ? "select" : "input");
  const { choices, ...rest } = options;
  for (const [value, title] of choices || []) { const o = el("option", title); o.value = value; input.append(o); }
  Object.assign(input, { name, autocomplete: "off", autocapitalize: "none", spellcheck: false, required: true, ...rest });
  label.append(input); return label;
}
function useBlock(kind, title, ...fields) {
  const block = el("fieldset", undefined, kind), remove = el("button", "Remove", "bad");
  remove.type = "button"; remove.onclick = () => block.remove();
  block.append(el("legend", title), ...fields, remove);
  $("uses").append(block); block.querySelector("input").focus();
}
$("addapi").onclick = () => useBlock("api", "API",
  field("host", "Domain", { placeholder: "api.example.com" }),
  field("path", "Path: * is one part, a final ** is everything below", { placeholder: "/v1/messages" }),
  field("methods", "Methods, separated by commas", { value: "GET" }),
  field("header", "Header that carries the value", { value: "Authorization" }),
  field("format", "Content of the header: {value} is replaced", { value: "Bearer {value}" }),
  field("returns", "What the agent gets back", { choices: [["body", "The response"], ["status", "Only the status code"]] }));
$("addsite").onclick = () => useBlock("site", "Web form",
  field("host", "Domain", { placeholder: "www.example.com" }),
  field("path", "Path: * is one part, a final ** is everything below", { placeholder: "/apply/*" }),
  field("fields", "Field labels, separated by commas. If empty, any field, and it always asks you", { required: false, placeholder: "Phone number" }),
  field("also", "Other domains the site needs, separated by commas", { required: false, placeholder: "cdn.example.com" }));
function newItem(form) {
  const blocks = (kind, read) => [...form.querySelectorAll(`fieldset.${kind}`)].map((block) => {
    const get = (name) => block.querySelector(`[name=${name}]`).value.trim();
    return read(get, (name) => get(name).split(",").map((x) => x.trim()).filter(Boolean));
  });
  return {
    name: form.elements.name.value.trim(), value: form.elements.value.value.trim(),
    clients: [...$("agents").querySelectorAll("input:checked")].map((c) => c.value),
    item: {
      description: form.elements.description.value.trim(), tier: form.elements.tier.value,
      documents: form.elements.documents.checked, derive: form.elements.last4.checked ? { last4: {} } : {},
      api: blocks("api", (get, list) => ({ host: get("host"), path: get("path"), methods: list("methods").map((m) => m.toUpperCase()),
        header: get("header"), format: get("format"), returns: get("returns") })),
      forms: blocks("site", (get, list) => ({ host: get("host"), path: get("path"), fields: list("fields"), also: list("also") })),
    },
  };
}
function clearNewItem() { $("additem").reset(); $("uses").replaceChildren(); }
$("additem").onsubmit = (e) => {
  e.preventDefault();
  const form = e.target;
  attempt(form.querySelector("button:not([type])"), async () => {
    const data = newItem(form);
    await usePasskey("items/add", data);
    clearNewItem(); $("adding").open = false;
    await refresh(); say(`Added ${data.name}.`);
  });
};

function fill(id, cards, empty) { $(id).replaceChildren(...(cards.length ? cards : [el("p", empty)])); }

let last = {};
function changed(name, value) {   // redraw only what changed, so typing and ticks are not lost
  const text = JSON.stringify(value);
  if (last[name] === text) return false;
  last[name] = text; return true;
}
let events = [];
function showHistory() {
  fill("history", events.map((h) => {
    const card = el("div", undefined, "card");
    card.append(el("h3", `${new Date(h.ts * 1000).toLocaleString()}: ${h.event}`),
      el("div", [h.client, h.item, h.dest].filter(Boolean).join(" · ")));
    if (h.detail && h.detail !== "{}") card.append(el("dd", h.detail, "agent"));
    return card;
  }), "Nothing yet.");
  $("older").hidden = !events.length || events.at(-1).id <= 1;
}
$("older").onclick = () => attempt($("older"), async () => {
  const more = (await call("history?before=" + events.at(-1).id)).history;
  events.push(...more.filter((h) => h.id < events.at(-1).id)); showHistory();
});
let pushKey;
async function refresh() {
  const s = await call("state");
  if ($("home").hidden) last = {};
  show(true); pushKey = s.push_key;
  if (changed("waiting", s.waiting)) fill("waiting", s.waiting.map(requestCard), "Nothing is waiting.");
  const items = [...s.items, ...s.orphans.map((name) => ({ name, description: "Not in the policy file", stored: true }))];
  if (changed("items", items)) fill("items", items.map(itemCard), "None yet. Add one below.");
  const ticks = Object.fromEntries([...$("agents").querySelectorAll("input")].map((c) => [c.value, c.checked]));
  if (changed("agents", s.clients)) fill("agents", s.clients.map((c) => {
    const label = el("label", undefined, "check"), box = el("input");
    box.type = "checkbox"; box.value = c.name; box.defaultChecked = c.all;   // as in the policy file
    box.checked = ticks[c.name] ?? c.all;
    label.append(box, el("span", c.name)); return label;
  }), "There are no agents in the policy file yet.");
  $("web").hidden = s.web === null; $("weboff").hidden = !s.web;
  $("webstate").textContent = s.web ? "On: Claude on the web can ask for your items, after signing in. You approve every request."
    : "Off. To turn it on, run on the server: sudo trust-broker web on";
  $("ready").hidden = !s.documents.length;
  if (changed("documents", s.documents)) fill("documents", s.documents.map((d) => {
    const card = el("div", undefined, "card"), link = el("a", "Download");
    link.href = "/api/documents/" + encodeURIComponent(d.id); link.download = d.name;
    card.append(el("h3", d.name), el("div", `Contains your ${d.items}. Requested by ${d.client}. Check it before you send it. `
      + `Available until ${new Date(d.until * 1000).toLocaleTimeString()}.`), link);
    return card;
  }), "None.");
  if (changed("forms", s.forms)) fill("forms", s.forms.map((f) => {
    const card = el("div", undefined, "card"), row = el("div", undefined, "row");
    card.append(el("h3", f.name), el("div", `${f.fields} fields. Available until ${new Date(f.until * 1000).toLocaleString()}.`));
    row.append(button("Delete", "bad", async () => { await call("forms/delete", { id: f.id }); await refresh(); say(`Deleted ${f.name}.`); }));
    card.append(row); return card;
  }), "None yet.");
  if (changed("grants", s.grants)) fill("grants", s.grants.map((g) => {
    const card = el("div", undefined, "card");
    card.append(el("h3", `${g.client}: ${g.item}`), el("div", g.dest),
      el("div", `Until ${new Date(g.until * 1000).toLocaleDateString()}`));
    const row = el("div", undefined, "row");
    row.append(button("Revoke", "bad", async () => { await call("revoke", g); await refresh(); say("Revoked."); }));
    card.append(row); return card;
  }), "None.");
  if (changed("history", s.history)) {
    // Keep older events that were loaded, unless some in between are missing.
    const oldest = s.history.at(-1)?.id;
    events = events[0]?.id >= oldest - 1 ? [...s.history, ...events.filter((h) => h.id < oldest)] : s.history;
    showHistory();
  }
  const registration = await navigator.serviceWorker?.getRegistration();
  $("push").hidden = !("PushManager" in window) || !!(await registration?.pushManager.getSubscription());
}

$("login").onclick = () => attempt($("login"), async () => { await usePasskey("login", {}); await refresh(); });
$("logout").onclick = () => attempt($("logout"), async () => { await call("logout", {}); clearNewItem(); show(false); });
$("addform").onsubmit = (e) => {
  e.preventDefault();
  const form = e.target, file = form.file.files[0];
  attempt(form.querySelector("button"), async () => {
    if (file.size > 10 * 2 ** 20) throw new Error("The file is larger than 10 MB.");
    say("Uploading...");
    const r = await fetch("/api/forms/add?name=" + encodeURIComponent(file.name), { method: "POST", body: file,
      headers: { "Content-Type": "application/pdf" } });
    if (r.status === 401) show(false);
    if (!r.ok) throw new Error((await r.json()).error);
    form.reset(); await refresh(); say(`Uploaded ${file.name}. Ask Claude to fill it in.`);
  });
};
$("weboff").onclick = () => attempt($("weboff"), async () => {
  if (!confirm("Turn off web access? You can only turn it on again on the server.")) return;
  await call("web/off", {}); await refresh(); say("Web access is off.");
});
$("push").onclick = () => attempt($("push"), async () => {
  if (await Notification.requestPermission() !== "granted") throw new Error("Notifications are blocked in the browser settings.");
  await navigator.serviceWorker.register("/sw.js");
  const registration = await navigator.serviceWorker.ready;
  const subscription = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: pushKey });
  await call("push", { subscription: subscription.toJSON() });
  await refresh(); say("Notifications are on. A test is on its way.");
});
$("enroll").onsubmit = (e) => {
  e.preventDefault();
  const form = e.target;
  attempt(form.querySelector("button"), async () => {
    const start = await call("enroll/start", { code: form.code.value });
    const credential = await navigator.credentials.create({
      publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(start.options) });
    await call("enroll/finish", { id: start.id, label: form.label.value, credential: credential.toJSON() });
    form.reset(); say("Passkey added. You can sign in now.");
  });
};

const poll = () => refresh().catch((e) => { if ($("signin").hidden && $("home").hidden) show(false);
  if (e.message !== "sign in first") say(e.message); });
poll();
setInterval(() => { if (!document.hidden && !$("home").hidden) poll(); }, 5000);
document.addEventListener("visibilitychange", () => { if (!document.hidden && !$("home").hidden) poll(); });
