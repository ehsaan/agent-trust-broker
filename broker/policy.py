"""Fixed rules. Anything the policy file does not list is denied."""
import re
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

from .actions import derive

TIERS = ("low", "medium", "high")
ACTIONS = ("derive", "api_call", "fill_form", "fill_document")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE")
SAFE_HEADER = re.compile(r"^[A-Za-z0-9-]+$")
SAFE_PATH = re.compile(r"^/[A-Za-z0-9/_.~:@!$&'()*+,;=-]*$")  # no % escapes: they hide things
SAFE_QUERY = re.compile(r"^[A-Za-z0-9/_.~:@!$&'()*+,;=?%\[\]-]*$")
NAME = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")


class PolicyError(Exception):
    """The policy file is wrong."""


class Denied(Exception):
    """The request is not allowed. The message is shown to the agent."""


@dataclass(frozen=True)
class ApiRule:
    host: str
    methods: tuple[str, ...]
    path: str
    header: str | None = None
    format: str = "{value}"
    json_field: str | None = None
    returns: str = "body"
    remember_sending: bool = False   # "Remember" also covers requests that send data

    def matches(self, method: str, host: str, path: str) -> bool:
        return method in self.methods and host == self.host and _path_matches(self.path, path)


@dataclass(frozen=True)
class FormRule:
    host: str
    path: str
    fields: tuple[str, ...] = ()   # allowed field labels, simplified; empty means any, but always ask
    also: tuple[str, ...] = ()     # other hosts the site needs, such as its CDN


@dataclass(frozen=True)
class Item:
    name: str
    description: str
    tier: str
    derive: dict[str, dict] = field(default_factory=dict)
    api: tuple[ApiRule, ...] = ()
    forms: tuple[FormRule, ...] = ()
    documents: bool = False
    clients: tuple[str, ...] | None = None   # who may use an item added on the approval site; None: it is in the file


@dataclass(frozen=True)
class Client:
    name: str
    items: tuple[str, ...]
    actions: tuple[str, ...]
    always_approve: bool = False
    rate_per_hour: int = 30
    remote: bool = False   # may connect from other machines
    web: bool = False      # the client for claude.ai; it signs in instead of using a token


@dataclass(frozen=True)
class Decision:
    tier: str
    dest: str
    always_approve: bool
    rule: ApiRule | None = None
    grant: str | None = None   # exactly what "Remember" covers


def _path_matches(pattern: str, path: str) -> bool:
    """'*' matches one path segment, a final '**' matches everything below."""
    want, have = pattern.split("/"), path.split("/")
    if want[-1] == "**":
        want, have = want[:-1], have[:len(want) - 1] if len(have) >= len(want) else []
    return len(want) == len(have) and all(
        (w == "*" and h != "") or w == h for w, h in zip(want, have))


def _only(data, allowed: set[str], where: str) -> dict:
    if not isinstance(data, dict):
        raise PolicyError(f"{where}: expected a mapping")
    if extra := set(map(str, data)) - allowed:
        raise PolicyError(f"{where}: unknown setting {', '.join(sorted(extra))}")
    return data


def _tier(value, where: str) -> str:
    if value not in TIERS:
        raise PolicyError(f"{where}: tier must be one of {', '.join(TIERS)}")
    return value


def _host(value, where: str) -> str:
    host = str(value or "").lower()
    if not re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", host) or re.fullmatch(r"[0-9.]+", host):
        raise PolicyError(f"{where}: host must be one full domain name, without wildcards")
    return host


def _path(value, where: str) -> str:
    path = str(value or "")
    if not SAFE_PATH.match(path) or "**" in path[:-2]:
        raise PolicyError(f"{where}: path must start with / ('**' only at the end)")
    return path


def simple_label(label: str) -> str:
    """'Tax  number *:' and 'tax number' are the same field."""
    return " ".join(label.casefold().split()).rstrip(" *:")


def _form_rule(data, where: str) -> FormRule:
    _only(data, {"host", "path", "fields", "also"}, where)
    fields, also = data.get("fields") or [], data.get("also") or []
    if not isinstance(fields, list) or any(not isinstance(f, str) or not simple_label(f) for f in fields):
        raise PolicyError(f"{where}: fields must be a list of field labels")
    if not isinstance(also, list):
        raise PolicyError(f"{where}: also must be a list of hosts")
    return FormRule(_host(data.get("host"), where), _path(data.get("path"), where),
                    tuple(map(simple_label, fields)), tuple(_host(h, f"{where}.also") for h in also))


def _api_rule(data, where: str) -> ApiRule:
    _only(data, {"host", "methods", "path", "header", "format", "json_field", "returns", "remember_sending"}, where)
    host, path = _host(data.get("host"), where), _path(data.get("path"), where)
    methods = data.get("methods")
    if not isinstance(methods, list) or not methods or any(m not in METHODS for m in methods):
        raise PolicyError(f"{where}: methods must be a list from {', '.join(METHODS)}")
    header, json_field = data.get("header"), data.get("json_field")
    if bool(header) == bool(json_field):
        raise PolicyError(f"{where}: set either header or json_field")
    if header and (not SAFE_HEADER.match(header) or header.lower() in ("host", "content-length", "transfer-encoding")):
        raise PolicyError(f"{where}: this header is not allowed")
    if json_field and "GET" in methods:
        raise PolicyError(f"{where}: json_field cannot be used with GET")
    fmt = data.get("format", "{value}")
    if not isinstance(fmt, str) or fmt.count("{value}") != 1:
        raise PolicyError(f"{where}: format must contain {{value}} once")
    returns = data.get("returns", "body")
    if returns not in ("body", "status"):
        raise PolicyError(f"{where}: returns must be body or status")
    sending = data.get("remember_sending", False)
    if type(sending) is not bool:
        raise PolicyError(f"{where}: remember_sending is true or false")
    return ApiRule(host, tuple(methods), path, header, fmt, json_field, returns, sending)


def _item(name, d, clients: tuple[str, ...] | None = None) -> Item:
    where = f"items.{name}"
    if not NAME.fullmatch(str(name)):
        raise PolicyError(f"{where}: use lowercase letters, digits, - and _")
    _only(d, {"description", "tier", "derive", "api", "forms", "documents"}, where)
    tier = _tier(d.get("tier"), where)
    functions = {}
    for fn, opts in (d.get("derive") or {}).items():
        opts = _only(opts or {}, {"tier", "values"}, f"{where}.derive.{fn}")
        if fn not in derive.FUNCTIONS:
            raise PolicyError(f"{where}.derive.{fn}: choose from {', '.join(derive.FUNCTIONS)}")
        if fn in derive.NEEDS_ARG and not (
                isinstance(opts.get("values"), list) and opts["values"]
                and all(type(v) is int for v in opts["values"])):
            raise PolicyError(f"{where}.derive.{fn}: needs 'values', a list of whole numbers")
        functions[fn] = {"tier": _tier(opts.get("tier", tier), f"{where}.derive.{fn}"),
                         "values": opts.get("values")}
    rules = tuple(_api_rule(r, f"{where}.api[{i}]") for i, r in enumerate(d.get("api") or []))
    forms = tuple(_form_rule(r, f"{where}.forms[{i}]") for i, r in enumerate(d.get("forms") or []))
    if type(d.get("documents", False)) is not bool:
        raise PolicyError(f"{where}: documents is true or false")
    return Item(name, str(d.get("description", "")), tier, functions, rules, forms,
                d.get("documents", False), clients)


class Policy:
    def __init__(self, data: dict):
        _only(data, {"clients", "items"}, "policy")
        self.items: dict[str, Item] = {}
        self.clients: dict[str, Client] = {}
        self.web_client: str | None = None
        for name, d in (data.get("items") or {}).items():
            self.items[name] = _item(name, d)
        for name, d in (data.get("clients") or {}).items():
            where = f"clients.{name}"
            if not NAME.match(str(name)):
                raise PolicyError(f"{where}: use lowercase letters, digits, - and _")
            _only(d, {"items", "actions", "always_approve", "rate_per_hour", "remote", "web"}, where)
            items, actions = d.get("items"), d.get("actions")
            if not isinstance(items, list) or any(i != "*" and i not in self.items for i in items):
                raise PolicyError(f"{where}: items must be a list of item names, or ['*']")
            if not isinstance(actions, list) or any(a not in ACTIONS for a in actions):
                raise PolicyError(f"{where}: actions must be a list from {', '.join(ACTIONS)}")
            always, rate = d.get("always_approve", False), d.get("rate_per_hour", 30)
            if type(always) is not bool or type(rate) is not int or rate < 1:
                raise PolicyError(f"{where}: always_approve is true/false, rate_per_hour a number")
            remote, web = d.get("remote", False), d.get("web", False)
            if type(remote) is not bool or type(web) is not bool or (remote and web):
                raise PolicyError(f"{where}: remote and web are true or false, and not both true")
            if web and self.web_client:
                raise PolicyError(f"{where}: only one client can have web: true")
            if web:
                self.web_client, always = name, True   # whatever the tier or the policy says
            self.clients[name] = Client(name, tuple(items), tuple(actions), always, rate, remote, web)

    @classmethod
    def load(cls, path: Path) -> "Policy":
        try:
            return cls(yaml.safe_load(path.read_text()) or {})
        except yaml.YAMLError as e:
            raise PolicyError(f"not valid YAML: {e}") from None

    def add(self, name: str, data: dict, clients: list[str]):
        """An item that the owner added on the approval site. The file always wins, and '*' in it does not cover these."""
        if name in self.items:
            raise PolicyError(f"there is already an item called {name}")
        if not isinstance(clients, list) or any(not isinstance(c, str) for c in clients):
            raise PolicyError("clients must be a list of names")
        self.items[name] = _item(name, data, tuple(clients))

    def remove_added(self, name: str):
        if name in self.items and self.items[name].clients is not None:
            del self.items[name]

    def client(self, name: str) -> Client:
        if name not in self.clients:
            raise Denied("this client is not in the policy")
        return self.clients[name]

    def visible(self, client: str) -> list[Item]:
        c = self.client(client)
        return [i for i in self.items.values()
                if (c.name in i.clients if i.clients is not None else "*" in c.items or i.name in c.items)]

    def evaluate(self, client: str, action: str, item: str, params: dict) -> Decision:
        c = self.client(client)
        it = next((i for i in self.visible(client) if i.name == item), None)
        if it is None:
            raise Denied("unknown item; see list_items")
        if action not in c.actions:
            raise Denied(f"this client may not use {action}")
        if action == "derive":
            fn, arg = params.get("function"), params.get("argument")
            if fn not in it.derive:
                raise Denied(f"this function is not allowed for {item}")
            allowed = it.derive[fn]["values"]
            if fn in derive.NEEDS_ARG:
                if type(arg) is not int or arg not in allowed:
                    raise Denied(f"argument must be one of {allowed}")
            elif arg is not None:
                raise Denied("this function takes no argument")
            dest = f"derive {fn}" + (f"({arg})" if arg is not None else "")
            return Decision(it.derive[fn]["tier"], dest, c.always_approve, grant=dest)
        if action == "api_call":
            method, body = params.get("method"), params.get("body")
            host, path = check_url(params.get("url", ""))
            rule = next((r for r in it.api if r.matches(method, host, path)), None)
            if rule is None:
                raise Denied(f"this method, host and path are not allowed for {item}")
            if method == "GET" and body is not None:
                raise Denied("GET requests cannot have a body")
            if rule.json_field and (not isinstance(body, dict) or rule.json_field in body):
                raise Denied(f"body must be a JSON object without '{rule.json_field}'; the broker adds it")
            # An earlier approval says nothing about other data that the agent wants to send.
            sends = method != "GET" and it.tier != "low" and not rule.remember_sending
            query = urlsplit(params["url"]).query
            exact = f"{method} https://{host}{path}" + (f"?{query}" if query else "")
            return Decision(it.tier, f"{method} https://{rule.host}{rule.path}", c.always_approve or sends, rule, exact)
        if action == "fill_form":
            url = urlsplit(params["page"])
            on_page = [r for r in it.forms if url.scheme == "https" and url.netloc.lower() == r.host
                       and _path_matches(r.path, url.path or "/")]
            labels = {simple_label(f["field"]) for f in params["fields"] if f["item"] == item}
            rule = next((r for r in on_page if r.fields and labels <= set(r.fields)), None) \
                or next((r for r in on_page if not r.fields), None)
            if rule is None:
                raise Denied(f"{item} may not be put in this field on this page; see list_items")
            # A form also sends what the agent typed, so approving one is never remembered for the next.
            return Decision(it.tier, f"form https://{rule.host}{rule.path}",
                            c.always_approve or not rule.fields or it.tier != "low")
        if action == "fill_document":
            if not it.documents:
                raise Denied(f"{item} may not be used in documents")
            # Every document is different, so approving one is never remembered for the next.
            return Decision(it.tier, "a document that only the owner can download", c.always_approve or it.tier != "low")
        raise Denied("unknown action")

    def evaluate_all(self, client: str, action: str, items: list[str], params: dict) -> Decision:
        """One decision for a request that uses several items: the strictest of them."""
        all = [self.evaluate(client, action, i, params) for i in items]
        if not all:
            raise Denied("name at least one item")
        if len(all) == 1:
            return all[0]
        return Decision(max((d.tier for d in all), key=TIERS.index), "; ".join(sorted({d.dest for d in all})),
                        any(d.always_approve for d in all))

    def site_hosts(self, client: str, url: str) -> list[str]:
        """The hosts a browser session may reach if it opens this URL."""
        if "fill_form" not in self.client(client).actions:
            raise Denied("this client may not use the browser")
        host, _ = check_url(url)
        rules = [r for i in self.visible(client) for r in i.forms if r.host == host]
        if not rules:
            raise Denied("this site is not in the policy; see 'forms' in list_items")
        return sorted({host, *(h for r in rules for h in r.also)})


def check_url(url: str) -> tuple[str, str]:
    """Return (host, path) of a plain https URL, or raise Denied."""
    if not isinstance(url, str) or len(url) > 2000 or not url.isascii():
        raise Denied("invalid URL")
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        raise Denied("invalid URL") from None
    path = u.path or "/"
    if u.scheme != "https" or not u.hostname or port not in (None, 443):
        raise Denied("only https URLs on the standard port are allowed")
    if "@" in u.netloc or "\\" in url or "#" in url or any(c <= " " for c in url):
        raise Denied("invalid URL")
    if not SAFE_PATH.match(path) or not SAFE_QUERY.match(u.query):
        raise Denied("the URL contains characters that are not allowed")
    if "//" in path or any(s in (".", "..") for s in path.split("/")):
        raise Denied("the URL path is not in its simplest form")
    return u.hostname.lower(), path
