"""Make one HTTPS request with a secret added by the broker."""
import asyncio, ipaddress, json, socket
from urllib.parse import urlsplit

import httpx

from ..policy import ApiRule
from ..redact import redact_response

MAX_BYTES = 64 * 1024


class CallFailed(Exception):
    """The message is shown to the agent, so it must not contain the value."""


async def public_address(host: str) -> str:
    """Resolve host once and refuse it unless every address is on the public internet."""
    try:
        infos = await asyncio.get_running_loop().getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except OSError:
        raise CallFailed("the host name could not be resolved") from None
    addresses = [i[4][0] for i in infos]
    if not addresses or not all(ipaddress.ip_address(a).is_global for a in addresses):
        raise CallFailed("the host does not have a public address")
    return addresses[0]


async def run(value: str, rule: ApiRule, params: dict, known: dict[str, str], *,
              resolve=public_address, transport=None) -> dict:
    if any(c in value for c in "\r\n\0") and rule.header:
        raise CallFailed("the stored value cannot be sent in a header")
    u = urlsplit(params["url"])
    address = await resolve(rule.host)
    headers = {"Host": rule.host, "Accept": "application/json, text/*", "Accept-Encoding": "identity",
               "User-Agent": "trust-broker"}
    body, secret = params.get("body"), rule.format.replace("{value}", value)
    if rule.header:
        headers[rule.header] = secret
    else:
        body = {**body, rule.json_field: secret}
    content = None
    if body is not None:
        content = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
    # Connect to the address that was checked, so a second DNS answer cannot redirect us.
    netloc = f"[{address}]" if ":" in address else address
    url = f"https://{netloc}{u.path or '/'}" + (f"?{u.query}" if u.query else "")
    data = bytearray()
    try:
        async with asyncio.timeout(45), httpx.AsyncClient(
                transport=transport, trust_env=False, follow_redirects=False, timeout=20) as http:
            async with http.stream(params["method"], url, headers=headers, content=content,
                                   extensions={"sni_hostname": rule.host}) as r:
                kind = r.headers.get("content-type", "").split(";")[0].strip().lower()
                result = {"status": r.status_code}
                if 300 <= r.status_code < 400:
                    return {**result, "note": "The redirect was not followed."}
                if rule.returns == "status":
                    return result
                if not (kind.startswith("text/") or kind == "application/json" or kind.endswith("+json")):
                    return {**result, "note": "The response is not text, so it is not shown."}
                async for chunk in r.aiter_bytes():
                    data += chunk
                    if len(data) > MAX_BYTES:
                        # A cut could split a secret and defeat the redaction.
                        return {**result, "note": "The response is too large, so it is not shown."}
                charset = r.charset_encoding or "utf-8"
    except (httpx.HTTPError, TimeoutError, ValueError) as e:
        raise CallFailed(f"the request failed ({type(e).__name__})") from None
    try:
        text = data.decode(charset, "replace")
    except LookupError:
        text = data.decode("utf-8", "replace")
    return {**result, "body": redact_response(text, known, params["url"], params.get("body"))}
