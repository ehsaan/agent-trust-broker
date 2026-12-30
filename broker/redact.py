"""Remove known secret values from text before an agent or a log sees it."""
import base64, functools, json, re
from html import escape
from urllib.parse import quote, quote_plus

MIN_LENGTH = 4  # shorter values would blank out ordinary text
MIN_ENCODED = 6


def _base64_forms(raw: bytes):
    """How raw looks inside base64, at each of the three possible alignments."""
    for shift in range(3):
        text = base64.b64encode(b"\0" * shift + raw).decode().rstrip("=")
        head = (shift * 8 + 5) // 6             # characters that also depend on what is before
        tail = 1 if (shift + len(raw)) % 3 else 0  # ... or after
        core = text[head:len(text) - tail]
        if len(core) >= MIN_ENCODED:
            yield core
            yield core.replace("+", "-").replace("/", "_")


@functools.lru_cache(maxsize=512)
def _pattern(value: str) -> re.Pattern | None:
    forms = set()
    parts = {value.strip(), *(p.strip() for p in value.splitlines())}
    for part in parts:
        letters = [c for c in part if c.isalnum()]
        if len(letters) >= MIN_LENGTH:
            # Any punctuation or spacing between characters: 123-45-6789, 123 45 6789
            forms.add(r"[\W_]{0,3}".join(map(re.escape, letters)))
        if len(part) >= MIN_LENGTH:
            raw = part.encode()
            literals = {part, quote(part, safe=""), quote_plus(part), escape(part),
                        json.dumps(part)[1:-1], raw.hex(), part[::-1], *_base64_forms(raw)}
            forms.update(re.escape(x) for x in literals)
    if not forms:
        return None
    return re.compile("|".join(sorted(forms, key=len, reverse=True)), re.IGNORECASE)


def redact(text: str, values: dict[str, str]) -> str:
    for name, value in sorted(values.items(), key=lambda kv: -len(kv[1])):
        if pattern := _pattern(value):
            text = pattern.sub(f"[{name}]", text)
    return text


def redact_body(text: str, values: dict[str, str]) -> str:
    """As redact(), but first normalises JSON so \\u0031-style escapes cannot hide a value."""
    try:
        text = json.dumps(json.loads(text), ensure_ascii=False)
    except (ValueError, RecursionError):
        pass
    return redact(text, values)
