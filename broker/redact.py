"""Remove known secret values from text before an agent or a log sees it."""
import base64, functools, json, re
from html import escape
from urllib.parse import quote, quote_plus, unquote, unquote_plus, urlsplit

MIN_LENGTH = 4  # shorter values would blank out ordinary text
MIN_ENCODED = 6
MAX_GUESS = 200   # longer than any value worth guessing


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


def _parts(value: str) -> set[str]:
    return {value.strip(), *(p.strip() for p in value.splitlines())}


def _literals(part: str) -> set[str]:
    raw = part.encode(errors="replace")
    return {part, quote(raw, safe=""), quote_plus(raw), escape(part),
            json.dumps(part)[1:-1], raw.hex(), part[::-1], *_base64_forms(raw)}


@functools.lru_cache(maxsize=512)
def _pattern(value: str) -> re.Pattern | None:
    forms = set()
    for part in _parts(value):
        letters = [c for c in part if c.isalnum()]
        if len(letters) >= MIN_LENGTH:
            # Any punctuation or spacing between characters: 123-45-6789, 123 45 6789
            forms.add(r"[\W_]{0,3}".join(map(re.escape, letters)))
        if len(part) >= MIN_LENGTH:
            forms.update(map(re.escape, _literals(part)))
    if not forms:
        return None
    return re.compile("|".join(sorted(forms, key=len, reverse=True)), re.IGNORECASE)


def redact(text: str, values: dict[str, str]) -> str:
    for name, value in sorted(values.items(), key=lambda kv: -len(kv[1])):
        if pattern := _pattern(value):
            text = pattern.sub(f"[{name}]", text)
    return text


NUMBERS = [re.compile(f"(?<![^\\W_])[^\\W\\d_]*\\d[^\\W_]*(?:{gap}[^\\W\\d_]*\\d[^\\W_]*)*") for gap in (r"[\W_]{1,3}", r"[-./:]")]
DATE = re.compile(r"(?:19|20)\d\d-\d\d-\d\d")
CHUNK = re.compile(r"\d+|[^\W\d_]+")


def _squeeze(text: str) -> str:
    return "".join(c for c in text.lower() if c.isalnum())


def _sent(url: str, body) -> tuple[list[str], set[str]]:
    """What an agent's request says, and the parts of it that could be a guess at a stored value: numbers with 4 or
    more digits, and every query or body value with a digit in it, such as an address."""
    u = urlsplit(url)
    whole = [unquote_plus(v) for pair in u.query.split("&") for v in (pair, pair.partition("=")[2])]

    def leaves(x):
        if isinstance(x, dict):
            for k, v in x.items():
                whole.append(str(k))
                leaves(v)
        elif isinstance(x, list):
            for v in x:
                leaves(v)
        elif x is not None and not isinstance(x, bool):
            whole.append(str(x))
    leaves(body)
    texts = [unquote(u.path), unquote_plus(u.query), *whole, "" if body is None else json.dumps(body, ensure_ascii=False)]
    parts = {m[0] for t in texts for numbers in NUMBERS for m in numbers.finditer(t)} | set(texts[0].split("/"))
    parts = {p for p in parts if sum(c.isdigit() for c in p) >= MIN_LENGTH}
    parts |= {p for w in whole for p in _parts(w) if any(c.isdigit() for c in p) and len(_squeeze(p)) >= MIN_LENGTH}
    return texts, {p for p in parts if len(p) <= MAX_GUESS}


def _repeated(text: str, sent: str):
    """Where text has a number with 4 or more digits that was sent, however it is separated or what is around it."""
    text = re.sub(r"%[0-9A-Fa-f]{2}", "   ", text)   # %20 separates; it is not the number 20
    chunks = [(m.start(), m.end(), m[0].lower()) for m in CHUNK.finditer(text)]
    joined, at, digits, last = "".join(c[2] for c in chunks), [0], [0], []
    for k, (_, _, word) in enumerate(chunks):
        number = word[0].isdigit()
        at.append(at[-1] + len(word))
        digits.append(digits[-1] + (len(word) if number else 0))
        last.append(k if number else last[-1] if last else -1)      # the last number so far
    near = [b[0] - a[1] <= 3 for a, b in zip(chunks, chunks[1:])] + [False]
    k = 0
    for i, (start, _, first) in enumerate(chunks):
        # chunks[i:k] is the longest part from here that was sent. k never goes back, so this stays fast.
        k = max(k, i)
        while k < len(chunks) and (k == i or near[k - 1]) and joined[at[i]:at[k + 1]] in sent:
            k += 1
        # Letters may come first, as in NL91 ABNA 0417 1643 00, or last, as in 12345678Z.
        if k == i or not (first[0].isdigit() or len(first) <= 4 and near[i] and chunks[i + 1][2][0].isdigit()):
            continue
        n = last[k - 1]
        if n < i or digits[n + 1] - digits[i] < MIN_LENGTH:
            continue
        end = chunks[n][1]
        if n + 1 < k and chunks[n + 1][0] == end and len(chunks[n + 1][2]) <= 4:
            end = chunks[n + 1][1]
        if not (end == start + 4 and DATE.match(text, start)):   # not every date of a year
            yield start, end


def redact_response(text: str, values: dict[str, str], url: str = "", body=None) -> str:
    """Hide stored values, and in the same way what the agent sent. If only stored values were hidden, an API that
    repeats its input would show the agent which guess was right."""
    text = normal(text)
    texts, parts = _sent(url, body)
    lower, letters = text.lower(), _squeeze(text)

    def occurs(value):   # cheap, since there can be many
        return any(_squeeze(p) in letters or any(x.lower() in lower for x in _literals(p)) for p in _parts(value) if p)
    spans = sorted([*_repeated(text, "\n".join(map(_squeeze, texts))),
                    *(m.span() for v in {*values.values(), *filter(occurs, parts)} if (p := _pattern(v)) for m in p.finditer(text))])
    out, done = [], 0
    for start, end in spans:   # touching ones become one, so that the borders tell nothing either
        if start > done or not out:
            out += [text[done:start], "[hidden]"]
        done = max(done, end)
    return "".join(out) + text[done:]


def normal(text: str) -> str:
    """The same JSON without \\u0031-style escapes, which could hide a value."""
    try:
        text = json.dumps(json.loads(text), ensure_ascii=False)
    except (ValueError, RecursionError):
        pass
    return text
