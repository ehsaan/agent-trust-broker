"""An API that repeats its input must not show an agent which guess was right (I2 in the threat model)."""
import base64, json, random, re, time
from urllib.parse import quote

import pytest
from conftest import VALUES

from broker.redact import redact_response

KNOWN = {**VALUES, "iban": "NL91 ABNA 0417 1643 00", "pin": "4821"}
PAIRS = [("123-45-6789", "123-45-6780"), ("123456789", "123456780"), ("123 45 6789", "123 45 6780"), ("1980-02-29", "1980-02-28"),
         ("19800229", "19800228"), ("NL91 ABNA 0417 1643 00", "NL91 ABNA 0417 1643 01"), ("NL91ABNA0417164300", "NL91ABNA0417164301"),
         ("4821", "4822"), ("12 Example Street", "13 Example Street"), ("1234 AB Utrecht", "1235 AB Utrecht")]
# How the agent sends it: address and body
SENT = {
    "query": lambda g: (f"https://a.example/x?q={quote(g)}", None),
    "path": lambda g: (f"https://a.example/x/{quote(g)}", None),
    "field": lambda g: ("https://a.example/x", {"note": g}),
    "key": lambda g: ("https://a.example/x", {g: 1}),
    "list": lambda g: ("https://a.example/x", {"notes": ["1970-01-01", g, "999-99-9999"]}),
    "sentence": lambda g: ("https://a.example/x", {"note": f"Is it {g} or 1971-01-02, 999-99-9998?"}),
    "letters": lambda g: ("https://a.example/x", {"note": f"x{g}"}),
}
# What the server answers. {0} is the guess
ANSWERS = {
    "echo": lambda url, body, g: json.dumps({"url": url, "body": body, "guess": g}),
    "plain": lambda url, body, g: f"you said {g}. Thanks",
    "upper": lambda url, body, g: g.upper(),
    "reversed": lambda url, body, g: g[::-1],
    "base64": lambda url, body, g: base64.b64encode(g.encode()).decode(),
    "encoded": lambda url, body, g: quote(g, safe=""),
    "leak": lambda url, body, g: json.dumps({"stored": list(KNOWN.values()), "guess": g}),
}


@pytest.mark.parametrize("answer", ANSWERS)
@pytest.mark.parametrize("sent", SENT)
def test_right_and_wrong_guesses_look_the_same(sent, answer):
    for right, wrong in PAIRS:
        if sent == "path" and "Street" in right or sent in ("letters", "sentence", "path") and "Utrecht" in right:
            continue   # addresses are covered as a whole value only
        if sent in ("letters", "sentence") and "Street" in right:
            continue
        if answer in ("reversed", "base64") and sent not in ("query", "field", "key", "list"):
            continue
        shown = []
        for g in (right, wrong):
            url, body = SENT[sent](g)
            out = redact_response(ANSWERS[answer](url, body, g), KNOWN, url, body)
            # The last character of Base64 depends on the guess itself, so it differs without telling anything.
            shown.append(re.sub(r"\w?=*$", "", out) if answer == "base64" else out)
        assert shown[0] == shown[1], (right, shown)


def test_right_and_wrong_look_the_same_at_random():
    rng = random.Random(1)
    for _ in range(1500):
        pair, separator = rng.choice(PAIRS[:8]), rng.choice([" ", ", ", "; ", "|", " or ", "\n", "&", "_", "x"])
        others = [f"{rng.randrange(10**9):09d}" for _ in range(rng.randrange(3))]
        place, how, shown = rng.randrange(len(others) + 1), rng.randrange(6), []
        for g in pair:
            numbers = [*others[:place], g, *others[place:]]
            text = separator.join(numbers)
            answer = [text, json.dumps(numbers), g, f"<b>{g}</b>", text.upper(), f"3 {g} 7"][how]
            shown.append(redact_response(answer, KNOWN, "https://a.example/", {"n": text}))
        assert shown[0] == shown[1], (pair, separator)


def test_part_of_a_value_does_not_show():
    for g in ("123-45-67", "123-45-66", "45-6789", "0123-45-6789", "0123-45-6780"):
        assert redact_response("it is 123-45-6789.", KNOWN, "https://a.example/", {"n": g}) == "it is [hidden]."


def test_ordinary_answers_stay_readable():
    answer = json.dumps({"title": "Fix login on Ubuntu 26.04", "url": "https://api.example.com/repos/owner/react19/issues/52",
                         "created": "2026-12-29", "number": 52})
    url = "https://api.example.com/repos/owner/react19/issues?state=open&since=2026-01-01"
    assert redact_response(answer, VALUES, url) == answer


NINES = [f"{n:09d}" for n in range(600)]
@pytest.mark.parametrize("sent,answer", [
    (NINES, json.dumps(NINES) + "word 2026 " * 5000), ("1 2 3 4 " * 990, "1 2 3 4 " * 8000), ("1" * 7900, "1" * 64000),
    ("a" * 7900, "a" * 64000), ("1 a " * 1900, "1 a " * 16000), ("12 " * 60 + "x", ("12 " * 60 + "y ") * 350)])
def test_long_answers_do_not_stall_the_broker(sent, answer):
    start = time.process_time()
    redact_response(answer[:64_000], KNOWN, "https://a.example/", {"n": sent})
    assert time.process_time() - start < 3
