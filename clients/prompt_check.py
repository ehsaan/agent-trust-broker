#!/usr/bin/env python3
"""Claude Code UserPromptSubmit hook: stop a prompt that contains an identity, card or bank number.

It looks only at number formats and never contacts the vault. A safety net, not a guarantee.
"""
import json, re, sys


def luhn(digits: str) -> bool:
    total = 0
    for i, d in enumerate(reversed(digits)):
        n = int(d) * (2 if i % 2 else 1)
        total += n - 9 if n > 9 else n
    return total % 10 == 0


def iban(text: str) -> bool:
    return int("".join(str(int(c, 36)) for c in text[4:] + text[:4])) % 97 == 1


def bsn(digits: str) -> bool:
    return sum(int(d) * w for d, w in zip(digits, (9, 8, 7, 6, 5, 4, 3, 2, -1))) % 11 == 0


def find(text: str) -> str | None:
    if re.search(r"(?<![\d-])(?!000|666|9\d\d)\d{3}([- ])(?!00)\d{2}\1(?!0000)\d{4}(?![\d-])", text) or \
            re.search(r"\b(ssn|social security)\b\D{0,20}\d{9}\b", text, re.I):
        return "a social security number"
    for m in re.finditer(r"\b(?:bsn|burgerservicenummer)\b\D{0,20}(\d{9})\b", text, re.I):
        if bsn(m[1]):
            return "a BSN"
    for m in re.finditer(r"(?<![\d.-])[2-6]\d{3}([ -]?)\d{4}\1\d{4}\1\d{1,7}(?![\d.-])|(?<![\d.-])3[47]\d{2}([ -]?)\d{6}\2\d{5}(?![\d.-])", text):
        if luhn(re.sub(r"\D", "", m[0])):
            return "a card number"
    for m in re.finditer(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b", text, re.I):
        # Following words can look like part of the number, so try shorter endings too.
        s = m[0].replace(" ", "").upper()
        if any(iban(s[:n]) for n in range(15, min(len(s), 34) + 1)):
            return "a bank account number (IBAN)"
    return None


if __name__ == "__main__":
    try:
        what = find(json.load(sys.stdin).get("prompt", ""))
    except Exception as e:
        print(f"prompt check did not run: {type(e).__name__}", file=sys.stderr)
        sys.exit(1)  # shown as a warning; the prompt still goes through
    if what:
        print(f"Not sent: the prompt seems to contain {what}. Store it in the trust broker instead.", file=sys.stderr)
        sys.exit(2)
