"""Fixed questions about a secret. Each answer reveals only a small, known part."""
import re
from datetime import date

EU = {"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR", "DE", "GR", "HU", "IE", "IT", "LV",
      "LT", "LU", "MT", "NL", "PL", "PT", "RO", "SK", "SI", "ES", "SE"}
EU_NAMES = {"austria", "belgium", "bulgaria", "croatia", "cyprus", "czechia", "czech republic", "denmark",
            "estonia", "finland", "france", "germany", "greece", "hungary", "ireland", "italy", "latvia",
            "lithuania", "luxembourg", "malta", "netherlands", "the netherlands", "nederland", "poland",
            "portugal", "romania", "slovakia", "slovenia", "spain", "sweden"}
NEEDS_ARG = {"age_over"}


class CannotDerive(Exception):
    """The message is shown to the agent, so it must not contain the value."""


def last4(value: str, _=None) -> str:
    chars = [c for c in value if c.isalnum()]
    if len(chars) < 8:
        raise CannotDerive("the value is too short to show its last 4 characters")
    return "".join(chars[-4:])


def country(value: str, _=None) -> str:
    """The country code of an IBAN, or the last part of an address."""
    if re.fullmatch(r"[A-Z]{2}\d{2}[A-Z0-9]{11,30}", re.sub(r"\s", "", value).upper()):
        return value.strip()[:2].upper()
    parts = [p.strip() for p in re.split(r"[,\n]", value) if p.strip()]
    if len(parts) < 2 or any(c.isdigit() for c in parts[-1]):
        raise CannotDerive("the stored value does not end with a country")
    return parts[-1]


def in_eu(value: str, _=None) -> bool:
    c = country(value)
    return c.upper() in EU or c.lower() in EU_NAMES


def age_over(value: str, years: int) -> bool:
    try:
        born = date.fromisoformat(value.strip())
    except ValueError:
        raise CannotDerive("the stored value is not a date like 1990-12-31") from None
    today = date.today()
    return today.year - born.year - ((today.month, today.day) < (born.month, born.day)) >= years


FUNCTIONS = {"last4": last4, "country": country, "in_eu": in_eu, "age_over": age_over}


def run(value: str, function: str, argument: int | None) -> dict:
    return {"answer": FUNCTIONS[function](value, argument)}
