"""Make a stored value suit a form field."""


class DoesNotFit(Exception):
    pass


def fit(value: str, max_length: int | None, multiline: bool) -> str:
    if not multiline:
        value = ", ".join(line.strip() for line in value.splitlines() if line.strip())
    if max_length and len(value) > max_length:
        value = "".join(c for c in value if c.isalnum())   # 123-45-6789 in a 9-character field
        if len(value) > max_length:
            raise DoesNotFit()
    return value
