"""Fill secrets into a document that only the owner can download."""
import base64, re

from ..worker import Worker

PLACEHOLDER = re.compile(r"\{\{\s*([a-z0-9][a-z0-9_-]{0,63})\s*\}\}")


def placeholders(template: str) -> list[str]:
    return sorted(set(PLACEHOLDER.findall(template)))


def file_name(name: str, extension: str) -> str:
    """The extension is ours, so a template cannot become a web page or a program."""
    stem = re.sub(r"[^A-Za-z0-9_-]+", "-", name.rsplit(".", 1)[0]).strip("-")[:60]
    return f"{stem or 'document'}-filled.{extension}"


async def run(worker: Worker, context: dict, values: dict[str, str]) -> tuple[str, bytes]:
    if "template" in context:
        text = PLACEHOLDER.sub(lambda m: values[m[1]], context["template"])
        return file_name(context["name"], "txt"), text.encode()
    filled = {**context["text"], **{f: values[i] for f, i in context["fields"].items()}}
    out = await worker.call("pdf/fill", pdf=base64.b64encode(context["pdf"]).decode(), values=filled,
                            secret=list(context["fields"]))
    return file_name(context["name"], "pdf"), base64.b64decode(out["pdf"])
