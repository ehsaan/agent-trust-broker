"""Read and fill PDF forms. The file comes from an agent, so this runs in a separate process
with limits, and the result has everything removed that could act when the owner opens it."""
import asyncio, base64, io, json, resource, sys
from pathlib import Path

from .fit import DoesNotFit, fit
from .sessions import WorkerError

APP = Path(__file__).parent.parent
MAX_FIELDS = 2000
REMOVE = {"/AA", "/OpenAction", "/JS", "/JavaScript", "/XFA", "/EmbeddedFiles", "/EmbeddedFile", "/EF", "/AF",
          "/RichMediaContent", "/Launch", "/SubmitForm", "/ImportData"}
SAFE_ACTIONS = {"/GoTo", "/Named"}


class BadPdf(Exception):
    """The message is shown to the agent, so it must not contain a value."""


def _read(data: bytes):
    from pypdf import PdfReader
    reader = PdfReader(io.BytesIO(data))
    if reader.is_encrypted and not reader.decrypt(""):
        raise BadPdf("the PDF needs a password")
    return reader


def _fields(reader) -> dict:
    found = reader.get_fields() or {}
    if len(found) > MAX_FIELDS:
        raise BadPdf("the PDF has too many fields")
    return {n: f for n, f in found.items() if f.get("/FT") in ("/Tx", "/Btn", "/Ch") and not int(f.get("/Ff", 0) or 0) & 65536}


def _max_lengths(reader) -> dict[str, int]:
    """Field name -> its length limit, which may be set on a parent field."""
    out = {}
    for page in reader.pages:
        for note in page.get("/Annots") or []:
            node, names, limit = note.get_object(), [], None
            for _ in range(50):   # a hostile file could have a loop
                if "/T" in node:
                    names.append(str(node["/T"]))
                limit = limit if limit is not None else node.get("/MaxLen")
                if "/Parent" not in node:
                    break
                node = node["/Parent"].get_object()
            if limit is not None:
                out[".".join(reversed(names))] = int(limit)
    return out


def _options(field) -> list[str]:
    if field.get("/FT") == "/Ch":
        return [str(o[-1] if isinstance(o, list) else o) for o in field.get("/Opt", [])]
    return [str(s) for s in field.get("/_States_", [])]


def inspect(data: bytes) -> dict:
    kinds = {"/Tx": "text", "/Btn": "checkbox", "/Ch": "choice"}
    out = []
    for name, f in _fields(_read(data)).items():
        entry = {"name": name, "type": kinds[f["/FT"]]}
        if f.get("/TU"):
            entry["label"] = str(f["/TU"])[:200]
        if options := _options(f):
            entry["options"] = options[:50]
        out.append(entry)
    return {"fields": out}


def _clean(writer):
    """Remove scripts, attachments, and actions that send data or open something."""
    from pypdf.generic import ArrayObject, DictionaryObject
    stack, seen = [writer._root_object, *[o for o in writer._objects if o is not None]], set()
    while stack:
        o = stack.pop()
        if id(o) in seen:
            continue
        seen.add(id(o))
        if isinstance(o, DictionaryObject):
            for key in [k for k in o if k in REMOVE]:
                del o[key]
            for key in ("/A", "/PA", "/Next"):
                action = o.get(key)
                if action is not None and hasattr(action, "get_object"):
                    action = action.get_object()
                if isinstance(action, DictionaryObject) and action.get("/S") not in SAFE_ACTIONS or \
                        (isinstance(action, ArrayObject) and key == "/Next"):
                    del o[key]
            stack.extend(dict.values(o))
        elif isinstance(o, ArrayObject):
            stack.extend(list.__iter__(o))


def fill(data: bytes, values: dict[str, str], secret: list[str]) -> bytes:
    from pypdf import PdfWriter
    reader = _read(data)
    known, limits, ready = _fields(reader), _max_lengths(reader), {}
    for name, value in values.items():
        f = known.get(name)
        if f is None:
            raise BadPdf(f"the PDF has no field named {name!r}")
        if f["/FT"] == "/Tx":
            try:
                ready[name] = fit(value, limits.get(name), bool(int(f.get("/Ff", 0) or 0) & 4096))
            except DoesNotFit:
                raise BadPdf(f"the value does not fit in {name!r}") from None
        elif name in secret:
            raise BadPdf(f"{name!r} is not a text field")
        elif value not in (options := _options(f)):
            raise BadPdf(f"{name!r} must be one of {options[:50]}")
        else:
            ready[name] = value
    writer = PdfWriter(clone_from=reader)
    for page in writer.pages:
        if "/Annots" in page:
            writer.update_page_form_field_values(page, ready, auto_regenerate=False)
    _clean(writer)
    writer.compress_identical_objects(remove_duplicates=False, remove_unreferenced=True)   # drop what was cut loose
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def main():
    """One job from standard input, one answer to standard output."""
    resource.setrlimit(resource.RLIMIT_AS, (2**30, 2**30))
    resource.setrlimit(resource.RLIMIT_CPU, (25, 25))
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    job = json.load(sys.stdin)
    try:
        data = base64.b64decode(job["pdf"])
        if job["op"] == "inspect":
            out = inspect(data)
        else:
            out = {"pdf": base64.b64encode(fill(data, job["values"], job["secret"])).decode()}
    except BadPdf as e:
        out = {"error": str(e)}
    except Exception:   # no details: they could hold a value
        out = {"error": "the PDF could not be processed"}
    json.dump(out, sys.stdout)


async def run(job: dict) -> dict:
    p = await asyncio.create_subprocess_exec(
        sys.executable, "-P", "-m", "browser_worker.pdf", stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
        env={"PYTHONPATH": str(APP), "PYTHONDONTWRITEBYTECODE": "1"})
    try:
        out, _ = await asyncio.wait_for(p.communicate(json.dumps(job).encode()), 40)
        result = json.loads(out)
    except (TimeoutError, ValueError):
        raise WorkerError("the PDF could not be processed") from None
    finally:
        if p.returncode is None:
            p.kill()
    if "error" in result:
        raise WorkerError(result["error"])
    return result


if __name__ == "__main__":
    main()
