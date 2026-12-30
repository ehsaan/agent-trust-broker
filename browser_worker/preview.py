"""Draw a page of a PDF, so that the owner sees a form before private values go in.

The file comes from an agent and PDFium is a large C++ program, so this runs in a process of its own that gets no
private value, and that gives up everything except memory and its answer before it looks at the file."""
import base64, ctypes, platform, struct, zlib

MAX_WIDTH, MAX_HEIGHT = 1200, 1700
MIN_SEEN = 5           # pixels; a smaller field counts as not visible
MAX_MARKED = 50        # pages with private values that are looked at

# read write close fstat lseek mmap mprotect munmap brk mremap madvise futex getrandom clock_gettime getpid
# rt_sigaction rt_sigprocmask rt_sigreturn sigaltstack exit exit_group
CALLS = {"x86_64": (0xC000003E, (0, 1, 3, 5, 8, 9, 10, 11, 12, 25, 28, 202, 318, 228, 39, 13, 14, 15, 131, 60, 231)),
         "aarch64": (0xC00000B7, (63, 64, 57, 80, 62, 222, 226, 215, 214, 216, 233, 98, 278, 113, 172, 134, 135, 139, 132, 93, 94))}


def lock():
    """From here on, the kernel refuses everything else: no files, network, programs, or other processes."""
    if platform.machine() not in CALLS:
        raise OSError("no list of system calls for this processor")
    arch, calls = CALLS[platform.machine()]
    load, equal, answer, allow, refuse = 0x20, 0x15, 0x06, 0x7FFF0000, 0x00050001   # refuse: "not permitted"
    code = [(load, 0, 0, 4), (equal, 1, 0, arch), (answer, 0, 0, 0x80000000), (load, 0, 0, 0)]
    code += [(equal, len(calls) - i, 0, n) for i, n in enumerate(calls)]
    code += [(answer, 0, 0, refuse), (answer, 0, 0, allow)]
    raw = ctypes.create_string_buffer(b"".join(struct.pack("=HBBI", *c) for c in code))

    class Program(ctypes.Structure):
        _fields_ = [("length", ctypes.c_ushort), ("code", ctypes.c_void_p)]
    libc, zero = ctypes.CDLL(None, use_errno=True), ctypes.c_ulong(0)
    program = Program(len(code), ctypes.addressof(raw))
    if libc.prctl(38, ctypes.c_ulong(1), zero, zero, zero) or libc.prctl(22, ctypes.c_ulong(2), ctypes.byref(program), zero, zero):
        raise OSError("the kernel did not accept the limits")


def _png(width: int, height: int, stride: int, rgb: bytes) -> bytes:
    def chunk(kind, data):
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    rows = b"".join(b"\0" + rgb[y * stride:y * stride + width * 3] for y in range(height))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 6)) + chunk(b"IEND", b""))


def draw(data: bytes, places: list[dict], number: int | None) -> dict:
    """places: where private values go, as {field, page, box}, in the order of the pages."""
    import pypdfium2
    from pypdfium2 import raw
    lock()
    pdf = pypdfium2.PdfDocument(data)
    pdf.init_forms()
    seen: dict[int, list] = {}

    def size(page):
        w, h = page.get_size()
        scale = min(MAX_WIDTH / max(w, 1), MAX_HEIGHT / max(h, 1), 3)
        return max(1, round(w * scale)), max(1, round(h * scale)), scale

    for n in sorted({p["page"] for p in places})[:MAX_MARKED]:
        page = pdf[n - 1]
        width, height, _ = size(page)
        for p in (p for p in places if p["page"] == n and p["box"]):
            corners = []
            for x, y in (p["box"][:2], p["box"][2:]):
                dx, dy = ctypes.c_int(), ctypes.c_int()
                raw.FPDF_PageToDevice(page, 0, 0, width, height, 0, x, y, dx, dy)   # knows about rotated and cut pages
                corners.append((min(max(dx.value, 0), width), min(max(dy.value, 0), height)))
            (x1, x2), (y1, y2) = sorted(c[0] for c in corners), sorted(c[1] for c in corners)
            if x2 - x1 >= MIN_SEEN and y2 - y1 >= MIN_SEEN:
                seen.setdefault(n, []).append({"field": p["field"], "x": x1 / width, "y": y1 / height,
                                               "w": (x2 - x1) / width, "h": (y2 - y1) / height})
    number = number or min(seen, default=1)
    if not 1 <= number <= len(pdf):
        raise ValueError
    page = pdf[number - 1]
    b = page.render(scale=size(page)[2], rev_byteorder=True)
    if b.n_channels != 3:
        raise ValueError
    return {"page": number, "pages": len(pdf), "private_pages": sorted(seen), "marks": seen.get(number, []),
            "seen": sorted({m["field"] for marks in seen.values() for m in marks}),
            "png": base64.b64encode(_png(b.width, b.height, b.stride, bytes(b.buffer))).decode()}
