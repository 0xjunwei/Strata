"""File-order coverage from validated Windows x64 dump runs. No capture access."""
from . import core_file, windows_bitmap as bitmap

HEADER, DESCRIPTOR, SUMMARY = "Dump header", "Run descriptor", "Bitmap header"
BITS, ALIGNMENT, DATA = "Page bitmap", "Alignment area", "Page data"
_OUTSIDE = (HEADER, DESCRIPTOR, SUMMARY, BITS, ALIGNMENT)
_FILTERS = {"all": (*_OUTSIDE, DATA), "outside": _OUTSIDE, "index": (DESCRIPTOR, BITS), "pages": (DATA,)}
SCOPES = tuple(_FILTERS)
COLUMNS = ("kind", "file_offset", "file_end", "bytes", "segment", "header_offset", "bitmap_bit",
           "mapped_start", "mapped_end")


def partition(coverage, regions):
    # Called after full run validation and map checksum verification. A bitmap byte
    # can describe several runs. Count the bitmap once, including its last partial byte.
    rows = []
    is_bitmap = coverage["Dump type"] in bitmap.SIGNATURES

    def add(kind, start, stop, run=None):
        if start == stop:
            return
        mapped = kind == DATA
        rows.append(dict(kind=kind, file_offset=str(start), file_end=str(stop-1), bytes=str(stop-start),
                         segment=run.index if run else None, header_offset=str(run.header) if run else None,
                         bitmap_bit=str(run.base // bitmap.PAGE % 8) if run and is_bitmap else None,
                         mapped_start=hex(run.base) if mapped else None,
                         mapped_end=hex(run.base+run.length-1) if mapped else None))

    if is_bitmap:
        stop = bitmap.START + (int(coverage["Bitmap bits"]) + 7) // 8
        add(HEADER, 0, bitmap.HEADER)
        add(SUMMARY, bitmap.HEADER, bitmap.START)
        add(BITS, bitmap.START, stop)
        add(ALIGNMENT, stop, int(coverage["First page offset"]))
    else:
        width = coverage["Run descriptor bytes"]
        add(HEADER, 0, regions[0].header)
        for run in regions:
            add(DESCRIPTOR, run.header, run.header + width, run)
        add(HEADER, regions[-1].header + width, bitmap.HEADER)
    for run in regions:
        if run.length:
            add(DATA, run.file, run.file + run.length, run)
    return rows


def bitmap_pages(segments, pos):
    """Describe only the declared bits of one bitmap byte from validated runs."""
    first = (pos - bitmap.START) * 8
    pages = []
    for run in segments:
        base = int(run["base_page"])
        if base >= first + 8:
            break
        for page in range(max(first, base), min(first + 8, base + int(run["page_count"]))):
            offset = run["file_offset"]
            pages.append(dict(bit=page-first, page=str(page), segment=run["segment"],
                              address_start=hex(page * bitmap.PAGE),
                              file_offset=None if offset is None else str(int(offset) + (page-base) * bitmap.PAGE)))
    return pages


def review(db, args, *, full=False):
    from .memory_layout import DUMP_NAME

    scope = ("File offsets are decimal. Ends are inclusive. Only page data maps to physical memory. "
             "Header offsets cite the run descriptor or the starting bitmap byte and bit (least significant first). "
             "Alignment contents are unknown. Omitted pages have no file bytes.")
    return core_file.review(db, args, full=full, name="Windows x64 dump", marker=None,
                            layouts=(DUMP_NAME, bitmap.NAME), filters=_FILTERS, interpretation=scope)


def export(db, args, fmt):
    data = review(db, args, full=True)
    coverage = data["coverage"]
    return core_file.export(data, fmt, COLUMNS, dump_type=coverage["Dump type"],
                            bitmap_bits=coverage.get("Bitmap bits"), map_check=coverage["Map check"])
