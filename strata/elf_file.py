"""File-order inventory derived only from validated ELF header coordinates."""
from . import core_file

_KINDS = ("ELF header", "Program table", "PT_NOTE", "PT_LOAD", "Unclassified")
_FILTERS = {"all": _KINDS, "outside": tuple(k for k in _KINDS if k != "PT_LOAD"),
            "notes": ("PT_NOTE",), "loads": ("PT_LOAD",), "unclassified": ("Unclassified",)}
SCOPES = tuple(_FILTERS)
COLUMNS = ("kind", "file_offset", "file_end", "bytes", "program_header_index", "header_offset",
           "segment", "mapped_start", "mapped_end")
SCOPE = ("File offsets and mapped ends are inclusive. Only PT_LOAD data maps to virtual memory. "
         "PT_NOTE contents were excluded. Unclassified bytes have no established purpose.")


def partition(header_bytes, coverage, size, loads, notes):
    """Empty headers never create byte ranges."""
    table = int(coverage["ELF table offset"])
    width = coverage["ELF entry bytes"]

    def row(start, length, kind="Unclassified", slot=None, load=None):
        return dict(kind=kind, file_offset=str(start), file_end=str(start + length - 1),
                    bytes=str(length), program_header_index=slot,
                    header_offset=str(table + slot * width) if slot is not None else None,
                    segment=load.index if load else None,
                    mapped_start=hex(load.base) if load else None,
                    mapped_end=hex(load.base + length - 1) if load else None)

    spans = [row(0, header_bytes, "ELF header"), row(table, width * coverage["ELF program headers"], "Program table")]
    spans.extend(row(start, length, "PT_NOTE", slot) for slot, start, length in notes if length)
    spans.extend(row(r.file, r.length, "PT_LOAD", r.slot, r) for r in loads if r.length)
    return core_file.partition(size, spans, row)


def review(db, args, *, full=False):
    return core_file.review(db, args, full=full, name="ELF", marker="PT_NOTE index SHA-256",
                            filters=_FILTERS, interpretation=SCOPE)


def export(db, args, fmt):
    data = review(db, args, full=True)
    report = data["coverage"]
    return core_file.export(data, fmt, COLUMNS, table_offset=report["ELF table offset"],
                            entry_bytes=report["ELF entry bytes"], note_headers=report["PT_NOTE headers"],
                            empty_notes=report["Empty PT_NOTE headers"], note_index_sha256=report["PT_NOTE index SHA-256"])
