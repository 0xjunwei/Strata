"""File-order inventory derived only from validated ELF header coordinates."""
import csv
from io import StringIO
import json
import re

SCOPES = ("all", "outside", "notes", "loads", "unclassified")
PAGE = 25
COLUMNS = ("kind", "file_offset", "file_end", "bytes", "program_header_index", "header_offset",
           "segment", "mapped_start", "mapped_end")
SCOPE = ("File offsets and mapped ends are inclusive. Only PT_LOAD data maps to virtual memory. "
         "PT_NOTE contents were excluded. Unclassified bytes have no established purpose.")


def partition(header_bytes, coverage, size, loads, notes):
    """Cover [0, size) exactly once. Empty headers never create byte ranges."""
    table = int(coverage["ELF table offset"])
    width = coverage["ELF entry bytes"]
    spans = []

    def add(start, length, kind, slot=None, load=None):
        if length:
            spans.append(dict(kind=kind, file_offset=str(start), file_end=str(start + length - 1),
                              bytes=str(length), program_header_index=slot,
                              header_offset=str(table + slot * width) if slot is not None else None,
                              segment=load.index if load else None,
                              mapped_start=hex(load.base) if load else None,
                              mapped_end=hex(load.base + length - 1) if load else None))

    add(0, header_bytes, "ELF header")
    add(table, width * coverage["ELF program headers"], "Program table")
    for slot, start, length in notes:
        add(start, length, "PT_NOTE", slot)
    for load in loads:
        add(load.file, load.length, "PT_LOAD", load.slot, load)
    ordered = sorted(spans, key=lambda row: int(row["file_offset"]))
    spans.clear()
    cursor = 0
    for row in ordered:
        start = int(row["file_offset"])
        if start < cursor or int(row["file_end"]) >= size:
            raise ValueError("Inconsistent ELF file coverage.")
        add(cursor, start - cursor, "Unclassified")
        spans.append(row)
        cursor = int(row["file_end"]) + 1
    add(cursor, size - cursor, "Unclassified")
    return spans


def review(db, args, *, full=False):
    from . import memory_layout

    scope = args.get("scope")
    if scope not in SCOPES or set(args) - ({"scope"} if full else {"scope", "offset"}):
        raise ValueError("Choose an ELF file filter. Exports include every matching page.")
    offset = args.get("offset", "0")
    if not isinstance(offset, str) or not re.fullmatch(r"0|[1-9][0-9]{0,3}", offset):
        raise ValueError("Invalid ELF file page.")
    offset = int(offset)
    data = memory_layout.page(db, limit=1, file_regions=True)
    if "file_regions" not in data:
        raise ValueError("Requires an ELF core indexed with PT_NOTE coordinates. Import into a new case.")
    rows = data["file_regions"]
    selected = {"notes": "PT_NOTE", "loads": "PT_LOAD", "unclassified": "Unclassified"}
    totals = {k: 0 for k in ("ELF header", "Program table", "PT_NOTE", "PT_LOAD", "Unclassified")}
    matches = []
    for row in rows:
        kind = row["kind"]
        totals[kind] += int(row["bytes"])
        if scope == "all" or (scope == "outside" and kind != "PT_LOAD") or kind == selected.get(scope):
            matches.append(row)
    if offset and (offset % PAGE or offset >= len(matches)):
        raise ValueError("Invalid ELF file page.")
    return dict(source=data["source"], sha256=data["sha256"], file_size=data["file_size"],
                coverage=data["coverage"], scope=scope, interpretation=SCOPE, offset=offset, page_size=PAGE,
                bytes_by_kind={k: str(n) for k, n in totals.items()}, total=len(matches),
                total_bytes=str(sum(int(r["bytes"]) for r in matches)),
                intervals=matches if full else matches[offset:offset+PAGE])


def export(db, args, fmt):
    from .timeline import _spreadsheet

    data = review(db, args, full=True)
    if fmt == "json":
        return json.dumps(data, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    report = data["coverage"]
    common = {k: data[k] for k in ("source", "sha256", "file_size", "scope", "total", "total_bytes")}
    common.update(layout=report["Layout"], table_offset=report["ELF table offset"],
                  entry_bytes=report["ELF entry bytes"], note_headers=report["PT_NOTE headers"],
                  empty_notes=report["Empty PT_NOTE headers"], note_index_sha256=report["PT_NOTE index SHA-256"],
                  map_sha256=report["Map SHA-256"], interpretation=SCOPE)
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([*COLUMNS, *common])
    for row in data["intervals"]:
        writer.writerow(_spreadsheet(v) for v in (*(row[k] for k in COLUMNS), *common.values()))
    return output.getvalue().encode("utf-8-sig")
