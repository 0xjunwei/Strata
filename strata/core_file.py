"""Shared file-order coverage for validated core layouts. Never open the original capture."""
import csv
from io import StringIO
import json
import re

PAGE = 25


def partition(size, spans, gap):
    """Fill gaps only after checking the nonempty spans. File end offsets are inclusive."""
    result = []
    cursor = 0
    for row in sorted(spans, key=lambda r: int(r["file_offset"])):
        start, end = int(row["file_offset"]), int(row["file_end"])
        if not cursor <= start <= end < size or int(row["bytes"]) != end - start + 1:
            raise ValueError("Inconsistent core file coverage.")
        if start > cursor:
            result.append(gap(cursor, start - cursor))
        result.append(row)
        cursor = end + 1
    if cursor < size:
        result.append(gap(cursor, size - cursor))
    return result


def split_selection(parts, regions):
    """Intersect the selected file offsets with a validated file partition in one pass."""
    minidump = "directory_index" in regions[0]
    physical = regions[0]["kind"] in ("LiME header", "Dump header")
    inventory = iter(regions)
    region = next(inventory, None)
    for part in parts:
        start, end = int(part["file_offset"]), int(part["file_end"])
        while start <= end:
            while region and int(region["file_end"]) < start:
                region = next(inventory, None)
            if part["status"] == "Outside capture":
                current = {}
                last = end
            else:
                if not region or int(region["file_offset"]) > start:
                    raise ValueError("Incomplete file region coverage.")
                current = region
                last = min(end, int(current["file_end"]))
                # A command can reference a segment without containing mapped bytes.
                if current["mapped_start"] is not None:
                    if (current["segment"] != part["segment"] or last != end
                            or start != int(part["file_offset"])):
                        raise ValueError("Inconsistent mapped file region.")
                elif part["segment"] is not None:
                    raise ValueError("Unexpected mapping outside segment data.")
            yield dict(part, file_offset=str(start), file_end=str(last), bytes=str(last-start+1),
                       region_kind=current.get("kind"), region_offset=current.get("file_offset"),
                       region_end=current.get("file_end"), region_command_index=current.get("command_index"),
                       region_program_header_index=current.get("program_header_index"),
                       region_header_offset=current.get("directory_offset") if minidump else
                       current.get("command_offset", current.get("header_offset")),
                       **(dict(region_segment=current.get("segment")) if physical else {}),
                       **(dict(region_directory_index=current.get("directory_index"),
                               region_stream_type=current.get("stream_type")) if minidump else {}))
            start = last + 1


def review(db, args, *, full, name, marker, filters, interpretation, layouts=None):
    from . import memory_layout

    scope = args.get("scope")
    if scope not in filters or set(args) - ({"scope"} if full else {"scope", "offset"}):
        raise ValueError(f"Choose one of the {name} file filters. Exports include every matching page.")
    offset = args.get("offset", "0")
    if not isinstance(offset, str) or not re.fullmatch(r"0|[1-9][0-9]{0,4}", offset):
        raise ValueError("Invalid core file page.")
    offset = int(offset)
    data = memory_layout.page(db, limit=1, file_regions=True)
    if marker is None and data["coverage"]["Layout"] not in (layouts or (name,)):
        raise ValueError(f"Select an indexed {name} capture.")
    if "file_regions" not in data or (marker is not None and marker not in data["coverage"]):
        label = name if name == "minidump" else f"{name} core"
        raise ValueError(f"Indexed {label} file coverage is required. Import into a new case.")
    totals = dict.fromkeys(filters["all"], 0)
    matches = []
    for row in data["file_regions"]:
        kind = row["kind"]
        totals[kind] += int(row["bytes"])
        if kind in filters[scope]:
            matches.append(row)
    if offset and (offset % PAGE or offset >= len(matches)):
        raise ValueError("Invalid core file page.")
    return dict(source=data["source"], sha256=data["sha256"], file_size=data["file_size"],
                coverage=data["coverage"], scope=scope, interpretation=interpretation, offset=offset, page_size=PAGE,
                bytes_by_kind={k: str(n) for k, n in totals.items()}, total=len(matches),
                total_bytes=str(sum(int(r["bytes"]) for r in matches)),
                intervals=matches if full else matches[offset:offset+PAGE])


def export(data, fmt, columns, **extra):
    from .timeline import _spreadsheet

    if fmt == "json":
        return json.dumps(data, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    report = data["coverage"]
    common = {k: data[k] for k in ("source", "sha256", "file_size", "scope", "total", "total_bytes")}
    common.update(layout=report["Layout"], **extra, map_sha256=report.get("Map SHA-256"),
                  interpretation=data["interpretation"])
    output = StringIO(newline="")
    writer = csv.writer(output)
    writer.writerow([*columns, *common])
    for row in data["intervals"]:
        writer.writerow(_spreadsheet(v) for v in (*(row[k] for k in columns), *common.values()))
    return output.getvalue().encode("utf-8-sig")
