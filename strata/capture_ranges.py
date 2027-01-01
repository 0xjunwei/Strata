"""Compare indexed address coverage on one explicit axis without reading capture bytes."""
from collections import defaultdict
import csv
from datetime import datetime, timezone
import io
import json

from . import __version__, capture_comparison, jobs, memory_layout, timeline

MODE = "memory-ranges"
LIMITS = ("Only compatible saved maps count. Excluded cases are listed separately. "
          "Equal addresses do not establish the same process, host, time or byte contents. "
          "Captures were not reopened. Check original inputs and address spaces independently.")
SOURCE = ("source_id", "sha256", "file_bytes", "reader", "layout", "address_role",
          "map_check", "map_sha256", "import_issues")
PART = ("status", "bytes", "address_start", "address_end", "file_offset", "file_end",
        "segment", "header_offset")
TOTALS = ("file_backed_bytes", "unbacked_bytes", "outside_declared_bytes", "mapped_runs",
          "longest_run_bytes", "first_unmapped_part", "first_jump_part")


def _query(value):
    fields = value.split()
    if len(fields) != 3 or fields[0] not in ("virtual", "physical"):
        raise ValueError("Enter virtual or physical, then a start address and byte count.")
    start, count = map(memory_layout._number, fields[1:])
    if not count or start + count > 1 << 64:
        raise ValueError("Enter a positive byte count that stays within 64 bits.")
    return dict(role=fields[0].capitalize() + " address", start=hex(start), end=hex(start+count-1),
                requested_bytes=str(count))


def _exclude(source, query):
    if source["status"] == "Size conflict":
        return "Size conflict"
    if source["different_map_indexes"]:
        return "Conflicting maps for one capture"
    if source["address_role"] is None:
        return "No address map"
    if source["address_role"] != query["role"]:
        return "Address role differs"
    if memory_layout.ELF_LAYOUTS.get(source["layout"]) == 32 and int(query["end"], 16) >= 1 << 32:
        return "Outside ELF32 address width"
    return None


def _overlap(rows, stopped):
    """Sweep half-open backing intervals, including adjacent segments of a single map."""
    if len(rows) < 2:
        return None
    edges = defaultdict(list)
    unique = {}
    for row in rows:
        index = row["case_index"]
        unique[index] = 0
        for part in row["parts"]:
            if part["status"] == "File-backed":
                edges[int(part["address_start"], 16)].append((index, True))
                edges[int(part["address_end"], 16)+1].append((index, False))
    previous = common = 0
    active = set()
    for address in sorted(edges):
        if stopped():
            raise jobs.Cancelled
        if len(active) == len(rows):
            common += address - previous
        elif len(active) == 1:
            unique[next(iter(active))] += address - previous
        # At the same address close the earlier range before opening the next.
        for index, entering in sorted(edges[address]):
            if entering:
                active.add(index)
            else:
                active.remove(index)
        previous = address
    for row in rows:
        row["only_here_bytes"] = str(unique[row["case_index"]])
    return str(common)


def scan(paths, value, start, end, progress, stopped):
    if start != "" or end != "":
        raise ValueError("Memory maps are undated. Clear the UTC range.")
    query = _query(value)
    maps = {}
    cases, inputs = capture_comparison.read_inputs(paths, progress, stopped, maps=maps)
    indexed = {r["case_index"]: r for r in inputs}
    records, included = [], []
    for i, case in enumerate(cases):
        if stopped():
            raise jobs.Cancelled
        source = indexed.get(i)
        exclusion = _exclude(source, query) if source else case["coverage"]
        row = dict(case_index=i, same_capture_indexes=source["peer_indexes"] if source else [], **{k: (source or {}).get(k) for k in SOURCE},
                   mapping=None, **dict.fromkeys(TOTALS), only_here_bytes=None, parts=[])
        records.append(row)
        if exclusion:
            case["coverage"] = exclusion
            continue
        result = memory_layout.select(maps[i], address=query["start"], length=query["requested_bytes"])
        stats = {**result["selection"], **result["continuity"]}
        row.update({k: stats[k] for k in ("mapping", *TOTALS)})
        row["parts"] = [{k: p[k] for k in PART} for p in result["parts"]]
        case.update(coverage="Included", direct=1)
        included.append(row)
    common = _overlap(included, stopped)
    return dict(version=__version__, generated=datetime.now(timezone.utc).isoformat(), mode=MODE,
                value=value, query=query, included=len(included), common_bytes=common, cases=cases,
                records=records, limits=LIMITS, start=None, end=None, stages=[], flows=[])


def export_csv(report):
    """One interval per row, plus one explicit row for each excluded case."""
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    query = report["query"]
    fields = ("case_index", *SOURCE, "mapping", *TOTALS, "only_here_bytes")
    writer.writerow(["case_title", "coverage", "mode", *query, "included", "common_bytes", "same_capture_indexes", *fields,
                     "part", *PART, "limits"])
    for row in report["records"]:
        case = report["cases"][row["case_index"]]
        prefix = [case["title"], case["coverage"], MODE, *query.values(), report["included"],
                  report["common_bytes"], json.dumps(row["same_capture_indexes"]), *(row[k] for k in fields)]
        for n, part in enumerate(row["parts"] or [{}], 1):
            line = [*prefix, n if part else None, *(part.get(k) for k in PART), report["limits"]]
            writer.writerow(timeline._spreadsheet(v) for v in line)
    return output.getvalue().encode("utf-8-sig")
