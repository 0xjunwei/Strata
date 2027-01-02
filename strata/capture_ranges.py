"""Compare indexed address coverage on one explicit axis without reading capture bytes."""
from collections import defaultdict
import csv
from datetime import datetime, timezone
import io
import json

from . import __version__, capture_comparison, jobs, mach_file, memory_layout, minidump_file, timeline

MODE = "memory-ranges"
LIMITS = ("Only compatible saved maps count. Excluded cases are listed separately. "
          "Equal addresses do not establish the same process, host, time or byte contents. "
          "Captures were not reopened. Check original inputs and address spaces independently. "
          "Only a translated file offset identifies stored bytes. Declarations describe whole segments or runs. "
          "ELF header and Mach-O command indexes start at zero. Permissions do not establish execution.")
SOURCE = ("source_id", "sha256", "file_bytes", "reader", "layout", "address_role",
          "map_check", "map_sha256", "import_issues")
REFERENCES = ("elf_table_offset", "elf_entry_bytes", "command_index_sha256",
              "directory_entry_offset", "list_offset", "directory_sha256")
PART = ("status", "bytes", "address_start", "address_end", "file_offset", "file_end",
        "segment", "header_offset")
TOTALS = ("file_backed_bytes", "unbacked_bytes", "outside_declared_bytes", "mapped_runs",
          "longest_run_bytes", "first_unmapped_part", "first_jump_part")


# Only copy validated map references. Coverage can also contain private process,
# thread and exception metadata that do not belong to a range comparison.
def _references(coverage):
    layout = coverage["Layout"]
    if layout in memory_layout.ELF_LAYOUTS and "ELF table offset" in coverage:
        return dict(elf_table_offset=coverage["ELF table offset"], elf_entry_bytes=coverage["ELF entry bytes"])
    if layout.startswith("Mach-O") and mach_file.MARKER in coverage:
        return dict(command_index_sha256=coverage[mach_file.MARKER])
    if layout.startswith("Minidump"):
        fields = dict(directory_entry_offset=coverage["Directory entry offset"], list_offset=coverage["List offset"])
        if minidump_file.MARKER in coverage:
            fields["directory_sha256"] = coverage[minidump_file.MARKER]
        return fields
    return {}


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


def _overlap(rows, query, stopped):
    """Partition at changes of backing cases. Keep adjacent parts of one case together."""
    if len(rows) < 2:
        return None, []
    start, stop = int(query["start"], 16), int(query["end"], 16) + 1
    edges = defaultdict(list)
    edges[stop] = []  # Include trailing gaps, even when no map backs any byte.
    unique = {}
    for row in rows:
        index = row["case_index"]
        unique[index] = 0
        for number, part in enumerate(row["parts"], 1):
            if part["status"] == "File-backed":
                edges[int(part["address_start"], 16)].append((index, number))
                edges[int(part["address_end"], 16) + 1].append((index, 0))
    spans, active, first = [], {}, {}
    common = 0
    for address in sorted(edges):
        if stopped():
            raise jobs.Cancelled
        before = active.copy()
        # Close a part (zero) before opening the next part at the same address.
        for index, number in sorted(edges[address]):
            if number:
                active[index] = number
            else:
                del active[index]
        if address != stop and before.keys() == active.keys():
            continue
        if address > start:
            count = address - start
            if len(before) == len(rows):
                common += count
            elif len(before) == 1:
                unique[next(iter(before))] += count
            backing = [dict(case_index=i, first_part=first[i], last_part=before[i]) for i in sorted(before)]
            spans.append(dict(address_start=hex(start), address_end=hex(address - 1),
                              bytes=str(count), backing=backing))
        start, first = address, active.copy()
    for row in rows:
        row["only_here_bytes"] = str(unique[row["case_index"]])
    return str(common), spans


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
        row.update(_references(result["coverage"]))
        # Address selection already projects a bounded set of validated fields,
        # identical for every part of this map, including gaps with null citations.
        row["parts"] = result["parts"]
        case.update(coverage="Included", direct=1)
        included.append(row)
    common, spans = _overlap(included, query, stopped)
    return dict(version=__version__, generated=datetime.now(timezone.utc).isoformat(), mode=MODE,
                value=value, query=query, included=len(included), common_bytes=common, spans=spans, cases=cases,
                records=records, limits=LIMITS, start=None, end=None, stages=[], flows=[])


def export_csv(report):
    """One interval per row, plus one explicit row for each excluded case."""
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    query = report["query"]
    fields = ("case_index", *SOURCE, "mapping", *TOTALS, "only_here_bytes")
    # Different formats can contribute different fields. Preserve the original
    # columns and append the union, even if the first case was excluded.
    extra = dict.fromkeys(key for row in report["records"] if row["parts"]
                          for key in row["parts"][0] if key not in PART)
    references = [key for key in REFERENCES if any(key in r for r in report["records"])]
    writer.writerow(["case_title", "coverage", "mode", *query, "included", "common_bytes", "same_capture_indexes", *fields,
                     "part", *PART, "limits", *references, *extra])
    for row in report["records"]:
        case = report["cases"][row["case_index"]]
        prefix = [case["title"], case["coverage"], MODE, *query.values(), report["included"],
                  report["common_bytes"], json.dumps(row["same_capture_indexes"]), *(row[k] for k in fields)]
        for n, part in enumerate(row["parts"] or [{}], 1):
            line = [*prefix, n if part else None, *(part.get(k) for k in PART), report["limits"]]
            line.extend(row.get(k) for k in references)
            line.extend(part.get(k) for k in extra)
            writer.writerow(timeline._spreadsheet(str(v).lower() if isinstance(v, bool) else v) for v in line)
    return output.getvalue().encode("utf-8-sig")


def export_spans(report):
    """One row per address span. Part numbers refer to the original case intervals."""
    if report["mode"] != MODE or not report["spans"]:
        raise ValueError("Span CSV requires at least two compatible maps in memory-ranges.")
    output = io.StringIO(newline="")
    writer = csv.writer(output)
    query = report["query"]
    fields = ("coverage", "source_id", "sha256", "map_sha256", "first_part", "last_part")
    columns, sources = [], []
    for row in report["records"]:
        i = row["case_index"]
        columns.extend(f"{chr(65+i)}_{key}" for key in fields)
        sources.append((report["cases"][i]["coverage"], row["source_id"], row["sha256"], row["map_sha256"]))
    writer.writerow([*query, "span", "address_start", "address_end", "bytes", "backed_case_indexes",
                     *columns, "limits"])
    for number, span in enumerate(report["spans"], 1):
        refs = {r["case_index"]: r for r in span["backing"]}
        line = [*query.values(), number, span["address_start"], span["address_end"], span["bytes"],
                json.dumps(list(refs))]
        for i, source in enumerate(sources):
            ref = refs.get(i, {})
            line.extend((*source, ref.get("first_part"), ref.get("last_part")))
        line.append(report["limits"])
        writer.writerow(timeline._spreadsheet(v) for v in line)
    return output.getvalue().encode("utf-8-sig")
