"""Per-source journal coverage and cited entries in index or export order."""
import csv
import io

from . import clock, journal_clock, journal_export, native_journal, timeline

SCOPES = ("journal", "journal-entries")
LIMITATION = ("Reception bounds describe observed entries only. They do not establish startup, shutdown or "
              "uptime. Verify host and boot independently. Equal IDs across sources remain separate. "
              "Entries without a usable ID cannot be assigned to a boot.")
_SOURCE = ("source_id", "source", "sha256", "kind", "boot_id")
_READING = ("id", "number", "locator", "entry_bytes", "sequence", "sequence_id", "sequence_status", "time", "status", "realtime_us", "monotonic_us")
_COUNTS = ("entries", "dated", "undated", "monotonic_readings")
_EXAMPLES = ("earliest", "latest", "undated_example")


def _reading(item):
    return {key: item[key] for key in _READING}


def _citation(item):
    return dict(_reading(item), boot_id=item["boot_id"])


def _observe(group, item):
    group["entries"] += 1
    group["monotonic_readings"] += int(item["monotonic_us"] is not None)
    if item["time"] is None:
        group["undated"] += 1
        if group["undated_example"] is None:
            group["undated_example"] = _citation(item)
        return
    # Compare exact reception clocks, never the order of entries or a floating-point timestamp.
    # Retain the first citation for a tie. Drill-down returns every matching entry.
    group["dated"] += 1
    value = int(item["realtime_us"])
    if group["earliest"] is None or value < int(group["earliest"]["realtime_us"]):
        group["earliest"] = _citation(item)
    if group["latest"] is None or value > int(group["latest"]["realtime_us"]):
        group["latest"] = _citation(item)


def selection(db, args, source, offset, max_rows, max_bytes):
    scope = args["scope"]
    detail = scope == "journal-entries"
    boot = args.get("boot", "")
    if set(args) - {"scope", "offset", "boot", "source_id"}:
        raise ValueError("Unknown journal boot filter.")
    if boot not in ("", "missing") and not journal_clock.valid_boot(boot):
        raise ValueError("Choose a recorded boot ID or missing IDs.")
    if detail and (source is None or not boot):
        raise ValueError("Select a source and boot ID group.")
    filters = dict(scope=scope, source_id=source, boot=boot.lower())
    groups = {}
    rows = []
    notices = []
    counts = dict(entries=0, dated=0, undated=0, missing_id=0)
    for item in journal_clock.entries(db, clock._SELECT, notices, max_rows, max_bytes):
        if item is None or (source is not None and item["source_id"] != source):
            continue
        key = item["source_id"], (item["boot_id"] or "missing").lower()
        if boot and filters["boot"] != key[1]:
            continue
        counts["entries"] += 1
        counts["missing_id"] += int(item["boot_id"] is None)
        counts["undated" if item["time"] is None else "dated"] += 1
        if detail or key not in groups:
            context = dict(source_id=item["source_id"], source=item["source"], sha256=item["sha256"],
                           boot_id=item["boot_id"], kind=native_journal.KIND if item["identity"] else journal_export.KIND)
            if detail:
                rows.append(dict(context, **_reading(item)))
                continue
            groups[key] = dict(context, **dict.fromkeys(_COUNTS, 0), **dict.fromkeys(_EXAMPLES))
        _observe(groups[key], item)
    if not detail:
        rows = list(groups.values())
    data = dict(scope=scope, total=len(rows), counts=counts, filters=filters, notices=notices, limitation=LIMITATION)
    return data, rows, offset


def csv_rows(data, rows):
    detail = data["scope"] == "journal-entries"
    buf = io.StringIO(newline="")
    writer = csv.writer(buf)
    fields = _SOURCE + (_READING if detail else _COUNTS)
    examples = [] if detail else [(name, field) for name in _EXAMPLES for field in (*_READING, "boot_id")]
    writer.writerow([*fields, *(name + "_" + field for name, field in examples),
                     "scope", "filter_source_id", "filter_boot", "limitation", "notices"])
    yield buf.getvalue().encode("utf-8-sig")
    suffix = [data["scope"], data["filters"]["source_id"], data["filters"]["boot"],
              data["limitation"], " ".join(data["notices"])]
    for row in rows:
        buf.seek(0)
        buf.truncate()
        values = [row[key] for key in fields]
        values.extend((row[name] or {}).get(field) for name, field in examples)
        writer.writerow(timeline._spreadsheet(value) for value in [*values, *suffix])
        yield buf.getvalue().encode()
