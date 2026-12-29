"""Export exactly the reviewed findings, with optional whole-case context."""
import csv
from hashlib import sha256
from io import StringIO
import json

from . import report, timeline


class StaleFindings(ValueError):
    """The case or notebook changed since the user chose records."""


def _revision(data):
    # Identify the immutable case plus the ordered notebook snapshot. The token
    # stays on the loopback connection and never goes in a URL or report.
    rows = [(f["record"]["id"], f["note"], f["saved_utc"]) for f in data["findings"]]
    return sha256(json.dumps([data["case_sha256"], rows], separators=(",", ":")).encode()).hexdigest()


def reviewed(data):
    return dict(data, revision=_revision(data))


def _csv(data, scope):
    """One row per finding. Keep the original parser fields together as JSON."""
    out = StringIO(newline="")
    writer = csv.writer(out)
    common = ("strata", "exported_utc", "case_sha256")
    writer.writerow([*common, "scope", "demo", "note", "saved_utc", *timeline.FIELDS])
    prefix = [*(data[k] for k in common), scope, bool(data["case"].get("demo"))]
    for item in data["findings"]:
        record = item["record"]
        cells = [*prefix, item["note"], item["saved_utc"]]
        for field in timeline.FIELDS:
            value = record[field]
            if field == "details":
                value = json.dumps(value, ensure_ascii=False, separators=(",", ":"))
            cells.append(value)
        writer.writerow(timeline._spreadsheet(cell) for cell in cells)
    return out.getvalue().encode("utf-8-sig")


def export(book, source, args):
    if (set(args) != {"action", "format", "reviewed", "selection"} or args["action"] != "export"
            or args["format"] not in ("csv", "html", "json") or not isinstance(args["reviewed"], str)):
        raise ValueError("Invalid findings export request.")
    data = book.report(source, inventory=args["selection"] == "all" and args["format"] != "csv")
    if _revision(data) != args["reviewed"]:
        raise StaleFindings("The case or findings changed. Reload Findings and review the selection again.")
    items = data["findings"]
    selection = args["selection"]
    if not items:
        raise ValueError("Save a finding before exporting.")
    if selection == "all":
        scope = "all"
    else:
        # Positions are scoped to the reviewed revision. Never accept a record
        # or note from the client, or fall back to all on an empty selection.
        if (not isinstance(selection, list) or not 1 <= len(selection) <= len(items)
                or any(type(i) is not int or not 0 <= i < len(items) for i in selection)
                or len(set(selection)) != len(selection)):
            raise ValueError("Choose one or more distinct saved findings.")
        scope = "selected"
        # Build a fresh object so unrelated source inventories, title, image
        # paths, warnings and notes cannot be copied into selected reports.
        data = dict(strata=data["strata"], exported_utc=data["exported_utc"], case_sha256=data["case_sha256"],
                    scope=scope, case={"title": "Selected findings", "demo": bool(data["case"].get("demo"))},
                    findings=[items[i] for i in sorted(selection)])
    fmt = args["format"]
    if fmt == "csv":
        return _csv(data, scope)
    if fmt == "html":
        return report.render(data)
    return json.dumps(data, indent=2).encode()
