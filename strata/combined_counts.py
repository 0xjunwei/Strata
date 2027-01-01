"""Optional all-page counts and positions in a reviewed combined timeline."""
import csv
import hashlib
import io
import json

from . import combined

LIMITS = ("Counts cover every filtered page, including repeated evidence. Zero matches cannot establish "
          "inactivity. Positions start at 1 in the combined result. Row and source IDs are case-local. "
          "Case letters follow selection order. Keep a separate record of case order and filter values.")
POINTS = ("first", "last", "first_undated")
COLUMNS = ("position", "record_id", "source_id", "time", "sha256")


def review(paths, args, book):
    if not isinstance(args, dict) or not args.get("reviewed") or "offset" in args:
        raise ValueError("Build the combined timeline before counting all pages.")
    context, _, *selection = combined._selection(paths, args, book)
    cases = [dict(case=chr(65+i), total=0, dated=0, undated=0, first=None, last=None, first_undated=None)
             for i in range(len(paths))]
    # Use the actual merge, including findings and post-filter hash/clock membership.
    # Keep at most three citations per case, independent of the number of matches.
    stream = combined._merged(context, *selection, coordinates_only=True)
    for position, (_, _, index, key, row) in enumerate(stream, 1):
        if (position >= 2**53 or type(key) is not int or key <= 0
                or type(row[2]) is not int or row[2] <= 0):
            raise ValueError("Invalid combined record position or case identifier.")
        entry = cases[index]
        entry["total"] += 1
        if row[1] is None:
            entry["undated"] += 1
            if not entry["first_undated"]:
                entry["first_undated"] = (position, row)
        else:
            entry["dated"] += 1
            entry["first"] = entry["first"] or (position, row)
            entry["last"] = (position, row)
    for entry in cases:
        for field in POINTS:
            if entry[field]:
                position, (key, stamp, source, digest) = entry[field]
                entry[field] = dict(position=position, record_id=str(key), source_id=str(source),
                                    time=stamp, sha256=combined._digest(digest))
    filters = context["filters"]
    data = dict(strata=context["strata"], scope=context["scope"], source_match=args.get("source_match", "off"),
                start=filters.get("start"), end=filters.get("end"), time_scope=filters.get("time_scope"),
                filter_fields=sorted(filters), cases=cases, total=sum(c["total"] for c in cases), limits=LIMITS)
    data["fingerprint"] = hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    return data


def export(paths, args, book, fmt):
    filters = dict(args)
    counted = filters.pop("counted", None)
    if not counted:
        raise ValueError("Count the reviewed cases before exporting.")
    data = review(paths, filters, book)
    if counted != data["fingerprint"]:
        raise ValueError("The counts changed. Build the timeline and count again.")
    if fmt == "json":
        return json.dumps(data, indent=2).encode() + b"\n"
    if fmt != "csv":
        raise ValueError("Choose CSV or JSON.")
    out = io.StringIO(newline="")
    common = {k: data[k] for k in ("strata", "scope", "source_match", "start", "end", "time_scope", "limits")}
    common["filter_fields"] = ", ".join(data["filter_fields"])
    writer = csv.DictWriter(out, ("case", "total", "dated", "undated",
                                 *(f"{p}_{k}" for p in POINTS for k in COLUMNS), *common))
    writer.writeheader()
    for entry in data["cases"]:
        row = {k: v for k, v in entry.items() if k not in POINTS}
        for p in POINTS:
            if entry[p]:
                row.update({f"{p}_{k}": entry[p][k] for k in COLUMNS})
        writer.writerow(row | common)
    return out.getvalue().encode("utf-8-sig")
