"""Path-free accounting of directory entries seen during an artifact folder scan."""
import csv
import io
import json
import sqlite3


HINTS = {
    "journal": "Journal names (.journal / .journal~)",
    "fsevents": "FSEvents paths (.fseventsd)",
    "tracev3": "Unified Log names (.tracev3)",
    "orphan": "Unpaired Registry or History sidecar names",
    "other": "Other unrecognized files",
}
FIELDS = ("entries", "primary", "companions", "unrecognized", "skipped", "pruned_dirs", *HINTS)
LIMIT = 2**53 - 1
UNAVAILABLE = "Folder counts could not be verified. Review the original collection separately."


def start():
    return dict.fromkeys(FIELDS, 0)


def hint(name, in_fsevents, sidecar):
    if in_fsevents:
        return "fsevents"
    if name.endswith((".journal", ".journal~")):
        return "journal"
    if name.endswith(".tracev3"):
        return "tracev3"
    return "orphan" if sidecar else "other"


def valid(counts):
    return (counts.keys() == set(FIELDS)
            and all(type(n) is int and 0 <= n <= LIMIT for n in counts.values())
            and counts["entries"] == sum(counts[k] for k in ("primary", "companions", "unrecognized", "skipped"))
            and counts["unrecognized"] == sum(counts[k] for k in HINTS))


def save(db, counts):
    if not valid(counts) or not counts["primary"]:
        raise ValueError("Folder totals did not reconcile. Inspect the folder again.")
    db.execute("CREATE TABLE folder_coverage (" + ", ".join(f"[{k}] INTEGER NOT NULL" for k in FIELDS) + ")")
    db.execute("INSERT INTO folder_coverage VALUES (" + ", ".join("?" for k in FIELDS) + ")",
               tuple(counts[k] for k in FIELDS))


def read(db):
    """Absent in earlier cases and image imports. Never infer totals from parsed sources."""
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='folder_coverage'").fetchone():
        return None
    try:
        # Even with a malformed table, never materialize arbitrary case strings.
        columns = ", ".join(f"CASE WHEN typeof([{k}])='integer' THEN [{k}] END" for k in FIELDS)
        row, = db.execute(f"SELECT {columns} FROM folder_coverage LIMIT 2")
        counts = dict(zip(FIELDS, row))
        if valid(counts) and counts["primary"]:
            return counts
    except (ValueError, sqlite3.Error):
        pass
    return {}


def describe(counts):
    if not counts:
        return [UNAVAILABLE]
    lines = [f"{counts['entries']:,} file entries · {counts['primary']:,} primary inputs · "
             f"{counts['companions']:,} possible companions."]
    if counts["unrecognized"] or counts["skipped"] or counts["pruned_dirs"]:
        lines.append(f"Outside selection · {counts['unrecognized']:,} unrecognized · "
                     f"{counts['skipped']:,} skipped · {counts['pruned_dirs']:,} directories excluded.")
        hints = [f"{label} × {counts[key]:,}" for key, label in HINTS.items() if counts[key]]
        if hints:
            lines.append("Name and path hints only · " + " · ".join(hints) + ".")
        if counts["skipped"] or counts["pruned_dirs"]:
            lines.append("Links, special entries and excluded Recycle Bin content can be skipped. "
                         "Children of excluded directories are unknown.")
    else:
        lines.append("No unrecognized files, skipped entries or excluded directories in this scan.")
    return lines


def export(db, fmt):
    counts = read(db)
    if not counts:
        raise ValueError("Verified folder counts are unavailable.")
    if fmt == "json":
        return json.dumps(counts).encode()
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=FIELDS)
    writer.writeheader()
    writer.writerow(counts)
    return out.getvalue().encode()
