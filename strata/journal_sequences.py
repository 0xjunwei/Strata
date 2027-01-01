"""Compare journal addresses across selected sources, without treating them as host identifiers."""
from collections import defaultdict
import re

from . import core_report, journal_clock, journal_export as journal, native_journal as native

MODE = "journal-sequences"
CONTEXT = ("Grouped by sequence ID and number. Counts include copies in the filtered rows. "
           "UTC bounds use reception and exclude undated entries. Equal readings cannot establish "
           "identical messages or a common host. Check source hashes, boot IDs and clocks independently. "
           "Older exports may lack sequence metadata.")
_COMMON = ("System unit", "Transport", "Boot ID", "Monotonic microseconds", "Recorded timestamp",
           "Time basis", "Time status", "Precision", "Reception fields", "Record number", "Byte offset",
           "Entry bytes", "Source Unix microseconds", "Source timestamp status", "Source timestamp fields")


def query(value):
    if not value:
        return None
    identity, sep, number = value.partition(":")
    if not journal_clock.valid_boot(identity) or sep and not (
            journal_clock._unsigned(number) and int(number)):
        raise ValueError("Enter a nonzero 32-digit hexadecimal sequence ID, optionally followed by :number.")
    return identity.lower(), int(number) if sep else None


def rows(db):
    return db.execute("""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,
          CASE WHEN typeof(e.details)='text' AND length(CAST(e.details AS BLOB))<=8192 THEN e.details END,
          NULL,NULL,s.path,s.sha256,e.entity,s.id,s.bytes
          FROM sources s CROSS JOIN events e ON e.source_id=s.id
          WHERE s.kind IN (?,?) ORDER BY s.id,e.id""", (native.KIND, journal.KIND))


def project(row, data, key, stats):
    binary = row[1] == native.KIND
    item = journal_clock._entry(row[0], row[13], row[5], data, row[10], row[11], row[6], row[14],
                                row[4] in (journal.ACTION, core_report.ACTION), row[1], source_clock=True)
    unit = data.get("System unit")
    if (not item or row[2] != row[3] or row[3] != (unit or f"Journal entry {item['number']}")
            or unit is not None and (not isinstance(unit, str) or not unit.isascii()
                                     or not journal._UNIT.fullmatch(unit.encode()))
            or row[4] == core_report.ACTION and not core_report.verified(data, row[5], native=binary)):
        stats["ambiguous"] += 1
        return
    status = item["sequence_status"]
    if status != "Recorded":
        stats["unassigned_sequences"] += 1
        if key:
            return
    elif key and (item["sequence_id"].lower() != key[0]
                  or key[1] is not None and int(item["sequence"]) != key[1]):
        return
    labels = native.FIELDS if binary else journal.SEQUENCE_FIELDS
    fields = {k: str(data[k]) for k in (*_COMMON, *labels) if type(data.get(k)) in (int, str)}
    if binary:
        # The ID is in the file header. Each number follows the ENTRY object header.
        fields.update({"Sequence ID offset": "72", "Sequence number offset": str(item["offset"]+16)})
    fields["Sequence status"] = status
    fields["Journal source ID"] = str(row[13])
    for name in ("Inode", "Inode byte offset", "Inode generation", "Filesystem UUID"):
        if type(data.get(name)) in (str, int):
            fields[name] = str(data[name])
    return fields


def annotate(records, cases):
    groups = defaultdict(list)
    unassigned = []
    for row in records:
        d = row["details"]
        if d["Sequence status"] != "Recorded":
            d["Comparison"] = "Unassigned"
            unassigned.append(row)
            continue
        groups[d["Sequence ID"].lower(), int(d["Sequence number"])].append(row)
    records.clear()
    for address in sorted(groups):
        rows = groups[address]
        citations = {(r["sha256"].lower(), r["locator"]) for r in rows}
        conflicts = []
        incomplete = any(r["time"] is None for r in rows)
        for name, label, normalize in (("Boot ID", "Boot ID", str.lower),
                                       ("Recorded timestamp", "Reception", int),
                                       ("Monotonic microseconds", "Monotonic", int)):
            values = [normalize(r["details"][name]) for r in rows if name in r["details"]]
            if len(set(values)) > 1:
                conflicts.append(label)
            incomplete |= len(values) != len(rows)
        if conflicts:
            comparison = "Conflicting readings"
        elif len(rows) == 1:
            comparison = "Single entry"
        elif len(citations) == 1:
            comparison = "Repeated citation"
        elif incomplete:
            comparison = "Incomplete readings"
        else:
            comparison = "Readings agree"
        for r in rows:
            d = r["details"]
            d.update({"Comparison": comparison, "Entries at address": len(rows),
                      "Distinct citations": len(citations)})
            if conflicts:
                d["Conflicting fields"] = ", ".join(conflicts)
                cases[r["case_index"]]["sequence_conflicts"] += 1
        records.extend(rows)
    records.extend(unassigned)
