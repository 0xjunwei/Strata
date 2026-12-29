"""Offline NetworkList profile declarations and NetworkProfile event comparisons."""
from datetime import datetime
import re
import struct

from dissect.regf.regf import KEY, REG_BINARY, REG_DWORD

from .registry_common import MALFORMED, key_time_fields, literal_sz, open_hive, selected_entries

KIND = "Windows network profiles"
PROVIDER = "microsoft-windows-networkprofile"
CHANNEL = PROVIDER + "/operational"
FAMILY = "Network profile"
EVENTS = {10000: "Network profile connected", 10001: "Network profile disconnected"}
EVENT_FIELDS = {"Name": "Network name", "Guid": "Profile GUID", "Category": "Category code",
                "Type": "Type code", "State": "State code"}
ACTION = "Network profile recorded"
KEY_PATH = r"Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles"
GUID = re.compile(r"\{[0-9A-Fa-f]{8}(?:-[0-9A-Fa-f]{4}){3}-[0-9A-Fa-f]{12}\}")
DATES = ("DateCreated", "DateLastConnected")
NAMES = ("ProfileName", "Category", *DATES)
LIMIT = 4096
VALUE_LIMIT = 65536
BASIS = "NetworkList SYSTEMTIME · local clock · no UTC offset"
CONTEXT = ("Profile labels can repeat or change. Local clocks do not establish UTC. The key last write "
           "can reflect other changes. Verify the network, host and any user activity independently.")


def _keys(parent, check, warn):
    """Collect unique GUID keys before trusting any of their values."""
    count = parent.cell.SubKeyCounts[0]
    if count > LIMIT:
        raise ValueError
    profiles = {}
    n = 0
    for n, child in enumerate(parent.subkeys(), 1):
        check()
        if n > count:
            raise ValueError
        guid = child.name
        if not isinstance(guid, str) or not GUID.fullmatch(guid):
            warn("Unsupported NetworkList profile key omitted")
            continue
        key = guid.lower()
        width = 1 if KEY.COMP_NAME in child.cell.Flags else 2
        if child.cell.NameLength != width*len(guid) or key in profiles:
            profiles[key] = None
            warn("Malformed or duplicate NetworkList profile GUID omitted")
        else:
            profiles[key] = child
    if n != count:
        raise ValueError
    return [child for child in profiles.values() if child is not None]


def _date(field, item, fields, location, warn):
    status = field + " status"
    if item is None:
        fields[status] = "Missing"
        return
    try:
        if item.type != REG_BINARY or item.size != 16:
            raise ValueError
        raw = item.data
        year, month, weekday, day, hour, minute, second, ms = struct.unpack("<8H", raw)
    except MALFORMED:
        fields[status] = "Unsupported type or length"
        warn(f"{location} · {field} · expected 16-byte REG_BINARY")
        return
    fields[field + " SYSTEMTIME"] = raw.hex()
    if not any(raw):
        fields[status] = "All zero"
        return
    try:
        if year < 1601:
            raise ValueError
        stamp = datetime(year, month, day, hour, minute, second, ms*1000)
    except ValueError:
        fields[status] = "Invalid calendar or time fields"
        warn(f"{location} · {field} · invalid SYSTEMTIME")
        return
    # SYSTEMTIME has a redundant Sunday-based weekday. Keep disagreements visible.
    fields[field] = stamp.isoformat(timespec="milliseconds")
    fields[status] = "Local · offset unknown"
    if weekday != stamp.isoweekday() % 7:
        fields[status] = "Local · weekday mismatch"
        warn(f"{location} · {field} · weekday differs from calendar date")


def _profile(node, values, key, warn):
    fields = {"Registry key": key, "Profile GUID": node.name, "Time basis": BASIS,
              "Time status": "Undated", "Context": CONTEXT,
              "Value names": ", ".join(item.name for item in values.values() if item is not None)}
    fields.update(key_time_fields(node, key, warn))
    fields["Key last write FILETIME"] = str(node.cell.LastWriteTime & ((1 << 64)-1))
    name = values["profilename"]
    if name is not None:
        try:
            text = literal_sz(name, 514)
            if not text.strip() or not text.isprintable() or len(text) > 256:
                raise ValueError
            fields["ProfileName"] = text
        except MALFORMED:
            warn(f"{key} · invalid or oversized ProfileName omitted")
    category = values["category"]
    if category is not None:
        try:
            if category.type != REG_DWORD or category.size != 4:
                raise ValueError
            fields["Category code"], = struct.unpack("<I", category.data)
        except MALFORMED:
            warn(f"{key} · invalid Category omitted")
    for field in DATES:
        _date(field, values[field.lower()], fields, key, warn)
    return fields


def read(stream, emit, warn, *, check):
    check()
    try:
        hive = open_hive(stream, warn)
        if hive is None:
            return
        parent, parts = hive.root(), []
        for part in KEY_PATH.split("\\"):
            parent = selected_entries(parent, (part,), check, children=True)[part.lower()]
            if parent is None:
                return
            parts.append(parent.name)
        profiles = _keys(parent, check, warn)
    except MALFORMED:
        warn(f"Incomplete or ambiguous NetworkList key tree or more than {LIMIT:,} profiles. Profiles omitted.")
        return
    remaining = VALUE_LIMIT
    for node in profiles:
        check()
        key = "\\".join((*parts, node.name))
        remaining -= node.cell.ValueList.Count
        if remaining < 0:
            warn("NetworkList value budget exceeded. Remaining profiles omitted.")
            return
        try:
            fields = _profile(node, selected_entries(node, NAMES, check), key, warn)
        except MALFORMED:
            warn(f"{key} · unreadable or ambiguous profile values omitted")
            continue
        emit(fields.get("ProfileName", node.name), ACTION, key, fields)


def match(action, time, locator, path, data, key):
    """Match exact labels and GUIDs only on internally consistent profile snapshots."""
    guid = data.get("Profile GUID")
    name = data.get("ProfileName")
    if (action != ACTION or time is not None or data.get("Time status") != "Undated"
            or not isinstance(guid, str) or not GUID.fullmatch(guid)
            or not isinstance(locator, str) or not locator.isascii() or data.get("Registry key") != locator
            or locator.lower() != KEY_PATH.lower() + "\\" + guid.lower() or "Computer" in data
            or path != (name or guid) or data.get("Time basis") != BASIS):
        return {}
    if name is not None and (not isinstance(name, str) or not name.strip() or len(name) > 256 or not name.isprintable()):
        return {}
    return _roles(action, name, guid, key)


def guid_key(value):
    """Compare intact dashed GUIDs. Empty and sentinel identifiers cannot link records."""
    if not isinstance(value, str):
        return None
    if len(value) == 36:
        value = "{" + value + "}"
    if GUID.fullmatch(value) and value.lower() not in ("{00000000-0000-0000-0000-000000000000}",
                                                      "{ffffffff-ffff-ffff-ffff-ffffffffffff}"):
        return value.lower()


def _roles(action, name, guid, key):
    if not key:
        return {"Observation": action}
    found = {}
    if key == name:
        found["ProfileName" if action == ACTION else "Network name"] = name
    if (identifier := guid_key(guid)) and guid_key(key) == identifier:
        found["Profile GUID"] = guid
    return found


def event_target(code, data):
    return data.get("Network name") or data.get("Profile GUID") or f"Network profile event {code}"


def event_fields(data):
    """Validate projected profile fields again before citing a saved case."""
    from .evtx import _unsigned_id

    code, record = data.get("Event ID"), data.get("Record ID")
    provider, channel = data.get("Provider"), data.get("Channel")
    name, guid = data.get("Network name"), data.get("Profile GUID")
    if (type(code) is not int or code not in EVENTS or data.get("Category") != FAMILY
            or type(record) is not int or not 0 < record < 2**64
            or not isinstance(provider, str) or not provider.isascii() or provider.lower() != PROVIDER
            or not isinstance(channel, str) or not channel.isascii() or channel.lower() != CHANNEL
            or (guid is not None and not guid_key(guid))
            or (name is not None and (not isinstance(name, str) or not name.strip()
                                      or not name.isprintable() or len(name) > 256))):
        return {}
    omitted = data.get("Profile fields omitted", "")
    if not isinstance(omitted, str) or len(omitted) > 64:
        return {}
    missing = omitted.split(", ") if omitted else []
    if any(k not in EVENT_FIELDS or EVENT_FIELDS[k] in data for k in missing):
        return {}
    fields = {"Record ID": record, "Category": FAMILY}
    for role, label in EVENT_FIELDS.items():
        if data.get(label) is not None and (role in ("Name", "Guid") or _unsigned_id(data[label], 32)):
            fields[label] = data[label]
    if missing:
        fields["Profile fields omitted"] = ", ".join(sorted(set(missing)))
    return fields


def event_match(action, locator, path, data, key):
    if not event_fields(data):
        return {}
    code, record = data["Event ID"], data["Record ID"]
    if (EVENTS[code] != action or locator != f"EVTX record {record} · event {code}"
            or path != event_target(code, data)):
        return {}
    return _roles(action, data.get("Network name"), data.get("Profile GUID"), key)


def annotate(records):
    """Only cite a unique Registry snapshot within the same filtered case."""
    by_guid = {}
    for r in records:
        if r["kind"] == KIND and (guid := guid_key(r["details"].get("Profile GUID"))):
            by_guid.setdefault((r["case_index"], guid), []).append(r)
    for r in records:
        if r["kind"] == KIND:
            continue
        details = r["details"]
        guid = guid_key(details.get("Profile GUID"))
        matches = by_guid.get((r["case_index"], guid), [])
        if not guid:
            details["Registry lead"] = "No usable profile GUID"
        elif not matches:
            details["Registry lead"] = "No matching Registry GUID in this case selection"
        elif len(matches) > 1:
            details["Registry lead"] = "Multiple Registry matches in this case · no row selected"
        else:
            profile, = matches
            details["Registry lead"] = f"Same GUID in this case · R{profile['id']}"
            name, label = details.get("Network name"), profile["details"].get("ProfileName")
            if name and label and name != label:
                details["Label comparison"] = "Recorded names differ"


def fields(data):
    selected = ("Profile GUID", "ProfileName", "Category code", "Registry key", "Value names",
                "Time status", "Time basis", *(field + suffix for field in DATES
                                              for suffix in ("", " status", " SYSTEMTIME")))
    return {k: data[k] for k in selected if type(data.get(k)) in (str, int)}
