"""Read an acquired Zone.Identifier stream as undated, untrusted metadata.

MS-FSCC 5.6.1 specifies the stream name and [ZoneTransfer] example. Zone
labels follow URLZONE. A writer can also supply AppDefinedZoneId, a separate
hint which must never stand in for ZoneId. Do not visit URLs or open paths.
"""
import os
import re


KIND = "Zone.Identifier"
ACTION = "Zone identifier"
LIMIT = 65536
_ZONES = {0: "Local machine", 1: "Local intranet", 2: "Trusted sites", 3: "Internet", 4: "Restricted sites"}
_FIELDS = {key.lower(): key for key in
           ("ZoneId", "HostUrl", "ReferrerUrl", "LastWriterPackageFamilyName", "AppDefinedZoneId")}
_SUFFIX = re.compile(r"(?::Zone\.Identifier(?::\$DATA)?|\.Zone\.Identifier)\Z", re.I | re.ASCII)
# Only CR/LF have line semantics. Reject NUL, bidi overrides and invisible
# separators instead of treating embedded controls as extra keys or lines.
_UNSAFE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f\u061c\u200e\u200f\u2028-\u202e\u2066-\u2069\ufeff]")


def exported_target(label):
    """Remove one supported export suffix from a label, without resolving it."""
    label = os.fspath(label)
    if not isinstance(label, str):
        return None
    match = _SUFFIX.search(label)
    if not match:
        return None
    target = label[:match.start()].replace("/", "\\")
    name = target.rpartition("\\")[2]
    if (not name.strip() or name in (".", "..") or ":" in name
            or _UNSAFE.search(target) or any(c in target for c in "\t\r\n")):
        return None
    return target


def _fields(text):
    """Parse one section, with no interpolation, value rewriting or defaults."""
    found = active = False
    fields = {}
    for line in re.split(r"\r\n?|\n", text):
        stripped = line.strip(" \t")
        if not stripped or stripped.startswith((";", "#")):
            continue
        if stripped.startswith("["):
            if not re.fullmatch(r"\[[^\[\]]+\]", stripped):
                raise ValueError("Malformed section header")
            active = stripped[1:-1].strip(" \t").lower() == "zonetransfer"
            if active and found:
                raise ValueError("Duplicate [ZoneTransfer] sections")
            found |= active
        elif active:
            key, sep, value = line.partition("=")
            if not sep or not key.strip(" \t"):
                raise ValueError("Malformed [ZoneTransfer] entry")
            field = _FIELDS.get(key.strip(" \t").lower())
            if field:
                if field == "ZoneId" and field in fields:
                    raise ValueError("Duplicate ZoneId")
                # Repeated optional fields cannot safely supply comparison keys.
                fields[field] = None if field in fields else value
    if not found:
        raise ValueError("Missing [ZoneTransfer] section")
    return fields


def _number(value):
    value = value.strip(" \t")
    if re.fullmatch(r"[0-9]{1,10}", value) and int(value) <= 0xffffffff:
        return int(value)
    return None


def read(f, emit, warn, *, target, identity=None, locator="[ZoneTransfer]", context=None):
    """Emit at most one zone observation for an independently identified file."""
    # A short read from an acquisition stream need not be EOF. A second
    # ZoneId or an invalid section may follow even a complete-looking record.
    raw = bytearray()
    while block := f.read(LIMIT + 1 - len(raw)):
        raw.extend(block)
        if len(raw) > LIMIT:
            warn("Zone.Identifier exceeds the 64 KiB limit")
            return
    try:
        encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
        text = raw.decode(encoding)
    except UnicodeDecodeError:
        warn("Invalid Zone.Identifier encoding. Expected UTF-8 or BOM-marked UTF-16")
        return
    if _UNSAFE.search(text):
        warn("Unexpected control character in Zone.Identifier")
        return
    try:
        fields = _fields(text)
    except ValueError as error:
        warn(str(error))
        return
    zone = _number(fields.pop("ZoneId", ""))
    if zone is None:
        warn("Missing or invalid ZoneId in [ZoneTransfer]")
        return
    if zone not in _ZONES:
        warn("Unknown ZoneId outside the predefined 0–4 range")
    meta = {**(context or {}), "ZoneId": zone, "Zone": _ZONES.get(zone, "Unknown")}
    for key, value in fields.items():
        if value is None:
            warn(f"Duplicate {key} omitted")
        elif key == "AppDefinedZoneId":
            if (hint := _number(value)) is not None:
                meta[key] = hint
            else:
                warn("Invalid AppDefinedZoneId omitted")
        elif "\t" in value:
            warn(f"Control character in {key}. Value omitted")
        elif value.strip():
            # These fields can contain local paths, query strings or non-web
            # schemes. They remain literal evidence, never navigation targets.
            meta[key] = value
    emit(target, ACTION, locator, meta, identity=identity)
