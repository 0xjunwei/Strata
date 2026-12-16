"""Read the service configuration selected by an offline SYSTEM hive."""
import re
import struct

from dissect.regf.regf import REG_DWORD, REG_EXPAND_SZ, REG_SZ, Error, RegistryKeyNotFoundError

from .registry_common import open_hive, program, timestamp


START = {0: "Boot", 1: "System", 2: "Automatic", 3: "Manual", 4: "Disabled"}
TYPES = {
    0x01: "Kernel driver", 0x02: "File system driver", 0x04: "Adapter",
    0x08: "Recognizer driver", 0x10: "Win32 own process", 0x20: "Win32 shared process",
    0x40: "User service", 0x80: "User service instance", 0x100: "Interactive process",
    0x200: "Packaged service",
}
ACCOUNT = re.compile(r"(?:[\w .@$'-]{1,96}\\)?[\w .@$'-]{1,128}")
MALFORMED = (Error, EOFError, ValueError, OverflowError, IndexError, AttributeError,
             TypeError, struct.error, NotImplementedError, RecursionError)


def _values(key, wanted, check):
    """Decode only short strings and fixed-size DWORDs from the named schema."""
    if getattr(key, "cell", None) and key.cell.ValueList.Count > 4096:
        raise ValueError("Excessive Registry value count")
    result, seen = {}, set()
    invalid = False
    for index, value in enumerate(key.values()):
        check()
        if index >= 4096:
            raise ValueError("Excessive Registry value count")
        name = value.name.casefold()
        if name not in wanted:
            continue
        if name in seen:
            invalid = True
            result.pop(name, None)
            continue
        seen.add(name)
        try:
            if name in ("current", "start", "type"):
                if value.type != REG_DWORD or value.size != 4:
                    raise ValueError
                result[name], = struct.unpack("<I", value.data)
            elif value.type in (REG_SZ, REG_EXPAND_SZ) and 0 < value.size <= 8192 and value.size % 2 == 0:
                data = value.data
                if len(data) != value.size:
                    raise ValueError
                text = data.decode("utf-16-le").rstrip("\0").strip()
                if text and text.isprintable():
                    result[name] = text
            elif value.size:
                invalid = True
        except MALFORMED:
            invalid = True
    return result, invalid


def _service(key, control, check, warn):
    name = key.name
    if (not name or len(name) > 256 or name in (".", "..")
            or re.search(r'[\x00-\x1f\\/:*?"<>|]', name)):
        warn("Skipped invalid service key name")
        return None
    location = control + "\\Services\\" + name
    values, invalid = _values(key, {"start", "type", "imagepath", "objectname"}, check)
    try:
        params = key.subkey("Parameters")
    except RegistryKeyNotFoundError:
        pass
    else:
        dll, bad = _values(params, {"servicedll"}, check)
        values.update(dll)
        invalid |= bad
    if invalid:
        warn(f"Skipped malformed, duplicate or oversized service values at {location}")
    # Services also includes administrative subkeys without a service definition.
    if not values.keys() & {"start", "type", "imagepath", "servicedll"}:
        return None
    meta = {"Service name": name, "Control set": control, "Registry key": location,
            "Start mode": "Not recorded", "Service type": "Not recorded"}
    if "start" in values:
        meta["Start value"] = values["start"]
        meta["Start mode"] = START.get(values["start"], "Unknown")
    if "type" in values:
        flags = values["type"]
        meta["Type value"] = flags
        labels = [label for bit, label in TYPES.items() if flags & bit]
        if flags & ~sum(TYPES):
            labels.append("Unknown flags")
        meta["Service type"] = " + ".join(labels) or "Unknown"
    if modified := timestamp(key):
        meta["Key last write (UTC)"] = modified
    if ACCOUNT.fullmatch(values.get("objectname", "")):
        meta["Account"] = values["objectname"]
    if image := program(values.get("imagepath", "")):
        meta["Image path"] = image
    if dll_path := program(values.get("servicedll", "")):
        if dll_path.casefold().endswith(".dll"):
            meta["Service DLL"] = dll_path
    return image or name, location, meta


def read(stream, emit, warn, *, check=lambda: None):
    check()
    try:
        hive = open_hive(stream, warn)
    except MALFORMED:
        warn("Malformed or truncated SYSTEM hive")
        return
    if hive is None:
        return
    try:
        values, invalid = _values(hive.open("Select"), {"current"}, check)
        current = values.get("current", 0)
    except MALFORMED:
        current, invalid = 0, True
    if invalid or not 1 <= current <= 999:
        warn(r"SYSTEM Select\Current missing, ambiguous or invalid. No control set selected")
        return
    control = f"ControlSet{current:03d}"
    try:
        root = hive.open(control + r"\Services")
        if getattr(root, "cell", None) and root.cell.SubKeyCounts[0] > 65536:
            warn(f"Service key limit reached in {control}\\Services")
            return
        keys = iter(root.subkeys())
    except MALFORMED:
        warn(f"Missing or unreadable {control}\\Services")
        return
    for index in range(65537):
        check()
        try:
            key = next(keys)
        except StopIteration:
            return
        except MALFORMED:
            warn(f"Unreadable service index in {control}\\Services")
            return
        if index >= 65536:
            warn(f"Service key limit reached in {control}\\Services")
            return
        try:
            result = _service(key, control, check, warn)
        except MALFORMED:
            warn(f"Unreadable service key {index + 1} in {control}\\Services")
            continue
        if result:
            path, locator, meta = result
            emit(path, "Service configuration snapshot", locator, meta, time=None)
