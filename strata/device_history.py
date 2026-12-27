"""USB enumeration, modern Shimcache and ShellBag item inventory from offline hives."""
import ntpath
import re
import struct

from dissect.regf.regf import REG_BINARY, RegistryKeyNotFoundError

from . import link_items, readers, registry_common, registry_services

SYSTEM = "USB and Shimcache"
BAGS = "ShellBags"
ROOTS = (r"Local Settings\Software\Microsoft\Windows\Shell\BagMRU",
         r"Software\Microsoft\Windows\Shell\BagMRU",
         r"Software\Microsoft\Windows\ShellNoRoam\BagMRU")


def _walk(key, root, check, depth):
    # Use paths in the hive only. Never resolve a Shell namespace or USB name.
    queue = [(key, root, 0)]
    seen = set()
    while queue:
        check()
        node, path, level = queue.pop()
        if path in seen or len(seen) >= 65536 or len(path) > 4096:
            raise ValueError("Repeated or excessive Registry paths")
        seen.add(path)
        yield node, path, level
        if level < depth:
            if node.cell.SubKeyCounts[0] > 8192:
                raise ValueError("Registry child limit reached")
            for child in node.subkeys():
                check()
                name = child.name
                if not name or not name.isprintable() or "\\" in name or len(name) > 512:
                    raise ValueError("Invalid Registry component")
                if depth > 2 and not re.fullmatch("[0-9]{1,10}", name):
                    continue
                if len(queue) >= 65536:
                    raise ValueError("Excessive Registry children")
                queue.append((child, path + "\\" + name, level + 1))


def bags(stream, emit, warn, *, check=lambda: None):
    hive = registry_common.open_hive(stream, warn)
    if not hive:
        return
    for root in ROOTS:
        try:
            key = hive.open(root)
        except RegistryKeyNotFoundError:
            continue
        for node, path, level in _walk(key, root, check, 64):
            if node.cell.ValueList.Count > 8192:
                raise ValueError("Excessive ShellBag values")
            for value in node.values():
                check()
                if not re.fullmatch("[0-9]{1,10}", value.name):
                    continue
                locator = path + " / " + value.name
                if value.type != REG_BINARY or not 3 <= value.size <= 65535:
                    warn(locator + " · invalid Shell item")
                    continue
                item = value.data
                size = int.from_bytes(item[:2], "little")
                if len(item) != value.size or size < 3 or size > len(item):
                    warn(locator + " · truncated Shell item")
                    continue
                meta = {"Registry key": path, "Item index": value.name, "Item type": hex(item[2]),
                        "Item bytes": size, "Depth": level,
                        "Context": "Shell namespace reference. Key time is shared and cannot date navigation."}
                meta.update(registry_common.key_time_fields(node, path, warn))
                label = "Shell item " + value.name
                if item[2] in (0x31, 0x32, 0x35, 0x36):
                    try:
                        label, details = link_items._entry(item[:size], 0)
                        meta.update(details)
                        meta["Item name"] = label
                    except (ValueError, link_items._Unsupported):
                        warn(locator + " · unsupported file entry")
                elif size == 25 and item[2] in (0x23, 0x25, 0x29, 0x2f) and re.fullmatch(rb"[A-Za-z]:\\", item[3:6]):
                    meta["Drive"] = item[3:6].decode("ascii")
                    label = "Drive " + meta["Drive"][0]
                emit(label, "ShellBag item recorded", locator, meta)


def _shim(data, location, emit, warn, check):
    # Windows 10/11 "10ts" entries. No execution flag is inferred.
    offset = int.from_bytes(data[:4], "little")
    if not 4 <= offset <= len(data)-12 or data[offset:offset+4] != b"10ts":
        warn("Unsupported Shimcache layout")
        return
    while offset < len(data):
        check()
        locator = f"{location} · offset {offset}"
        if len(data)-offset < 14 or data[offset:offset+4] != b"10ts":
            warn(locator + " · invalid entry header")
            return
        length, chars = struct.unpack_from("<IH", data, offset+8)
        end = offset + 12 + length
        tail = offset+14+chars
        if end > len(data) or not chars or chars % 2 or tail+12 > end:
            warn(locator + " · invalid entry bounds")
            return
        ticks, extra = struct.unpack_from("<QI", data, tail)
        if tail+12+extra != end:
            warn(locator + " · invalid data length")
            return
        try:
            path = data[offset+14:tail].decode("utf-16-le")
            if not path.isprintable() or not ntpath.basename(path):
                raise ValueError
        except ValueError:
            warn(locator + " · invalid path")
        else:
            meta = {"Registry key": location, "File modified FILETIME": str(ticks),
                    "Context": "Compatibility cache. Neither file modification nor presence establishes a launch."}
            meta["File modified (UTC)"] = readers._filetime(ticks, meta, warn, locator, "File modified")
            emit(path, "Shimcache path recorded", locator, meta)
        offset = end


def system(stream, emit, warn, *, check=lambda: None):
    hive = registry_common.open_hive(stream, warn)
    if not hive:
        return
    values, invalid = registry_services._values(hive.open("Select"), {"current"}, check)
    current = values.get("current", 0)
    if invalid or not 1 <= current <= 999:
        warn("Missing or invalid Select current control set")
        return
    control = f"ControlSet{current:03d}"
    for bus in ("USB", "USBSTOR"):
        root = control + "\\Enum\\" + bus
        try:
            key = hive.open(root)
        except RegistryKeyNotFoundError:
            continue
        for node, path, depth in _walk(key, root, check, 2):
            if depth != 2:
                continue
            meta = {"Registry key": path, "Bus": bus, "Device": path.split("\\")[-2],
                    "Instance": node.name, "Context": "Enumeration key. Verify attachment times independently."}
            meta.update(registry_common.key_time_fields(node, path, warn))
            emit(node.name, "USB instance recorded", path, meta)
    root = control + r"\Control\Session Manager\AppCompatCache"
    try:
        key = hive.open(root)
    except RegistryKeyNotFoundError:
        return
    if key.cell.ValueList.Count > 128:
        raise ValueError("Excessive Shimcache values")
    entries = [v for v in key.values() if v.name.lower() == "appcompatcache"]
    if len(entries) != 1 or entries[0].type != REG_BINARY or entries[0].size > 16*1024**2:
        warn("Missing, ambiguous or oversized Shimcache value")
        return
    _shim(entries[0].data, root, emit, warn, check)
