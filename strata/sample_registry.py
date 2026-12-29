"""Small, deterministic single-bin REGF hives for the demo and parser tests."""
import codecs
from datetime import datetime, timezone
from struct import pack, pack_into, unpack, unpack_from

from .hvle import marvin32
from .readers import EPOCH, RECENT


SID = "S-1-5-21-123456789-234567890-345678901-1001"
SERVICE = r"ControlSet001\Services\ExampleService"
PROFILE = "Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\" + SID
RUN = r"Microsoft\Windows\CurrentVersion\Run"
USER_RUN = "Software\\" + RUN
COUNT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}\Count"
EXAMPLE = r"C:\Tools\example.exe"


INTERFACE = "{a021fc5b-1910-46b2-9c18-89d40b0bda61}"
TCPIP = r"ControlSet001\Services\Tcpip\Parameters\Interfaces"


def dhcp_values():
    return {
        "EnableDHCP": 1, "DhcpIPAddress": "192.0.2.14", "DhcpServer": "192.0.2.254",
        "LeaseObtainedTime": 1773302400, "LeaseTerminatesTime": 1773306000, "Lease": 3600,
        "DhcpDomain": "OMIT_TOKEN",
    }


def _time(hour, minute, second):
    moment = datetime(2026, 3, 12, hour, minute, second, tzinfo=timezone.utc)
    return int((moment - EPOCH).total_seconds()) * 10_000_000


def hive(keys, *, timestamp=None, key_times=None):
    """Encode key paths mapped to named str, int and bytes values as SZ, DWORD and BINARY."""
    timestamp = _time(9, 55, 1) if timestamp is None else timestamp
    page = bytearray(4096)
    pack_into("<4sII", page, 0, b"hbin", 0, len(page))
    cursor = 32

    def cell(data):
        nonlocal cursor
        offset = cursor
        size = (len(data) + 4 + 7) & ~7
        if cursor + size > len(page) - 8:
            raise ValueError("Synthetic registry hive exceeds one bin")
        pack_into("<i", page, offset, -size)
        page[offset + 4:offset + 4 + len(data)] = data
        cursor += size
        return offset

    def value(name, item):
        if isinstance(item, str):
            kind, data = 1, (item + "\0").encode("utf-16-le")
        elif isinstance(item, int):
            kind, data = 4, pack("<I", item)
        elif isinstance(item, bytes):
            kind, data = 3, item
        else:
            raise TypeError("Expected a string, DWORD or binary value")
        size = len(data)
        if size <= 4:
            size |= 0x80000000
            offset = int.from_bytes(data, "little")
        else:
            offset = cell(data)
        encoded = name.encode("utf-16-le")
        return cell(pack("<2sHIIIHH", b"vk", len(encoded), size, offset, kind, 0, 0) + encoded)

    def node(name, path, children, parent):
        encoded = name.encode("ascii")
        data = bytearray(76)
        written = (key_times or {}).get(path, timestamp)
        pack_into("<2sHQ", data, 0, b"nk", 0x20 if path else 0x2C, written)
        pack_into("<I", data, 16, parent)
        for field in (28, 32, 40, 44, 48):
            pack_into("<I", data, field, 0xffffffff)
        pack_into("<H", data, 72, len(encoded))
        # Allocate the node first so every child can point back to its parent.
        offset = cell(data + encoded)
        values = [value(k, v) for k, v in keys.get(path, {}).items()]
        if values:
            table = cell(pack(f"<{len(values)}I", *values))
            pack_into("<II", page, offset + 4 + 36, len(values), table)
        if children:
            prefix = path + "\\" if path else ""
            refs = [node(k, prefix + k, children[k], offset) for k in sorted(children, key=str.casefold)]
            index = cell(pack(f"<2sH{len(refs)}I", b"li", len(refs), *refs))
            pack_into("<I", page, offset + 4 + 20, len(refs))
            pack_into("<I", page, offset + 4 + 28, index)
        return offset

    tree = {}
    for path in keys:
        branch = tree
        for key in path.split("\\"):
            branch = branch.setdefault(key, {})
    root = node("ROOT", "", tree, 0xffffffff)
    pack_into("<i", page, cursor, len(page) - cursor)
    header = bytearray(4096)
    pack_into("<4sIIQ7I", header, 0, b"regf", 1, 1, timestamp, 1, 5, 0, 1, root, len(page), 1)
    checksum = 0
    for word in unpack("<127I", header[:508]):
        checksum ^= word
    if checksum in (0, 0xffffffff):
        checksum ^= 1
    pack_into("<I", header, 508, checksum)
    return bytes(header + page)


def system(start=2, *, activity=False, shutdown=False, dhcp=False):
    keys = {
        "Select": {"Current": 1},
        SERVICE: {"DisplayName": "Example Service", "ImagePath": EXAMPLE,
                  "Start": start, "Type": 16, "ObjectName": "LocalSystem"},
    }
    if activity:
        keys[r"ControlSet001\Control\TimeZoneInformation"] = {
            "TimeZoneKeyName": "Eastern Standard Time", "Bias": 300,
            "StandardBias": 0, "DaylightBias": 0xffffffc4, "DynamicDaylightTimeDisabled": 0,
        }
        keys[r"ControlSet001\Control\ComputerName\ComputerName"] = {"ComputerName": "DEMO"}
        keys[r"ControlSet001\Services\bam\State\UserSettings" + "\\" + SID] = {
            r"\Device\HarddiskVolume3\Tools\example.exe": pack("<Q16x", _time(9, 10, 4)),
        }
    times = {}
    if dhcp:
        keys[TCPIP + "\\" + INTERFACE] = dhcp_values()
    if shutdown:
        key = r"ControlSet001\Control\Windows"
        keys[key] = {"ShutdownTime": pack("<Q", _time(11, 30, 2)+2345678)}
        times[key] = _time(11, 30, 3)
    return hive(keys, timestamp=_time(9, 11, 0) if activity else _time(8, 45, 0), key_times=times)


def amcache():
    return hive({
        r"InventoryApplicationFile\example.exe|001": {
            "LowerCaseLongPath": EXAMPLE.lower(), "FileId": "0000" + "12" * 20,
            "Publisher": "Northwind", "Size": 8192},
        r"InventoryApplicationFile\archive.exe|002": {
            "LowerCaseLongPath": r"c:\packages\archive.exe", "Size": 4096},
    }, timestamp=_time(9, 15, 0))


def software(*, tasks=False, version=False, profiles=False):
    keys = {
        PROFILE: {"ProfileImagePath": r"C:\Users\Casey"},
        RUN: {"ExampleMonitor": EXAMPLE},
    }
    if version:
        keys[r"Microsoft\Windows NT\CurrentVersion"] = {
            "ProductName": "Example Windows", "EditionID": "Professional", "InstallationType": "Client",
            "DisplayVersion": "24H2", "CurrentBuild": "26100", "CurrentBuildNumber": "26100", "UBR": 1234}
    if profiles:
        keys[NETWORK_KEY] = network_values()
    if tasks:
        cache = r"Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache"
        guid = "{D3425C13-15BA-46F3-8840-3D33A5821EB9}"
        name = r"\Northwind\Daily report"
        keys[cache + r"\Tree" + name] = {"Id": guid, "Index": 3}
        keys[cache + "\\Tasks\\" + guid] = {"Path": name}
    return hive(keys, timestamp=_time(8, 50, 0))


def ntuser(filename="Budget Q1.xlsx"):
    activity = bytearray(72)
    pack_into("<I", activity, 4, 1)
    pack_into("<Q", activity, 60, _time(9, 10, 0))
    return hive({
        RECENT: {"MRUListEx": pack("<II", 0, 0xffffffff), "0": (filename + "\0").encode("utf-16-le")},
        COUNT: {codecs.encode(EXAMPLE, "rot_13"): bytes(activity)},
        USER_RUN: {"CaseyNotes": r"C:\Users\Casey\AppData\Local\Northwind\Notes.exe"},
    })


def transaction_header(data, name, first, second, *, log=False):
    block = bytearray(data[:512])
    pack_into("<II", block, 4, first, second)
    if log:
        pack_into("<Q", block, 12, 0)
        pack_into("<I", block, 28, 6)
    block[48:112] = name.encode("utf-16-le").ljust(64, b"\0")
    # Each hive and its logs share the resource manager, log and transaction manager IDs.
    start = 1 + 48 * ("SYSTEM", "SOFTWARE", "NTUSER.DAT").index(name)
    ids = bytes(range(start, start + 48))
    block[112:144] = ids[:32]
    block[148:164] = ids[32:]
    block[164:168] = b"rmtm"
    checksum = 0
    for word in unpack_from("<127I", block):
        checksum ^= word
    if checksum in (0, 0xffffffff):
        checksum ^= 1
    pack_into("<I", block, 508, checksum)
    return bytes(block)


def transaction_log(name, before, after, sequence):
    """Include only changed 512-byte pages. Offsets are relative to the first hive bin."""
    offsets = [i for i in range(4096, len(after), 512) if before[i:i+512] != after[i:i+512]]
    refs = b"".join(pack("<II", i - 4096, 512) for i in offsets)
    pages = b"".join(after[i:i+512] for i in offsets)
    size = (40 + len(refs) + len(pages) + 511) & ~511
    body = (refs + pages).ljust(size - 40, b"\0")
    head = pack("<4s5IQ", b"HvLE", size, 0, sequence, len(after) - 4096, len(offsets), marvin32(body))
    return transaction_header(after, name, sequence, sequence, log=True) + head + pack("<Q", marvin32(head)) + body


def pending_service(*, shutdown=False, dhcp=False):
    """One synthetic service switches from manual to automatic start."""
    before = system(start=3, activity=True, shutdown=shutdown, dhcp=dhcp)
    after = system(activity=True, shutdown=shutdown, dhcp=dhcp)
    main = transaction_header(before, "SYSTEM", 61, 60) + before[512:]
    return main, transaction_log("SYSTEM", before, after, 60)


NETWORK_KEY = r"Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{00000000-0000-4000-8000-000000000101}"


def network_values(last_hour=1):
    return {"ProfileName": "Example / Guest", "Category": 0,
            "DateCreated": pack("<8H", 2025, 3, 0, 9, 2, 30, 0, 0),
            "DateLastConnected": pack("<8H", 2025, 11, 0, 2, last_hour, 30, 0, 123),
            "Description": "OMIT_TOKEN"}


def network_profiles(*, last_hour=1):
    return hive({NETWORK_KEY: network_values(last_hour)}, timestamp=_time(8, 50, 0))
