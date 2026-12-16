"""Small synthetic binary fixtures for the demo. No real case data."""
import codecs
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from struct import pack, pack_into, unpack

from . import memory, sample_evtx
from .readers import EPOCH, LINK, RECENT


def stamp(clock):
    delta = datetime.fromisoformat("2026-03-12T" + clock).replace(tzinfo=timezone.utc) - EPOCH
    return int(delta.total_seconds()) * 10_000_000


def wide(text):
    return text.encode("utf-16-le")


def align(n):
    return (n + 7) & ~7


def usn(name, file, mask, clock, number=1, seq=3, parent=5, directory=False):
    text = wide(name)
    size = align(60 + len(text))
    return (pack("<IHHQQqQIIIIHH", size, 2, 0, file | seq << 48, parent | 1 << 48,
                 number, stamp(clock), mask, 0, 0, 16 if directory else 32, len(text), 60) + text).ljust(size, b"\0")


def file_record(index, name, clock, seq=3, parent=5, directory=False):
    def attr(code, value):
        n = align(24 + len(value))
        return (pack("<IIBBHHHIHBB", code, n, 0, 0, 0, 0, 0, len(value), 24, 0, 0)
                + value).ljust(n, b"\0")
    block = bytearray(1024)
    times = pack("<4Q", *[stamp(clock)] * 4)
    fn = pack("<Q", parent | 1 << 48) + times + bytes(24) + bytes([len(wide(name))//2, 1]) + wide(name)
    data = attr(16, times + bytes(40)) + attr(48, fn) + b"\xff" * 4 + bytes(4)
    pack_into("<4sHHQHHHHII", block, 0, b"FILE", 48, 3, 0, seq, 1, 56, 3 if directory else 1, 56+len(data), 1024)
    pack_into("<I", block, 44, index)
    block[48:50] = block[510:512] = block[1022:1024] = b"ab"
    block[56:56+len(data)] = data
    return block


def link(target):
    return (LINK + pack("<II", 136, 32) + bytes(48) + pack("<H", len(wide(target))//2)
            + wide(target) + bytes(4))


def bin_item(path, clock):
    value = wide(path + "\0")
    return pack("<QQQI", 2, 8712, stamp(clock), len(value)//2) + value


def hive(filename):
    header, page = bytearray(4096), bytearray(4096)
    pack_into("<4sII", page, 0, b"hbin", 0, 4096)
    cursor = 32

    def cell(data):
        nonlocal cursor
        index = cursor
        size = align(len(data)+4)
        pack_into("<i", page, index, -size)
        page[index+4:index+4+len(data)] = data
        cursor += size
        return index

    text = wide(filename + "\0")
    value = cell(pack("<2sHIIIHH", b"vk", 1, len(text), cell(text), 3, 1, 0) + b"0")
    values = cell(pack("<I", value))
    def node(name, children=(), values=None):
        data = bytearray(76)
        pack_into("<2sHQ", data, 0, b"nk", 32, stamp("09:55:01"))
        if values is not None:
            pack_into("<II", data, 36, 1, values)
        if children:
            pack_into("<I", data, 20, len(children))
            index = pack("<2sH" + "I"*len(children), b"li", len(children), *children)
            pack_into("<I", data, 28, cell(index))
        pack_into("<I", data, 48, 0xffffffff)
        pack_into("<H", data, 72, len(name))
        return cell(data + name.encode())

    act = bytearray(72)
    pack_into("<I", act, 4, 1)
    pack_into("<Q", act, 60, stamp("09:10:00"))
    path = wide(codecs.encode(r"C:\Tools\example.exe", "rot_13"))
    app = cell(pack("<2sHIIIHH", b"vk", len(path), len(act), cell(act), 3, 0, 0) + path)
    count = node("Count", values=cell(pack("<I", app)))
    group = node("{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}", [count])
    children = [node("RecentDocs", values=values), node("UserAssist", [group])]
    for key in reversed(["ROOT", *RECENT.split("\\")[:-1]]):
        child = node(key, children)
        children = [child]
    pack_into("<i", page, cursor, 4096-cursor)
    pack_into("<4sIIQ7I", header, 0, b"regf", 1, 1, stamp("09:55:01"), 1, 5, 0, 1, child, 4096, 1)
    checksum = 0
    for word in unpack("<127I", header[:508]):
        checksum ^= word
    pack_into("<I", header, 508, checksum)
    return header + page


def generate(root):
    root.mkdir()
    pf = bytearray(296)
    pack_into("<I4sII", pf, 0, 30, b"SCCA", 0, len(pf))
    pf[16:38] = wide("EXAMPLE.EXE")
    pack_into("<I", pf, 76, 0x01020304)
    pack_into("<I", pf, 84, len(pf))
    pack_into("<Q", pf, 128, stamp("09:10:00"))
    pack_into("<I", pf, 200, 1)
    (root / "EXAMPLE.EXE-01020304.pf").write_bytes(pf)
    (root / "PcaAppLaunchDic.txt").write_bytes(b"C:\\Tools\\example.exe|2026-03-12 09:10:00.000\r\n")
    old, new = "Budget draft.xlsx", "Budget Q1.xlsx"
    names = ["$MFT", "Suppliers.csv", "Travel.pdf", "Minutes.docx", "Forecast.xlsx",
             ".", "Receipts.zip", "Contacts.csv", new, "Finance"]
    (root / "$MFT").write_bytes(b"".join(
        file_record(i, name, "08:04:15", seq=1 if i in (5, 9) else 3,
                    directory=i in (5, 9), parent=9 if i == 8 else 5)
        for i, name in enumerate(names)))
    journal = bytearray()
    journal.extend(usn("Planning", 9, 256, "08:01:00", len(journal), seq=1, directory=True))
    for i, name in enumerate(names[1:8], 1):
        if i != 5:
            journal.extend(usn(name, i, 256, f"08:0{1+i//4}:22", len(journal)))
    for name, mask, clock in [(old, 256, "08:04:15"), (old, 2, "08:05:33"),
                              (old, 4096, "09:12:41"), (new, 8192, "09:12:41"),
                              (new, 1, "09:38:20"), (new, 0x80000000, "09:38:21")]:
        if mask == 1:
            journal.extend(usn("Planning", 9, 4096, "09:20:00", len(journal), seq=1, directory=True))
            journal.extend(usn("Finance", 9, 8192, "09:20:00", len(journal), seq=1, directory=True))
        journal.extend(usn(name, 8, mask, clock, len(journal), parent=9))
    (root / "$J").write_bytes(journal)
    profile = root / "Users" / "Casey"
    recent = profile / "Recent"
    recent.mkdir(parents=True)
    target = "C:\\Finance\\" + new
    (recent / "Budget Q1.lnk").write_bytes(link(target))
    (recent / "demo.customDestinations-ms").write_bytes(b"DEMO" + link(target) + link(r"C:\Documents\Minutes.docx"))
    (profile / "NTUSER.DAT").write_bytes(hive(new))
    (root / "Security.evtx").write_bytes(sample_evtx.generate())
    (root / "demo-pslist.csv").write_bytes(memory.sample())
    browser = profile / "AppData/Local/Microsoft/Edge/User Data/Default"
    browser.mkdir(parents=True)
    with closing(sqlite3.connect(browser / "History")) as db:
        db.executescript("""
            CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER,
                                   end_time INTEGER, state INTEGER, received_bytes INTEGER, total_bytes INTEGER);
            CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);
            INSERT INTO downloads_url_chains VALUES(1, 0, 'https://example.org/docs/Travel.pdf');
        """)
        db.execute("INSERT INTO downloads VALUES (1,?,?,?,1,8712,8712)",
                   (r"C:\Documents\Travel.pdf", stamp("07:59:30") // 10, stamp("07:59:34") // 10))
        db.commit()
    folder = root / "$Recycle.Bin" / "S-1-5-21-1001"
    folder.mkdir(parents=True)
    (folder / "$IABC123.pdf").write_bytes(bin_item(r"C:\Documents\Travel.pdf", "09:01:32"))
