"""Generated memory captures and Volatility 3 CSVs. Keep exact line endings across platforms."""
LINUX = (b"TreeDepth,OFFSET (V),PID,TID,PPID,COMM,UID,GID,EUID,EGID,CREATION TIME,File output,Args\r\n"
         b"0,0xffffab1000001111,73,81,1,worker/2:0,1001,1002,0,0,2025-04-02 01:02:03.123456 UTC,OMIT_DUMP,OMIT_ARGS\r\n")
MAC = (b"TreeDepth,OFFSET,NAME,PID,UID,GID,Start Time,PPID,Args\r\n"
       b"0,0xffffba1000002222,Example Worker,73,501,20,2025-04-02 01:02:03.123456 ,1,OMIT_ARGS\r\n")


def large_csv():
    """An apparent process row inside excluded text must never become an observation."""
    header = b"\xef\xbb\xbfPID,PPID,ImageFileName,CreateTime,CommandLine\r\n"
    first = b'41,1,first.exe,2025-02-03T04:05:06Z,"OMIT_ONE\r\ncontinued"\r\n'
    oversized = (b'42,1,large.exe,-,"' + b"X"*70000 + b'\r\n999,1,decoy.exe,-,OMIT_TWO\r\n""end"""\r\n')
    last = b'43,1,after.exe,2025-02-30T04:05:06Z,"OMIT_THREE"\r\n'
    return header + first + oversized + last


def folders(root):
    for system, raw in (("linux", LINUX), ("mac", MAC)):
        folder = root / (system + "-memory")
        folder.mkdir()
        (folder / (system + ".pslist.PsList.csv")).write_bytes(raw)
        yield folder


MODULES = {
    "windows.modules.Modules.csv": (
        b"TreeDepth,Offset,Base,Size,Name,Path,File output\r\n"
        b"0,0xffffabcd00112233,0xffffabcd12345678,0x2000,Example.sys,OMIT_PATH,OMIT_DUMP\r\n"),
    "linux.lsmod.Lsmod.csv": (
        b"TreeDepth,Offset,Module Name,Code Size,Taints,Load Arguments,File Output\r\n"
        b'0,0xffffabcd00112233,example_lkm,0x1000,OMIT_FLAG,"OMIT_ARGS,x=2",OMIT_DUMP\r\n'),
    "mac.lsmod.Lsmod.csv": (
        b"Offset,Name,Size\r\n0xffffabcd00112233,org.example.driver,4096\r\n"),
}


WINDOWS_SCAN = (
    b"TreeDepth,Offset,Base,Size,Name,Path,File output\r\n"
    b"0,0xabc,0xFFFFABCD12345678,0x2000,Example.sys,OMIT_PATH,OMIT_DUMP\r\n"
    b"0,0xdef,0xffffabcd1234a000,0x4000,PoolOnly.sys,OMIT_PATH,OMIT_DUMP\r\n")


def modules(root):
    for name, raw in MODULES.items():
        folder = root / (name.split(".")[0] + "-modules")
        folder.mkdir()
        (folder / name).write_bytes(raw)
        yield folder


DESCRIPTORS = {
    "linux.lsof.Lsof.csv": (
        b"TreeDepth,PID,TID,Process,FD,Path,Device,Inode,Type,Mode,Changed,Modified,Accessed,Size\r\n"
        b'0,73,81,worker,0,"/srv/Team, Report (deleted)",8:1,18446744073709551615,REG,-rw-r-----,'
        b"2025-04-02 01:02:03.123456789+05:45,2025-04-02 01:02:03 UTC,2025-04-02 01:02:03,9007199254740993\r\n"
        b"0,73,81,worker,5,socket:[713],-,713,SOCK,-,-,-,-,0\r\n"),
    "mac.lsof.csv": (
        b"PID,File Descriptor,File Path\r\n73,3,/Volumes/Example/Report\r\n"),
    "windows.handles.csv": (
        b"PID,Process,Offset,HandleValue,Type,GrantedAccess,Name\r\n"
        b"73,viewer.exe,0xffff800000000001,0x44,File,0x120089,\\Device\\Example\\Report\r\n"
        b"73,viewer.exe,0xffff800000000002,0x48,Key,0x10,ExampleKey\r\n"),
}


SOCKETS = {
    "linux.sockstat.Sockstat.csv": (
        b"TreeDepth,NetNS,Process Name,PID,TID,FD,Sock Offset,Family,Type,Proto,Source Addr,Source Port,"
        b"Destination Addr,Destination Port,State,Filter\r\n"
        b'0,4026531993,worker/2,73,81,5,0xffff800000000007,AF_INET6,STREAM,TCP,2001:db8::1,45000,'
        b'2001:db8::2,443,ESTABLISHED,"OMIT_FILTER,OMIT_VALUE"\r\n'),
    "mac.netstat.Netstat.csv": (
        b"Offset,Proto,Local IP,Local Port,Remote IP,Remote Port,State,Process\r\n"
        b"0xffff800000000009,UDP,192.0.2.44,53000,192.0.2.45,53,,Example Worker/73\r\n"
        b"0xffff800000000010,UNIX,OMIT_PATH,0,,0,,OMIT_LABEL/85\r\n"),
}

# Exact input bytes for the symbol-independent scanners. No capture required.
BANNERS = {
    "linux": b"Linux version 6.8.0-42-generic (builder@OMIT_HOST) (compiler) #42 SMP PREEMPT_DYNAMIC\n",
    "macos": (b"Darwin Kernel Version 23.4.0: Fri Mar 15 12:00:00 PDT 2024; "
              b"root:xnu-10063.101.1~2/RELEASE_ARM64_T6000"),
}


def flat(system):
    return bytes(4093) + BANNERS[system] + b"\x00OMIT_NEIGHBOUR\x00" + bytes(8192)


def lime(regions=None):
    import struct
    if regions is None:
        regions = [(0, b"x"), (0x20000000001000, b"abc"+BANNERS["linux"]+b"\0")]
    return b"".join(struct.pack("<IIQQ8x", 0x4C694D45, 1, start, start+len(data)-1) + data
                    for start, data in regions)


def core(cpu=0x0100000C):
    import struct
    # A completely unbacked range, a high-VM stack and ordinary bytes.
    # The banner in the padding is a decoy and must never be indexed.
    data = b"abc"+BANNERS["macos"]+b"\0"
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 4, 3, 216, 0, 0)

    def segment(base, size, file, length, flags, maximum, initial):
        return struct.pack("<II16s4Q4I", 25, 72, b"OMIT_LABEL", base, size, file, length, maximum, initial, 0, flags)

    commands = (segment(0x1000, 4096, 0, 0, 0, 0, 0)
                + segment(0xffff800000000000, len(data)+64, 512, len(data), 1, 7, 3)
                + segment(0x2000, 1, 512+len(data), 1, 0, 5, 1))
    return (header+commands+BANNERS["macos"]+b"\0").ljust(512, b"\0") + data + b"x"


def mach_commands(cpu=0x0100000C):
    """Synthetic arm64 or x86_64 core with opaque records before and after segment commands."""
    import struct

    raw = core(cpu)
    note = struct.pack("<II16sQQ", 0x31, 40, b"OMIT_OWNER", 400, 16)
    empty = struct.pack("<II16sQQ", 0x31, 40, b"OMIT_LABEL", 512, 0)
    thread = struct.pack("<II24s", 4, 32, b"OMIT_THREAD")
    unix = struct.pack("<II24s", 5, 32, b"OMIT_UNIXTHREAD")
    commands = raw[32:104] + note + thread + raw[104:248] + unix + empty
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 4, 7, len(commands), 0, 0)
    return (header+commands).ljust(400, b"\0")+b"OMIT_NOTE".ljust(112, b"\0")+raw[512:]


def mach_states(cpu=0x0100000C, *, commands=None):
    """A synthetic core with thread commands between two segment commands."""
    import struct

    if commands is None:
        flavors = ((6, 68), (7, 4)) if cpu == 0x0100000C else ((7, 44), (8, 133), (9, 6))
        blocks = b"".join(struct.pack("<II", k, n) + b"OMIT_REGISTERS".ljust(n*4, b"\0") for k, n in flavors)
        commands = [struct.pack("<II", 4, 8+len(blocks)) + blocks]
    raw = core(cpu)
    table = bytearray(raw[32:248])
    delta = sum(map(len, commands))
    for pos in (72, 144):
        file, = struct.unpack_from("<Q", table, pos + 40)
        struct.pack_into("<Q", table, pos + 40, file + delta)
    header = struct.pack("<8I", 0xFEEDFACF, cpu, 0, 4, 3+len(commands), 216+delta, 0, 0)
    return header + table[:72] + b"".join(commands) + table[72:] + raw[248:]


def signal_note(bits=64, *, number=11, code=2, address=None):
    """One Linux CORE/NT_SIGINFO entry. Other union bytes stay out of reports."""
    import struct

    if address is None:
        address = 0xfffff003 if bits == 32 else 0xffff800000001003
    prefix = struct.pack("<iii", number, 0, code)
    field = struct.pack("<I", address) if bits == 32 else struct.pack("<4xQ", address)
    descriptor = (prefix + field + b"OMIT_PRIVATE").ljust(128, b"\0")
    return struct.pack("<III8s", 5, len(descriptor), 0x53494749, b"CORE\0") + descriptor


def entry_note():
    """Synthetic CORE/NT_AUXV with ignored values on either side of AT_ENTRY."""
    import struct

    data = struct.pack("<Q8sQQQ8sQQ", 25, b"OMIT_RND", 9, 0xffff800000001007, 31, b"OMIT_EXE", 0, 0)
    return struct.pack("<III8s", 5, len(data), 6, b"CORE\0") + data


def mapping_note():
    """One synthetic NT_FILE mapping at page two of a recorded file."""
    import struct

    entry = struct.pack("<5Q", 1, 4096, 0xffff800000001000, 0xffff800000002000, 2)
    data = entry + b"OMIT_MAPPED_NAME\0"
    return struct.pack("<III8s", 5, len(data), 0x46494C45, b"CORE\0") + data + bytes(-len(data) % 4)


def process_note(machine=62, pid=417, ppid=16, pgrp=415, sid=409, uid=1000, gid=1001):
    """Synthetic CORE/NT_PRPSINFO with non-exportable name and argument markers."""
    import struct

    wide = machine in (62, 183)
    data = bytes(16 if wide else 8) + struct.pack("<IIiiii" if wide else "<HHiiii", uid, gid, pid, ppid, pgrp, sid)
    data += struct.pack("16s80s", b"OMIT_NAME", b"OMIT_ARGUMENTS")
    return struct.pack("<III8s", 5, len(data), 3, b"CORE\0") + data


def thread_note(machine=62, tid=417, signo=11, cursig=None):
    """Linux CORE/NT_PRSTATUS with an exclusion marker in the register area."""
    import struct

    wide = machine in (62, 183)
    data = bytearray({3: 144, 40: 148, 62: 336, 183: 392}[machine])
    struct.pack_into("<i8xh", data, 0, signo, signo if cursig is None else cursig)
    struct.pack_into("<i", data, 32 if wide else 24, tid)
    struct.pack_into("12s", data, 112 if wide else 72, b"OMIT_PRIVATE")
    return struct.pack("<III8s", 5, len(data), 1, b"CORE\0") + data


def elf32(machine=3, *, notes=None):
    """ELF32 note, omitted load and partial load ending at the last virtual byte."""
    import struct

    header = struct.pack("<16sHHIIIIIHHHHHH", b"\x7fELF\x01\x01\x01", 4, machine, 1,
                         0, 52, 0, 0, 52, 32, 3, 0, 0, 0)
    note = b"OMIT_NOTE\0" + BANNERS["linux"] + b"\0" if notes is None else notes
    data = b"abc" + BANNERS["linux"] + b"\0"
    entries = (struct.pack("<8I", 4, 256, 0, 0, len(note), 0, 0, 4)
               + struct.pack("<8I", 1, 4096, 0x8000, 0, 0, 4096, 6, 4096)
               + struct.pack("<8I", 1, 4096, 0xfffff000, 0x13570000, len(data), 4096, 5, 4096))
    return ((header+entries).ljust(256, b"\0")+note).ljust(4096, b"\0")+data


def elf(machine=62, *, notes=None):
    """Sectionless ELF64 with one skipped note, one omitted mapping and a partial mapping."""
    import struct

    ident = b"\x7fELF\x02\x01\x01\x03"
    header = struct.pack("<16sHHIQQQIHHHHHH", ident, 4, machine, 1, 0, 64, 0, 0, 64, 56, 3, 0, 0, 0)
    note = b"OMIT_NOTE\0" + BANNERS["linux"] + b"\0" if notes is None else notes
    payload = b"abc" + BANNERS["linux"] + b"\0"
    entries = (struct.pack("<II6Q", 4, 0, 256, 0, 0, len(note), 0, 4)
               + struct.pack("<II6Q", 1, 6, 4096, 0x400000, 0, 0, 4096, 4096)
               + struct.pack("<II6Q", 1, 5, 4096, 0xffff800000001000, 0, len(payload), 4096, 4096))
    return ((header+entries).ljust(256, b"\0")+note).ljust(4096, b"\0")+payload


def bitmap_dump(mask=b"\x86\x03", *, kind=5, bits=None):
    """Generated AMD64 bitmap dump, one repeated marker per stored page."""
    import struct

    present = sum(byte.bit_count() for byte in mask)
    start = (8248 + len(mask) + 4095) // 4096 * 4096
    buf = bytearray(start)
    buf[:8] = b"PAGEDU64"
    struct.pack_into("<I", buf, 48, 0x8664)
    struct.pack_into("<I4xQ", buf, 3992, kind, start + present * 4096)
    buf[8192:8200] = b"FDMPDUMP" if kind == 5 else b"SDMPDUMP"
    struct.pack_into("<QQQ", buf, 8224, start, present, len(mask)*8 if bits is None else bits)
    buf[8248:8248+len(mask)] = mask
    for i in range(present):
        buf.extend(bytes([65 + i % 26]) * 4096)
    return bytes(buf)


def complete_dump(runs=((1, 1), (4, 2))):
    """Tiny synthetic AMD64 type 1 dump. The gap contains no stored bytes."""
    import struct

    pages = sum(n for _, n in runs)
    buf = bytearray((pages + 2) * 4096)
    buf[:8] = b"PAGEDU64"
    struct.pack_into("<I", buf, 48, 0x8664)
    struct.pack_into("<I4xQ", buf, 136, len(runs), pages)
    struct.pack_into("<I4xQ", buf, 3992, 1, len(buf))
    cursor = 8192
    for i, (page, count) in enumerate(runs):
        struct.pack_into("<QQ", buf, 152 + i * 16, page, count)
        stop = cursor + count * 4096
        buf[cursor:stop] = bytes([65+i]) * (stop-cursor)
        cursor = stop
    return bytes(buf)


def dump_thread_list(*records, extended=False):
    """Synthetic (TID, stack base, byte count, RVA) records with ignored field markers."""
    import struct

    data = bytearray(struct.pack("<I", len(records)))
    for tid, base, length, rva in records:
        data += struct.pack("<I20sQII8s", tid, b"OMIT_TEB", base, length, rva, b"OMIT_CTX")
        if extended:
            data += b"OMIT_BACKING".ljust(16, b"\0")
    return bytes(data)


def module_dump(*modules, regions=(), **options):
    """Replace the synthetic comment stream with a packed MINIDUMP_MODULE_LIST."""
    import struct

    raw = bytearray(region_dump(*regions, **options))
    pos = len(raw)
    raw.extend(struct.pack("<I", len(modules)))
    for base, size in modules:
        raw.extend(struct.pack("<QIIII84s", base, size, 0xabcd0123, 0xffffffff, 160, b"OMIT_DEBUG"))
    struct.pack_into("<III", raw, 32, 4, len(raw)-pos, pos)
    return bytes(raw)


def region_dump(*regions, wide=True, exception_address=None, threads=None):
    """Synthetic MemoryInfoListStream in the unused second directory slot."""
    import struct

    raw = minidump(wide=wide, exception_address=exception_address, threads=threads)
    data = bytearray(struct.pack("<IIQ", 16, 48, len(regions)))
    for base, length, state, kind in regions:
        data += struct.pack("<QQI4sQIII4s", base, base, 4, b"SKIP", length, state, 2, kind, b"SKIP")
    pos = max(1024, len(raw))
    result = bytearray(raw.ljust(pos, b"\0"))
    struct.pack_into("<III", result, 44, 16, len(data), pos)
    return bytes(result + data)


def process_dump(*, wide=True, flags=3, pid=1044, seconds=1773306600):
    """Synthetic MiscInfoStream with an uninterpreted extension."""
    import struct

    raw = bytearray(minidump(wide=wide))
    struct.pack_into("<I", raw, 8, 4)
    struct.pack_into("<III", raw, 68, 15, 44, 384)
    fields = struct.pack("<6I", 44, flags, pid, seconds, 24, 7)
    return bytes(raw).ljust(384, b"\0") + fields + b"OMIT_EXTENSION".ljust(20, b"\0")


def minidump(*, wide=True, system_info=False, exception_address=None, threads=None, extended=False):
    """Synthetic memory list with two disjoint virtual ranges in descending order."""
    import struct

    first, second = b"OMIT_PAYLOAD!", b"ABC\r\nZ"
    high = 0xffff800000002000
    count = 3 + int(exception_address is not None) + int(threads is not None)
    header = struct.pack("<4s5IQ", b"MDMP", 0x5678a793, count, 32, 0, 1700000000, 2 if wide else 0)
    if wide:
        records = struct.pack("<6Q", 2, 256, high, len(first), 0x4000, len(second))
    else:
        records = struct.pack("<IQIIQII", 2, high, len(first), 256, 0x4000, len(second), 208)
    system = (7, 56, 288) if system_info else (0, 0, 0)
    directory = struct.pack("<9I", 10, 13, 160, *system, 9 if wide else 5, len(records), 96)
    if exception_address is not None:
        directory += struct.pack("<III", 6, 168, 384)
    if threads is not None:
        directory += struct.pack("<III", 8 if extended else 3, len(threads), 576)
    data = (header + directory).ljust(96, b"\0") + records
    data = data.ljust(160, b"\0") + b"OMIT_COMMENT\0"
    if not wide:
        data = data.ljust(208, b"\0") + second
    data = data.ljust(256, b"\0") + first + (second if wide else b"")
    if system_info:
        info = struct.pack("<HHHBB6I", 9 if wide else 12, 6, 4, 8, 1, 10, 0, 22631, 2, 352, 0)
        data = data.ljust(288, b"\0") + info + b"OMIT_CPU".ljust(24, b"\0")
        data = data.ljust(352, b"\0") + b"OMIT_SERVICE_PACK"
    if exception_address is not None:
        exception = struct.pack("<4IQQII", 1044, 0, 0xc0000005, 1, 0xffffffffffffffff, exception_address, 2, 0)
        exception += struct.pack("<QQ", 0, 0x4001) + b"OMIT_PARAMETERS".ljust(104, b"\0")
        data = data.ljust(384, b"\0") + exception + struct.pack("<II", 12, 552) + b"OMIT_CONTEXT"
    if threads is not None:
        data = data.ljust(576, b"\0") + threads
    return data
