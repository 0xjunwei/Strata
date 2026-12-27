"""Generated Volatility 3 pslist CSVs. Keep exact line endings across platforms."""
LINUX = (b"TreeDepth,OFFSET (V),PID,TID,PPID,COMM,UID,GID,EUID,EGID,CREATION TIME,File output,Args\r\n"
         b"0,0xffffab1000001111,73,81,1,worker/2:0,1001,1002,0,0,2025-04-02 01:02:03.123456 UTC,OMIT_DUMP,OMIT_ARGS\r\n")
MAC = (b"TreeDepth,OFFSET,NAME,PID,UID,GID,Start Time,PPID,Args\r\n"
       b"0,0xffffba1000002222,Example Worker,73,501,20,2025-04-02 01:02:03.123456 ,1,OMIT_ARGS\r\n")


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


def modules(root):
    for name, raw in MODULES.items():
        folder = root / (name.split(".")[0] + "-modules")
        folder.mkdir()
        (folder / name).write_bytes(raw)
        yield folder

# Exact input bytes for the symbol-independent scanners. No capture required.
BANNERS = {
    "linux": b"Linux version 6.8.0-42-generic (builder@OMIT_HOST) (compiler) #42 SMP PREEMPT_DYNAMIC\n",
    "macos": (b"Darwin Kernel Version 23.4.0: Fri Mar 15 12:00:00 PDT 2024; "
              b"root:xnu-10063.101.1~2/RELEASE_ARM64_T6000"),
}


def flat(system):
    return bytes(4093) + BANNERS[system] + b"\x00OMIT_NEIGHBOUR\x00" + bytes(8192)
