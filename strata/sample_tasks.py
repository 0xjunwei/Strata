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
