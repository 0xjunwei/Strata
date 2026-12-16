"""Read Windows 11 Program Compatibility Assistant PcaAppLaunchDic.txt."""
import ntpath
import re
from datetime import datetime


ACTION = "PCA application launch"
_MAX_LINE = 128 * 1024  # Space for a 32K Windows path in UTF-8 and its timestamp.
_STAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}")


def read(stream, emit, warn, *, check=lambda: None):
    """Emit launch observations in source order without resolving executable paths."""
    line = offset = 0
    while raw := stream.readline(_MAX_LINE + 1):
        check()
        line += 1
        locator = f"Line {line} · offset {offset}"
        offset += len(raw)
        if len(raw) > _MAX_LINE:
            warn(f"{locator}: oversized PCA record")
            while not raw.endswith(b"\n") and (raw := stream.readline(_MAX_LINE)):
                check()
                offset += len(raw)
            continue
        try:
            text = raw.removesuffix(b"\n").removesuffix(b"\r").decode("utf-8-sig" if line == 1 else "utf-8")
        except UnicodeDecodeError:
            warn(f"{locator}: invalid UTF-8")
            continue
        if not text:
            continue
        path, _, stamp = text.partition("|")
        drive, tail = ntpath.splitdrive(path)
        if (not drive or not tail.startswith(("\\", "/")) or not ntpath.basename(path)
                or any(ord(c) < 32 for c in path)):
            warn(f"{locator}: missing or invalid executable path")
            continue
        try:
            if not _STAMP.fullmatch(stamp):
                raise ValueError
            moment = datetime.fromisoformat(stamp)
        except ValueError:
            warn(f"{locator}: invalid PCA launch timestamp or record layout")
            continue
        # Keep the source precision explicit despite the shared seven-digit timeline format.
        utc = moment.isoformat(timespec="milliseconds") + "0000Z"
        emit(path, ACTION, locator, {"Recorded time (UTC)": stamp, "Precision": "milliseconds"},
             time=utc)
