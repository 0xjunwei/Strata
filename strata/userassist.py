"""Read the modern 72-byte Explorer UserAssist layout from a user's NTUSER.DAT.

The value is a cumulative shell observation. Its counter does not establish
successful executions, and the shared Count key timestamp is not a launch time.
"""
import codecs
import ntpath
import struct

from dissect.regf.regf import Error, RegistryHive, RegistryKeyNotFoundError

from .readers import utc


ROOT = r"Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist"


def read(stream, emit, warn, *, check=lambda: None):
    check()
    if stream.read(4) != b"regf":
        raise ValueError("Expected a REGF hive")
    stream.seek(0)
    hive = RegistryHive(stream)
    if hive.in_transaction:
        warn("Hive has pending transactions. LOG files were not replayed")
    try:
        root = hive.open(ROOT)
    except RegistryKeyNotFoundError:
        warn("UserAssist key absent")
        return

    for group in root.subkeys():
        check()
        try:
            key = group.subkey("Count")
        except RegistryKeyNotFoundError:
            continue
        location = ROOT + "\\" + group.name + r"\Count"
        for value in key.values():
            check()
            target = codecs.decode(value.name, "rot_13")
            if value.name == "(Default)" or target.upper().startswith("UEME_CTL"):
                continue
            locator = location + " / " + value.name
            if "\0" in target or not ntpath.basename(target.rstrip("\\/")):
                warn(f"Invalid UserAssist name in {location}")
                continue
            # Check the declared length before reading any value data.
            if value.type != 3 or value.size != 72:
                warn(f"Unsupported UserAssist value ({value.size} bytes) in {locator}")
                continue
            try:
                data = value.data
                if len(data) != 72:
                    raise ValueError("Truncated UserAssist value")
                count, focus, duration = struct.unpack_from("<III", data, 4)
                ticks = struct.unpack_from("<Q", data, 60)[0]
                last = utc(ticks)
            except (Error, EOFError, ValueError, OverflowError) as exc:
                warn(f"Invalid UserAssist value in {locator}: {exc}")
                continue
            if not count and not ticks:
                continue
            emit(target, "UserAssist activity", locator, {
                "Recorded count": count,
                "Focus count": focus,
                "Focus time (ms)": duration,
                "Last activity FILETIME": ticks,
                "Interpretation": "Explorer activity in this profile. Successful execution is unconfirmed.",
            }, time=last)
