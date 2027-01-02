"""Local citations for stored ext4 symlinks. Targets are bytes, never paths to open."""
from hashlib import sha256
import re
from urllib.parse import quote_from_bytes

MODE = "ext4-links"
ACTION = "ext4 symbolic link"
CONTEXT = ("Undated inode snapshots. STRATA never follows links. Compare the containing directory, volume "
           "and exact target bytes. A target need not exist and cannot establish access, activation or execution. "
           "Target text and hex can be sensitive. Older cases require a separate import.")
BUDGET = 8 << 20
INODE = "Inode i_block"
BLOCK = "Single extent"
ISSUES = ("Uncertain directory entry", "Unsupported inode flags or layout", "Invalid size or block count",
          "Invalid extent or allocation", "Target contains NUL", "Link read limit reached", "Target read failed")


def locator(meta):
    return (f"Inode {meta['Inode']} · volume byte {meta['Inode byte offset']} · i_block +40"
            f" · parent inode {meta['Parent inode']} entry +{meta['Directory entry offset']}")


def target(raw, storage, offset, block_size):
    """Preserve exact bytes even for unsafe Unicode or whitespace."""
    text = raw.decode("utf-8", "surrogateescape")
    literal = text.isprintable() and text == text.strip() and "  " not in text
    return {"Link status": "Stored", "Link storage": storage, "Filesystem block size": block_size,
            "Target volume byte": str(offset), "Target length (bytes)": len(raw),
            "Target form": "Absolute" if raw.startswith(b"/") else "Relative",
            "Target display": "Literal UTF-8" if literal else "Percent-escaped bytes",
            "Stored target": text if literal else quote_from_bytes(raw, safe="/"),
            "Target bytes (hex)": raw.hex(), "Target SHA-256": sha256(raw).hexdigest()}


def valid_locator(where, data):
    mode = data.get("Mode")
    if not isinstance(mode, str) or not re.fullmatch("0o12[0-7]{4}", mode):
        return False
    for k, limit in (("Inode", 2**32), ("Inode byte offset", 2**64), ("Parent inode", 2**32),
                     ("Directory entry offset", 16 << 20), ("Size", 2**64)):
        n = data.get(k)
        if type(n) is not int or not 0 <= n < limit:
            return False
    return bool(data["Inode"] and data["Parent inode"] and not data["Directory entry offset"] % 4
                and where == locator(data))


def verified(row, data):
    """Rebuild the citation before exact target comparisons in saved cases."""
    if (row[4] != ACTION or row[5] is not None or not isinstance(row[3], str)
            or not isinstance(row[11], str) or not re.fullmatch("[0-9a-f]{64}", row[11])
            or not valid_locator(row[6], data)):
        return False
    if data.get("Link status") in ISSUES:
        return not any(k in data for k in TARGET_FIELDS)
    size, storage, bs = data["Size"], data.get("Link storage"), data.get("Filesystem block size")
    where, text = data.get("Target volume byte"), data.get("Target bytes (hex)")
    if (data.get("Link status") != "Stored" or "Directory status" in data or "Path display" in data
            or type(bs) is not int or bs not in (1024, 2048, 4096) or not 0 < size < bs
            or not isinstance(where, str) or not re.fullmatch("[1-9][0-9]{0,19}", where)
            or not isinstance(text, str) or len(text) != size*2 or not re.fullmatch("[0-9a-f]+", text)):
        return False
    if size < 60:
        if storage != INODE or int(where) != data["Inode byte offset"] + 40:
            return False
    elif storage != BLOCK or int(where) % bs or int(where) >= 2**48 * bs:
        return False
    raw = bytes.fromhex(text)
    return b"\0" not in raw and all(type(data.get(k)) is type(v) and data[k] == v
                                    for k, v in target(raw, storage, int(where), bs).items())


TARGET_FIELDS = ("Link storage", "Filesystem block size", "Target volume byte", "Target length (bytes)",
                 "Target form", "Target display", "Stored target", "Target bytes (hex)", "Target SHA-256")
