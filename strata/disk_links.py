"""Display and compare exact on-disk symbolic link bytes, never resolve a target."""
from hashlib import sha256
from urllib.parse import quote_from_bytes

MODE = "disk-links"
BUDGET = 8 << 20
CONTEXT = ("Undated link snapshots. Compare target bytes and containing directories independently. "
           "Counts include every matching name in the results, including hard links. "
           "Identical targets can resolve differently. APFS source hashes cover a container. "
           "Check the volume UUID and checkpoint. No link was followed. Target bytes can be sensitive. "
           "Older cases require a separate import.")


def target_bytes(raw):
    text = raw.decode("utf-8", "surrogateescape")
    literal = text.isprintable() and text == text.strip() and "  " not in text
    return {"Link status": "Stored", "Target length (bytes)": len(raw),
            "Target form": "Absolute" if raw.startswith(b"/") else "Relative",
            "Target display": "Literal UTF-8" if literal else "Percent-escaped bytes",
            "Stored target": text if literal else quote_from_bytes(raw, safe="/"),
            "Target bytes (hex)": raw.hex(), "Target SHA-256": sha256(raw).hexdigest()}


def annotate(records):
    """Count matching names per case, including hard links. Never group unresolved rows."""
    groups = {}
    for row in records:
        raw = row["details"].get("Target bytes (hex)")
        if raw:
            groups.setdefault(raw, []).append(row)
    for rows in groups.values():
        counts = {}
        for row in rows:
            label = chr(65 + row["case_index"])
            counts[label] = counts.get(label, 0) + 1
        summary = " · ".join(f"{key} × {counts[key]}" for key in sorted(counts))
        for row in rows:
            row["details"]["Identical target bytes in results"] = summary
            row["details"]["Matching link rows"] = len(rows)
