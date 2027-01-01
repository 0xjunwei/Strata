"""Shared JSON helpers for evidence reviews."""
import json


def distinct_fields(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Ambiguous event fields.")
    return result


def record_details(kind, raw):
    """Reject conflicting fields when interpreting typed observations."""
    if kind in ("Linux login accounting", "Linux native journal", "Linux journal export", "Windows Error Reporting", "macOS Unified Log", "macOS crash reports", "macOS launchd", "Linux systemd timers", "Hosts file mappings", "macOS network interfaces", "macOS quarantine", "Cloud transfers", "Registry services", "macOS Safari history", "macOS Safari downloads", "Windows computer names",
                "Windows OS version", "Windows network profiles", "Windows DHCP settings", "Windows shutdown clock", "Windows timezone settings", "Linux timezone declaration"):
        return json.loads(raw, object_pairs_hook=distinct_fields)
    return json.loads(raw)


def unique_metadata(raw):
    """Return only an unambiguous mapping for comparisons on stored fields."""
    try:
        value = json.loads(raw, object_pairs_hook=distinct_fields)
    except (TypeError, ValueError, RecursionError):
        return None
    return value if isinstance(value, dict) else None


def json_rows(data, rows):
    yield json.dumps(data).encode()[:-1] + b', "records": ['
    for i, row in enumerate(rows):
        yield (b"," if i else b"") + json.dumps(row).encode()
    yield b"]}"
