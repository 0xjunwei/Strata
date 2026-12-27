"""SRUM Network Data Usage from the main Windows ESE database."""
from datetime import datetime, timezone
import json
import ntpath
import re

from dissect.esedb.tools.sru import SRU

from .review import unique_metadata

LIMIT = 512 * 1024**2
ACTION = "Network usage interval"


def _number(value):
    # ESE returns cstruct int32 and int64 subclasses.
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < 1 << 64:
        raise ValueError
    return int(value)


def review_text(raw):
    """Preserve ambiguous indexed text without letting a JSON decoder pick a winner."""
    if isinstance(raw, str) and unique_metadata(raw) is not None:
        return raw
    fields = {"SRUM metadata status": "Invalid or duplicate fields. Verify the original interval."}
    if isinstance(raw, str):
        fields["Indexed metadata (raw)"] = raw
    return json.dumps(fields)


def user_sid(value):
    """SRUM identifies an account by the recorded SID only."""
    if isinstance(value, str) and len(value) <= 256 and re.fullmatch(r"[Ss]-[0-9]+(?:-[0-9]+){2,18}", value):
        return value


def citation(fields):
    """Keep unsigned counters and row identifiers exact in browser and report citations."""
    result = {}
    for key in ("Bytes sent", "Bytes received", "AutoIncId"):
        value = fields.get(key)
        if type(value) is int and 0 <= value < 1 << 64:
            result[key] = str(value)
    if sid := user_sid(fields.get("UserID")):
        result["UserID"] = sid
    return result


def _row(entry):
    identifier = _number(entry.AutoIncId)
    app = entry.AppId
    if (not isinstance(app, str) or not ntpath.basename(app) or len(app) > 4096 or
            re.search(r'[\x00-\x1f]', app) or "://" in app):
        raise ValueError
    meta = {"Bytes sent": _number(entry.BytesSent), "Bytes received": _number(entry.BytesRecvd),
            "AutoIncId": identifier, "Table": "Network Data Usage"}
    if sid := user_sid(entry.UserId):
        meta["UserID"] = sid
    stamp = entry.TimeStamp
    if not isinstance(stamp, datetime) or stamp.utcoffset() is None:
        raise ValueError
    when = stamp.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f0Z")
    return app, f"Network Data Usage · row {identifier}", meta, when


def read(stream, emit, warn, *, check=lambda: None):
    check()
    if stream.seek(0, 2) > LIMIT:
        raise ValueError("SRUM database exceeds 512 MiB")
    stream.seek(0)
    sru = SRU(stream)
    if sru.get_table(table_name="network_data") is None:
        warn("Network Data Usage table absent")
        return
    for index, entry in enumerate(sru.get_table_entries(table_name="network_data"), 1):
        check()
        try:
            if entry.AppId is None and entry.UserId is None:
                continue  # Do not add system totals to per-application traffic.
            app, locator, meta, when = _row(entry)
        except (IndexError, KeyError, AttributeError, OverflowError, ValueError, TypeError, OSError):
            warn(f"Could not resolve network usage entry {index}")
            continue
        emit(app, ACTION, locator, meta, time=when)
