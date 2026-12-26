"""Match one typed, source-specific PID role. A number never identifies a lifetime."""
import json

from . import case, defender, evtx, pid_events
from .review import distinct_fields

KINDS = (case.EVENTS, case.MEMORY, case.firewall.KIND, case.TRANSCRIPTS)
_ACTIONS = {
    case.MEMORY: {"Memory process observed", "Memory module observed", "Memory session context",
                  "Memory network endpoint"},
    case.firewall.KIND: {"Firewall allow", "Firewall drop"},
    case.TRANSCRIPTS: {"Transcript started", "Command time recorded", "Transcript ended"},
}
# A provider's system execution field is normally the writer, not the subject.
# Only include the specific writer roles documented by the timeline filter.
_EXTRA = {
    **{(pid_events.SYSMON, code): "ProcessId" for code in (2, 7, 11, 12, 13, 14, 15, 17, 18, 22, 23, 25, 26)},
    **{(provider, code): "Execution_ProcessID"
       for provider in ("microsoft-windows-powershell", "powershellcore") for code in (4103, 4104)},
    **{(defender.PROVIDER, code): "Resource process ID" for code in (1006, 1007, 1008, 1116, 1117, 1118, 1119)},
}


def number(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError("Supply a positive decimal or hexadecimal process ID.")
    pid = pid_events.pid_number(value.strip())
    if pid is None:
        raise ValueError("Use a positive process ID through 4294967295, in decimal or 0x notation.")
    return pid


def recorded(source, action, raw):
    """Return a primary subject PID or a specifically identified writer / resource PID."""
    if source not in KINDS or not isinstance(raw, str) or len(raw) > 131072:
        return None
    try:
        d = json.loads(raw, object_pairs_hook=distinct_fields)
    except (ValueError, RecursionError):
        return None
    if not isinstance(d, dict) or pid_events._ambiguous(d):
        return None
    if source != case.EVENTS:
        if action not in _ACTIONS[source]:
            return None
        value = d.get("PID")
        return pid_events.pid_number(value) if type(value) is int else None
    provider, code, channel = d.get("Provider"), d.get("Event ID"), d.get("Channel")
    if (not isinstance(provider, str) or not provider.isascii() or type(code) is not int
            or not isinstance(channel, str) or not channel.isascii()):
        return None
    provider = provider.lower()
    field = _EXTRA.get((provider, code))
    if field is None:
        item = pid_events.project(action, d)
        return item["pid"] if item else None
    if (channel.lower() != provider + "/operational"
            or (d.get("Category"), action) != evtx.PROVIDERS[provider][code]):
        return None
    value = d.get(field)
    return int(value) if evtx.scheduler_pid(value) is not None else None
