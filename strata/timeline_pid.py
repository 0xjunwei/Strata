"""Match typed, source-specific PID roles. A number never identifies a lifetime."""
import json

from . import case, core_report, defender, evtx, journal_export, native_journal, pid_events
from .review import distinct_fields

JOURNALS = (journal_export.KIND, native_journal.KIND)
KINDS = (*JOURNALS, case.EVENTS, case.MEMORY, case.firewall.KIND, case.TRANSCRIPTS,
         case.unix_artifacts.unified_log.KIND, case.unix_artifacts.mac_crashes.KIND)
_ACTIONS = {
    case.unix_artifacts.unified_log.KIND: {case.unix_artifacts.unified_log.ACTION},
    case.unix_artifacts.mac_crashes.KIND: set(case.unix_artifacts.mac_crashes.ACTIONS.values()),
    case.MEMORY: {"Memory process observed", "Memory module observed", "Memory session context",
                  "Memory network endpoint", "Memory region flagged", "Memory handle observed",
                  "Memory service observed", case.memory.DESCRIPTOR, *case.memory.UNIX_ACTIONS.values()},
    case.firewall.KIND: {"Firewall allow", "Firewall drop"},
    case.TRANSCRIPTS: {"Transcript started", "Command time recorded", "Transcript ended"},
}
# A provider's system execution field is normally the writer, not the subject.
# Only include the specific writer roles documented by the timeline filter.
_EXTRA = {
    **{(pid_events.SYSMON, code): "ProcessId" for code in (2, 7, 11, 12, 13, 14, 15, 17, 18, 22, 23, 25, 26)},
    **{(provider, code): "Execution_ProcessID"
       for provider in ("microsoft-windows-powershell", "powershellcore") for code in (4103, 4104, 4105, 4106)},
    **{(defender.PROVIDER, code): "Resource process ID" for code in (1006, 1007, 1008, 1116, 1117, 1118, 1119)},
}


def number(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError("Supply a positive decimal or hexadecimal process ID.")
    pid = pid_events.pid_number(value.strip())
    if pid is None:
        raise ValueError("Use a positive process ID through 4294967295, in decimal or 0x notation.")
    return pid


def _details(source, raw):
    if source not in KINDS or not isinstance(raw, str) or len(raw) > 131072:
        return None
    try:
        d = json.loads(raw, object_pairs_hook=distinct_fields)
    except (ValueError, RecursionError):
        return None
    if not isinstance(d, dict) or pid_events._ambiguous(d):
        return None
    return d


def matches(source, action, raw, pid):
    """Match either documented side of one Sysmon observation, counting a row only once."""
    if source == case.EVENTS and action in (evtx.SYSMON[8][1], evtx.SYSMON[10][1]):
        d = _details(source, raw)
        if d is None:
            return False
        provider, channel, code = d.get("Provider"), d.get("Channel"), d.get("Event ID")
        if (not isinstance(provider, str) or not provider.isascii() or provider.lower() != pid_events.SYSMON
                or not isinstance(channel, str) or not channel.isascii()
                or channel.lower() != pid_events.SYSMON + "/operational"
                or type(code) is not int or code not in (8, 10)
                or (d.get("Category"), action) != evtx.SYSMON[code]):
            return False
        roles = evtx.sysmon_roles(d) or {}
        return any(pid_events.pid_number(roles.get(key)) == pid for key in ("SourceProcessId", "TargetProcessId"))
    return recorded(source, action, raw) == pid


def recorded(source, action, raw):
    """Return a primary subject PID or a specifically identified writer / resource PID."""
    if source in JOURNALS and action != core_report.ACTION:
        return None
    d = _details(source, raw)
    if d is None:
        return None
    if source in JOURNALS:
        if "COREDUMP_PID" not in d:
            return None
        raw_clock = d.get("Recorded timestamp")
        when = None
        if isinstance(raw_clock, str) and raw_clock.isascii() and raw_clock.isdigit() and len(raw_clock) <= 20:
            if source == journal_export.KIND or int(raw_clock):
                when, _ = journal_export.unix_utc(raw_clock)
        if core_report.verified(d, when, native=source == native_journal.KIND):
            return int(d["COREDUMP_PID"])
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
    if evtx.sysmon_role_event(d):
        d = evtx.sysmon_roles(d)
    value = d.get(field)
    if provider == pid_events.SYSMON:
        return pid_events.pid_number(value)
    return int(value) if evtx.scheduler_pid(value) is not None else None
