"""Read selected Task Scheduler trigger fields without calculating execution times.

https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema
https://learn.microsoft.com/en-us/windows/win32/api/taskschd/nf-taskschd-itrigger-put_startboundary
https://learn.microsoft.com/en-us/windows/win32/taskschd/repetitionpattern-duration
"""
import re
from datetime import datetime, timezone


_BOUNDARY = re.compile(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d{1,7})?"
                       r"(Z|[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00))?", re.ASCII)
_PERIOD = re.compile(r"P(?:(\d{1,9})Y)?(?:(\d{1,9})M)?(?:(\d{1,9})D)?"
                     r"(?:T(?:(\d{1,9})H)?(?:(\d{1,9})M)?(?:(\d{1,9})(?:\.(\d{1,7}))?S)?)?", re.ASCII)
_PATTERNS = {"ScheduleByDay": "Daily", "ScheduleByWeek": "Weekly",
             "ScheduleByMonth": "Monthly", "ScheduleByMonthDayOfWeek": "Monthly by weekday"}
_DAYS = ("Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday")
_MONTHS = ("January", "February", "March", "April", "May", "June",
           "July", "August", "September", "October", "November", "December")
_MONTH_DAYS = (*map(str, range(1, 32)), "Last")
_WEEKS = ("1", "2", "3", "4", "Last")
_TIMED = ("CalendarTrigger", "TimeTrigger")
_DELAYED = ("BootTrigger", "RegistrationTrigger", "EventTrigger", "LogonTrigger", "SessionStateChangeTrigger")
_CONDITIONS = ("Subscription", "UserId", "StateChange", "ValueQueries", "PeriodOfOccurrence",
               "NumberOfOccurrences", "MatchingElement")
_BOOL = {"true": True, "false": False, "1": True, "0": False}


def _boundary(text):
    match = _BOUNDARY.fullmatch(text)
    if not match:
        raise ValueError
    stamp, fraction, zone = match.groups()
    # Convert only whole seconds. Preserve the original fractional digits,
    # including tick seven, without rounding or using the examiner's zone.
    moment = datetime.fromisoformat(stamp + (zone or ""))
    if not zone:
        return "Local", None
    normalized = moment.astimezone(timezone.utc).replace(tzinfo=None).isoformat()
    return ("UTC" if zone == "Z" else "Offset"), normalized + (fraction or "") + "Z"


def _boundary_order(result, role):
    value = result.get(role + "_utc", result[role]).rstrip("Z")
    return value[:19], value[20:].ljust(7, "0")


def _period_parts(text, tag):
    """Compare whole seconds and fractional ticks without rounding either field."""
    match = _PERIOD.fullmatch(text)
    if not match or text == "P" or text.endswith("T"):
        raise ValueError
    years, months, days, hours, minutes, seconds = (int(v or 0) for v in match.groups()[:6])
    fraction = int((match[7] or "").ljust(7, "0"))
    if years or months:
        if tag == "Interval":
            raise ValueError
        return None  # Calendar lengths vary.
    total = ((days * 24 + hours) * 60 + minutes) * 60 + seconds
    if tag in ("Duration", "Interval") and total < 60:
        raise ValueError
    if tag == "Interval" and (total > 31 * 86400 or total == 31 * 86400 and fraction):
        raise ValueError
    return total, fraction


def _mixed(node):
    return (node.attrib or (node.text or "").strip()
            or any((child.tail or "").strip() for child in node))


def _selection(pattern, tag, options, issue, flag, *, item=None):
    """Keep XML order. Never turn an absent or disputed list into a wildcard."""
    groups = pattern.findall(tag)
    label = "weekdays" if tag == "DaysOfWeek" else tag
    if not groups:
        flag(f"No {label} recorded.")
        return
    group = groups[0]
    if len(groups) == 1 and 0 < len(group) <= len(options) and not _mixed(group):
        values = []
        for child in group:
            if len(child) or child.attrib:
                break
            if item is None:
                if _mixed(child):
                    break
                token = child.tag
            else:
                if child.tag != item:
                    break
                token = child.text
            if token not in options or token in values:
                break
            values.append(token)
        else:
            return values
    issue(f"Invalid or ambiguous {label} omitted.")


def _calendar(node, result, issue, value, flag):
    patterns = [c for c in node if c.tag in _PATTERNS]
    if len(patterns) != 1:
        if patterns:
            issue("Ambiguous calendar pattern omitted.")
        else:
            flag("No supported calendar pattern recorded.")
        return
    pattern = patterns[0]
    name = _PATTERNS[pattern.tag]
    result["pattern"] = name
    if _mixed(pattern):
        issue("Invalid calendar fields omitted.")
        return
    if name.startswith("Monthly"):
        by_day = name == "Monthly"
        allowed = ("DaysOfMonth", "Months") if by_day else ("Weeks", "DaysOfWeek", "Months")
        if any(c.tag not in allowed for c in pattern):
            flag("Additional calendar fields are not interpreted.")
        if months := _selection(pattern, "Months", _MONTHS, issue, flag):
            result["months"] = months
        if by_day:
            if days := _selection(pattern, "DaysOfMonth", _MONTH_DAYS, issue, flag, item="Day"):
                result["days_of_month"] = days
        else:
            if weeks := _selection(pattern, "Weeks", _WEEKS, issue, flag, item="Week"):
                result["weeks_of_month"] = weeks
            if days := _selection(pattern, "DaysOfWeek", _DAYS, issue, flag):
                result["weekdays"] = days
        return
    weekly = name == "Weekly"
    tag, maximum = ("WeeksInterval", 52) if weekly else ("DaysInterval", 365)
    if any(c.tag != tag and not (weekly and c.tag == "DaysOfWeek") for c in pattern):
        flag("Additional calendar fields are not interpreted.")
    count = value(pattern, tag)
    if pattern.find(tag) is None:
        flag(f"No {tag} recorded.")
    elif count is not None:
        if re.fullmatch("[0-9]{1,9}", count) and 1 <= int(count) <= maximum:
            result["every"] = int(count)
        else:
            issue(f"Invalid {tag} omitted.")
    if not weekly:
        return
    if days := _selection(pattern, "DaysOfWeek", _DAYS, issue, flag):
        result["weekdays"] = days


def parse(node, number, kind, warn):
    """One numbered entry per trigger, including unknown kinds. Never echo XML data on errors."""
    result = {"number": number, "type": kind}

    def flag(message):
        result.setdefault("notes", []).append(message)

    def issue(message):
        flag(message)
        warn(f"Task trigger {number}. {message}")

    def value(parent, tag):
        fields = parent.findall(tag)
        if not fields:
            return None
        if len(fields) == 1:
            child = fields[0]
            text = (child.text or "").strip(" \r\n\t")
            if not child.attrib and not len(child) and 1 <= len(text) <= 96:
                return text
        issue(f"Invalid or ambiguous {tag} omitted.")
        return None

    def boolean(parent, tag, key):
        raw = value(parent, tag)
        if raw in _BOOL:
            result[key] = _BOOL[raw]
        elif raw is not None:
            issue(f"Invalid {tag} omitted.")

    def period(parent, tag, key):
        raw = value(parent, tag)
        if raw is None:
            return
        try:
            parts = _period_parts(raw, tag)
        except ValueError:
            issue(f"Invalid or unsupported {tag} omitted.")
            return
        result[key] = raw
        if parts is not None and not parts[1]:
            result[key + "_seconds"] = parts[0]
        return parts

    if kind in ("Unknown", "WnfStateChangeTrigger"):
        flag("Custom trigger fields are not interpreted.")
        return result
    boolean(node, "Enabled", "enabled")
    for role, tag in (("start", "StartBoundary"), ("end", "EndBoundary")):
        raw = value(node, tag)
        if raw is None:
            if kind in _TIMED and role == "start" and node.find(tag) is None:
                flag("No StartBoundary recorded.")
            continue
        try:
            basis, utc = _boundary(raw)
        except (ValueError, OverflowError):
            issue(f"Invalid {tag} omitted.")
            continue
        result[role] = raw
        result[role + "_basis"] = basis
        if utc:
            result[role + "_utc"] = utc
    if "start" in result and "end" in result:
        if ("start_utc" in result) != ("end_utc" in result):
            flag("Mixed local and offset boundaries require the source computer's time zone.")
        elif _boundary_order(result, "start") >= _boundary_order(result, "end"):
            issue("End boundary is not later than start. Verify the definition.")
    repeats = node.findall("Repetition")
    if len(repeats) > 1:
        issue("Ambiguous repetition omitted.")
    elif repeats:
        repeat = repeats[0]
        if _mixed(repeat):
            issue("Invalid repetition omitted.")
        else:
            extension = any(c.tag not in ("Interval", "Duration", "StopAtDurationEnd") for c in repeat)
            if extension:
                flag("Additional repetition fields are not interpreted.")
            interval = period(repeat, "Interval", "interval")
            duration = period(repeat, "Duration", "duration")
            boolean(repeat, "StopAtDurationEnd", "stop_at_end")
            if repeat.find("Interval") is None:
                issue("Repetition has no interval.")
            if not extension and "interval" in result and repeat.find("Duration") is None:
                result["duration_omitted"] = True
            if duration is not None and interval is not None and duration < interval:
                flag("The recorded duration is shorter than the interval.")
    if kind in _TIMED:
        period(node, "RandomDelay", "random_delay")
    elif kind in _DELAYED:
        period(node, "Delay", "delay")
    if kind == "CalendarTrigger":
        _calendar(node, result, issue, value, flag)
    elif any(c.tag in _PATTERNS for c in node):
        issue("Calendar pattern on a non-calendar trigger omitted.")
    if any(c.tag in _CONDITIONS for c in node):
        flag("Trigger conditions and user filters are not interpreted.")
    standard = {"Enabled", "StartBoundary", "EndBoundary", "Repetition", "ExecutionTimeLimit",
                *_CONDITIONS, *_PATTERNS}
    if kind in _TIMED:
        standard.add("RandomDelay")
    if kind in _DELAYED:
        standard.add("Delay")
    if any(c.tag not in standard for c in node):
        flag("Additional trigger fields are not interpreted.")
    return result
