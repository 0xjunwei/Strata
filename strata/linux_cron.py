"""Bounded Linux crontab metadata. Never interpret command or environment text."""
import re

KIND = "Linux cron"
MODE = "linux-cron"
SYSTEM = "System cron entry recorded"
SPOOL = "User crontab entry recorded"
CONTEXT = ("A spool filename is a label only. Verify ownership, enablement and execution separately. "
           "No command text, environment values or trigger times.")
_ACCOUNT = re.compile(r"[A-Za-z0-9_.][A-Za-z0-9_.$@+-]{0,254}")
_MACROS = {"@reboot", "@yearly", "@annually", "@monthly", "@weekly", "@daily", "@midnight", "@hourly"}
_BOUNDS = ((0, 59), (0, 23), (1, 31), (1, 12), (0, 7))
_NAMES = ((), (), (), tuple("JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC".split()),
          tuple("SUN MON TUE WED THU FRI SAT".split()))


def scope(parts):
    name = parts[-1]
    if tuple(parts[-2:]) == ("etc", "crontab") or (
            tuple(parts[-3:-1]) == ("etc", "cron.d") and re.fullmatch(r"[a-zA-Z0-9_-]{1,255}", name)):
        return "System"
    if (tuple(parts[-4:-1]) == ("var", "spool", "cron")
            or tuple(parts[-5:-1]) == ("var", "spool", "cron", "crontabs")):
        if (_ACCOUNT.fullmatch(name) and not name.startswith(".") and not name.startswith("tmp.")
                and not name.endswith((".bak", ".old", ".orig", ".rpmnew", ".rpmsave", ".dpkg-old", ".dpkg-new"))):
            return "Per-user"


def _field(word, index):
    """Recognize selected forms. This is not a daemon-specific validity or trigger check."""
    lo, hi = _BOUNDS[index]
    names = _NAMES[index]

    def number(token):
        if re.fullmatch("[0-9]{1,2}", token):
            return int(token)
        if names and token.isascii() and token.upper() in names:
            return names.index(token.upper()) + lo
        return -1

    if len(word) > 80:
        return False
    for term in word.split(","):
        span, slash, step = term.partition("/")
        if slash and (not re.fullmatch("[0-9]{1,2}", step) or int(step) == 0):
            return False
        if span == "*":
            continue
        start, dash, end = span.partition("-")
        if slash and not dash or not lo <= number(start) <= number(end if dash else start) <= hi:
            return False
    return True


def schedule(words):
    return (len(words) == 1 and words[0] in _MACROS or
            len(words) == 5 and all(_field(word, i) for i, word in enumerate(words)))


def read(stream, emit, warn, *, check, source):
    from .unix_artifacts import _lines

    parts = source.split("/")
    kind = scope(parts)
    if not kind:
        raise ValueError("Unrecognized Linux crontab location.")
    spool = kind == "Per-user"
    for loc, text in _lines(stream, warn, check):
        line = text.strip(" \t")
        if not line or line.startswith("#") or re.match(r"[A-Za-z_][A-Za-z_0-9]*[ \t]*=", line):
            continue
        width = 1 if line.startswith("@") else 5
        # Stop tokenizing at the command boundary. The spool format has no user field.
        count = width if spool else width + 1
        fields = re.split(r"[ \t]+", line, maxsplit=count)
        if (len(fields) != count + 1 or not schedule(fields[:width])
                or not spool and not _ACCOUNT.fullmatch(fields[width])):
            warn(loc + " · unsupported cron entry")
            continue
        label = {"Spool filename": parts[-1]} if spool else {"User": fields[width]}
        emit(parts[-1], SPOOL if spool else SYSTEM, loc, {
            "Schedule": " ".join(fields[:width]), "Crontab": kind, **label,
            "Time basis": "Undated configuration snapshot", "Context": CONTEXT})


def verified(source, filename, action, time, locator, data):
    if (not isinstance(source, str) or len(source) > 4096 or source.rsplit("/", 1)[-1] != filename
            or any(part in ("", ".", "..") for part in source.removeprefix("/").split("/"))
            or time is not None or not isinstance(locator, str)
            or not re.fullmatch(r"Line [1-9][0-9]{0,5} · byte offset (?:0|[1-9][0-9]{0,19})", locator)
            or not isinstance(data.get("Schedule"), str) or not schedule(data["Schedule"].split(" "))):
        return False
    kind = scope(source.split("/"))
    if kind == "Per-user":
        return (action == SPOOL and data.get("Crontab") == kind and data.get("Spool filename") == filename
                and "User" not in data)
    # System entries saved before spool support have no Crontab field.
    return (kind == "System" and action == SYSTEM and data.get("Crontab", kind) == kind
            and "Spool filename" not in data and isinstance(data.get("User"), str)
            and bool(_ACCOUNT.fullmatch(data["User"])))


def citation(data):
    label = "Spool filename" if "Spool filename" in data else "User"
    return {"Schedule": data["Schedule"], "Crontab": data.get("Crontab", "System"),
            label: data[label], "Time basis": "Undated configuration snapshot", "Context": CONTEXT}


def match(data, key, source, filename):
    if not key:
        return {"Schedule": data["Schedule"]}
    values = {"Source": source, "Name": filename, "Crontab": data.get("Crontab", "System"),
              "Schedule": data["Schedule"], "User": data.get("User"), "Spool filename": data.get("Spool filename")}
    return {name: value for name, value in values.items() if value == key}
