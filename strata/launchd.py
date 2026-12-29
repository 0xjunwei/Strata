"""Record plist trigger settings without evaluating calendars or loading launchd jobs."""

from xml.parsers import expat


def check_xml(raw):
    """plistlib ignores unknown XML elements, which can shift array citations."""
    parser = expat.ParserCreate()
    stack = []

    def reject(*_):
        raise ValueError("Invalid launch plist structure")

    def start(tag, _attrs):
        if (len(stack) >= 64 or tag not in ("plist", "key", "dict", "array", "string", "data", "date",
                                            "integer", "real", "true", "false")):
            reject()
        if not stack:
            if tag != "plist":
                reject()
        else:
            parent, count = stack[-1]
            if (parent not in ("plist", "dict", "array") or tag == "plist"
                    or (parent == "plist" and (count or tag != "dict"))
                    or (tag == "key") != (parent == "dict" and count % 2 == 0)):
                reject()
            stack[-1][1] += 1
        stack.append([tag, 0])

    def end(tag):
        _, count = stack.pop()
        if tag == "dict" and count % 2:
            reject()

    def text(value):
        if stack and stack[-1][0] in ("plist", "dict", "array", "true", "false") and value.strip():
            reject()

    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = text
    parser.EntityDeclHandler = reject
    parser.ExternalEntityRefHandler = reject
    parser.Parse(raw, True)


KIND = "macOS launchd"
MODE = "launchd-schedules"
ACTION = "launchd schedule setting"
INTERVAL = "StartInterval"
CALENDAR = "StartCalendarInterval"
MAX_ITEMS = 64
RANGES = {"Month": (1, 12), "Day": (1, 31), "Weekday": (0, 7), "Hour": (0, 23), "Minute": (0, 59)}
INVALID = "Unsupported value omitted"
EMPTY = "Empty calendar array"
EXCESS = "Over 64 calendar entries. Array omitted"
BASIS = "Undated configuration snapshot"
CONTEXT = ("Schedule settings do not establish enablement, execution or a UTC instant. "
           "Missing calendar fields are wildcards. Check the original plist and job state.")
FIELDS = ("Label", "Encoding", "Disabled", "Trigger", "Array index", "Array length", "Seconds", *RANGES, "Omitted fields",
          "Review", "Time basis", "Context")


def _calendar(value):
    return (isinstance(value, dict) and value.keys() <= RANGES.keys()
            and all(type(v) is int and RANGES[k][0] <= v <= RANGES[k][1] for k, v in value.items()))


def _omitted(fields):
    return ", ".join(key for key in RANGES if key not in fields) or "None"


def _seconds(value):
    return type(value) is int and 1 <= value <= 2**31 - 1


def _locator(fields):
    suffix = f"[{fields['Array index']}]" if "Array index" in fields else ""
    return "Root dictionary · " + fields["Trigger"] + suffix


def schedules(data, encoding, filename, emit, warn, check):
    def record(trigger, **fields):
        check()
        fields.update(Label=data["Label"], Encoding=encoding, Trigger=trigger, Context=CONTEXT)
        if type(data.get("Disabled")) is bool:
            fields["Disabled"] = data["Disabled"]
        fields["Time basis"] = BASIS
        locator = _locator(fields)
        if "Review" in fields:
            warn(locator + " · " + fields["Review"])
        emit(filename, ACTION, locator, fields, time=None)

    if INTERVAL in data:
        seconds = data[INTERVAL]
        record(INTERVAL, **({"Seconds": seconds} if _seconds(seconds) else {"Review": INVALID}))
    if CALENDAR not in data:
        return
    calendar = data[CALENDAR]
    if isinstance(calendar, list):
        if not 1 <= len(calendar) <= MAX_ITEMS:
            record(CALENDAR, Review=EXCESS if calendar else EMPTY, **{"Array length": len(calendar)})
            return
        entries = calendar
    else:
        entries = [calendar]
    for index, entry in enumerate(entries):
        # Never convert a malformed field to an omitted (wildcard) field.
        fields = {k: entry[k] for k in RANGES if k in entry} if _calendar(entry) else {"Review": INVALID}
        if "Review" not in fields:
            fields["Omitted fields"] = _omitted(fields)
        if isinstance(calendar, list):
            fields.update({"Array index": index, "Array length": len(calendar)})
        record(CALENDAR, **fields)


def directory(source, filename):
    if not isinstance(source, str):
        return None
    parts = source.rsplit("/", 2)
    if len(parts) >= 2 and parts[-1] == filename and parts[-2] in ("LaunchAgents", "LaunchDaemons"):
        return parts[-2]


def verified(action, time, locator, path, data):
    label = data.get("Label")
    trigger = data.get("Trigger")
    if (time is not None or action != ACTION or not isinstance(label, str)
            or not 1 <= len(label) <= 255 or not label.isprintable()
            or ("Disabled" in data and type(data["Disabled"]) is not bool)
            or not isinstance(path, str) or "/" in path or not path.endswith(".plist")
            or data.get("Encoding") not in ("Binary plist", "XML plist")
            or data.get("Context") != CONTEXT or data.get("Time basis") != BASIS
            or trigger not in (INTERVAL, CALENDAR) or locator != _locator(data)):
        return False
    values = {k: data[k] for k in ("Seconds", *RANGES, "Omitted fields", "Array length", "Array index", "Review") if k in data}
    if trigger == INTERVAL:
        return values == {"Review": INVALID} or (values.keys() == {"Seconds"} and _seconds(values["Seconds"]))
    if "Array length" in values:
        length = values.pop("Array length")
        if type(length) is not int or length < 0:
            return False
        if not 1 <= length <= MAX_ITEMS:
            return values == {"Review": EXCESS if length else EMPTY}
        index = values.pop("Array index", None)
        if type(index) is not int or not 0 <= index < length:
            return False
    if values == {"Review": INVALID}:
        return True
    omitted = values.pop("Omitted fields", None)
    return _calendar(values) and omitted == _omitted(values)
