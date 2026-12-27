"""Bounded, offline inventory of Task Scheduler definitions.

Schema: https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema
"""
import re
from xml.etree.ElementTree import TreeBuilder
from xml.parsers import expat

from . import observables, task_schedule
from .registry_services import ACCOUNT


MAX_BYTES = 1024 * 1024
_NS = "http://schemas.microsoft.com/windows/2004/02/mit/task"
_TRIGGERS = {"BootTrigger", "RegistrationTrigger", "IdleTrigger", "TimeTrigger", "EventTrigger",
             "LogonTrigger", "SessionStateChangeTrigger", "CalendarTrigger", "WnfStateChangeTrigger"}
_ACTIONS = {"Exec", "ComHandler", "SendEmail", "ShowMessage"}
_BOOL = {"true": True, "1": True, "false": False, "0": False}
_LOGONS = {"None", "Password", "S4U", "InteractiveToken", "Group", "ServiceAccount",
           "InteractiveTokenOrPassword"}
_GUID = re.compile(r"\{[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}\}", re.I)
_EXT = re.compile(r"\.(?:exe|com|dll|sys|scr|bat|cmd|vbs|ps1|msi|js|wsf)(?=\s|$)", re.I | re.ASCII)


class _Invalid(Exception):
    pass


def _parse(raw, check):
    # Decode explicitly so untrusted encoding names never select Python codecs.
    if raw.startswith(b"\xff\xfe") or raw[1:2] == b"\0":
        encoding = "utf-16-le"
    elif raw.startswith(b"\xfe\xff") or raw[:1] == b"\0":
        encoding = "utf-16-be"
    else:
        encoding = "utf-8"
    text = raw.decode(encoding).removeprefix("\ufeff")
    parser = expat.ParserCreate(namespace_separator="\x1f")
    builder = TreeBuilder()
    nodes = depth = 0
    namespace = None

    def declaration(version, declared, standalone):
        allowed = {"utf8"} if encoding == "utf-8" else {"utf16", encoding.replace("-", "")}
        if declared and declared.lower().replace("-", "") not in allowed:
            raise _Invalid("Unsupported or conflicting task XML encoding")

    def reject(*args):
        raise _Invalid("Task XML document types and entities are unsupported")

    def bind(prefix, uri):
        if len(prefix or "") > 128 or len(uri or "") > 256:
            raise _Invalid("Excessive task XML namespace")

    def start(name, attrs):
        nonlocal nodes, depth, namespace
        nodes += 1
        depth += 1
        if nodes % 64 == 0:
            check()
        if nodes > 4096 or depth > 40 or len(name) > 256 or len(attrs) > 32:
            raise _Invalid("Task XML structure exceeds parser limits")
        ns, _, tag = name.rpartition("\x1f")
        if depth == 1:
            if tag != "Task" or ns not in ("", _NS):
                raise _Invalid("Expected a Task Scheduler definition")
            namespace = ns
        # A lookalike from an extension namespace must not supply a task field.
        builder.start(tag if ns == namespace else "?", attrs)

    def end(name):
        nonlocal depth
        ns, _, tag = name.rpartition("\x1f")
        builder.end(tag if ns == namespace else "?")
        depth -= 1

    parser.XmlDeclHandler = declaration
    parser.StartDoctypeDeclHandler = parser.EntityDeclHandler = parser.ExternalEntityRefHandler = reject
    parser.StartNamespaceDeclHandler = bind
    parser.StartElementHandler = start
    parser.EndElementHandler = end
    parser.CharacterDataHandler = builder.data
    parser.Parse(text, True)
    return builder.close()


def _one(node, tag, warn):
    if node is None:
        return None
    children = node.findall(tag)
    if len(children) == 1:
        return children[0]
    if children:
        warn(f"Ambiguous task {tag} field omitted")
    return None


def _value(node, tag, warn):
    child = _one(node, tag, warn)
    if child is not None:
        # A URI is compared with the literal task path. Whitespace can
        # distinguish two registered names even when their labels look alike.
        value = child.text or ""
        if tag != "URI":
            value = value.strip()
        if not len(child) and 0 < len(value) <= 4096 and value.isprintable():
            return value
        warn(f"Invalid task {tag} field omitted")
    return None


def valid_path(value):
    return (isinstance(value, str) and 1 < len(value) <= 4096 and value.startswith("\\")
            and value.isprintable() and not re.search(r'[/":*?<>|]', value)
            and all(part.strip() not in ("", ".", "..") for part in value[1:].split("\\")))


def command(value):
    """Return one unexpanded Exec command path, removing only outer quotes."""
    # Command is a path field, so unquoted spaces are valid. Do not tokenize
    # command lines or recover anything from Arguments or WorkingDirectory.
    if not isinstance(value, str) or not 0 < len(value) <= 4096 or not value.isprintable():
        return None
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    suffix = _EXT.search(value)
    if not suffix or suffix.end() != len(value) or value.startswith(("-", "/", " ")):
        return None
    body = re.sub(r"^(?:\\\?\?\\|\\\\\?\\)?(?:[A-Za-z]:[\\/])?", "", value)
    if re.search(r'[":*?<>|;=]|\s[-/&]|&\s', body):
        return None
    return value


def _principal(root, context, details, warn):
    node = _one(_one(root, "Principals", warn), "Principal", warn)
    if node is None:
        return
    if context is not None and node.get("id") != context:
        warn("Task action context does not match the principal")
        return
    identifiers = [c.tag for c in node if c.tag in ("UserId", "GroupId")]
    if len(identifiers) > 1:
        warn("Ambiguous task principal omitted")
    elif identifiers:
        value = _value(node, identifiers[0], warn)
        if value and ACCOUNT.fullmatch(value):
            details["Principal"] = value
            details["Principal type"] = "User" if identifiers[0] == "UserId" else "Group"
        else:
            warn("Invalid task principal omitted")
    for key, field, allowed in (("Run level", "RunLevel", {"HighestAvailable", "LeastPrivilege"}),
                                ("Logon type", "LogonType", _LOGONS)):
        value = _value(node, field, warn)
        if value in allowed:
            details[key] = value
        elif value:
            warn(f"Unsupported task {field} omitted")


def read(stream, emit, warn, *, task_name, check=lambda: None):
    """Emit one undated configuration observation, identified by its on-disk location."""
    check()
    if not valid_path(task_name):
        warn("Invalid task file location")
        return
    raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        warn("Task XML exceeds 1 MiB")
        return
    try:
        root = _parse(raw, check)
    except _Invalid as exc:
        warn(str(exc))
        return
    except (expat.ExpatError, UnicodeError):
        warn("Could not decode task XML")
        return
    actions = _one(root, "Actions", warn)
    if actions is None or not 1 <= len(actions) <= 32:
        warn("Missing or unsupported task action list")
        return
    triggers = _one(root, "Triggers", warn)
    if triggers is not None and len(triggers) > 64:
        warn("Excessive task trigger list omitted")
        triggers = None
    details = {"Task name": task_name, "Actions": [], "Action count": len(actions),
               "Executables": [], "Triggers": []}
    version = root.get("version", "")
    if re.fullmatch(r"[0-9]{1,2}\.[0-9]{1,2}", version):
        details["Task version"] = version
    uri = _value(_one(root, "RegistrationInfo", warn), "URI", warn)
    if uri:
        path = "\\" + uri.replace("/", "\\").removeprefix("\\")
        if valid_path(path):
            details["Declared URI"] = uri
            if observables.windows_key(path) != observables.windows_key(task_name):
                details["URI mismatch"] = True
                warn("Declared task URI differs from the task file location")
        else:
            warn("Invalid task URI omitted")
    settings = _one(root, "Settings", warn)
    for tag in ("Enabled", "Hidden"):
        value = _value(settings, tag, warn)
        if value in _BOOL:
            details[tag] = _BOOL[value]
        elif value:
            warn(f"Invalid task {tag} flag omitted")
    _principal(root, actions.get("Context"), details, warn)
    for tag, nodes, allowed in (("Triggers", triggers, _TRIGGERS), ("Actions", actions, _ACTIONS)):
        if nodes is None:
            continue
        for position, node in enumerate(nodes, 1):
            check()
            details[tag].append(node.tag if node.tag in allowed else "Unknown")
            if tag == "Triggers":
                schedule = task_schedule.parse(node, position, details[tag][-1], warn)
                details.setdefault("Trigger schedules", []).append(schedule)
            if node.tag not in allowed:
                warn(f"Unsupported task element in {tag}")
            elif node.tag == "Exec":
                image = command(_value(node, "Command", warn))
                if image:
                    details["Executables"].append(image)
                    if len(actions) > 1:
                        details.setdefault("Executable action numbers", []).append(position)
                else:
                    warn("Missing or ambiguous task executable omitted")
            elif node.tag == "ComHandler":
                guid = _value(node, "ClassId", warn)
                if guid and _GUID.fullmatch(guid):
                    details.setdefault("COM class IDs", []).append(guid)
                    if len(actions) > 1:
                        details.setdefault("COM action numbers", []).append(position)
                else:
                    warn("Missing or invalid task COM class ID omitted")
    emit(task_name, "Scheduled task definition", "Task", details)
