"""Validate local indicator lists and canonicalize keys for exact comparisons.

One indicator per line, mixed plain and type,value rows, or a Type,Observable
CSV. Bare account names use an explicit account row. Valid SIDs are recognized
as accounts. No network requests, filesystem access, wildcard or suffix searches.
"""
import csv
import io
import ipaddress
import re


MAX_INDICATORS = 128
MAX_BYTES = 128 * 1024
KINDS = ("ip", "tcp", "sha256", "filename", "account", "task", "service", "path", "domain", "registry")
ALIASES = {"network": "ip", "sha-256": "sha256", "script name": "filename", "file name": "filename",
           "registry key": "registry"}
HASH = re.compile("[a-fA-F0-9]{64}")
DRIVE = re.compile(r"^[a-zA-Z]:[\\/]")
VARIABLE = re.compile(r"^%[a-zA-Z_][a-zA-Z_0-9() -]{0,127}%[\\/]")
NT_DRIVE = re.compile(r"^(?:\\\?\?\\|\\\\\?\\)[a-zA-Z]:\\")
HIVES = {"hkey_local_machine": "hklm", "hkey_current_user": "hkcu", "hklm": "hklm", "hkcu": "hkcu",
         "amcache": "amcache", "amcache.hve": "amcache"}
_SID = re.compile(r"S-1-([0-9]{1,15})((?:-[0-9]{1,10}){1,15})", re.I)
CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
INVALID_NAME = frozenset('<>:"/\\|?*')


def _kind(name):
    if isinstance(name, str):
        token = name.strip().casefold()
        token = ALIASES.get(token, token)
        if token in KINDS:
            return token
    display = f" {name!r}" if isinstance(name, str) and re.fullmatch("[a-zA-Z0-9 _-]{1,32}", name) else ""
    raise ValueError(f"Unsupported indicator type{display}. Choose " + ", ".join(KINDS) + ".")


def _ip(value):
    if "%" not in value and len(value) <= 45:
        try:
            addr = ipaddress.ip_address(value)
            return str(getattr(addr, "ipv4_mapped", None) or addr)
        except ValueError:
            pass
    raise ValueError("Expected one IPv4 or IPv6 address without a subnet or zone.")


def _tcp(value):
    host, _, port = value.rpartition(":")
    if not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("Enter a numeric TCP port from 1 to 65535.")
    if host.startswith("[") and host.endswith("]") and ":" in host:
        host = host[1:-1]
    elif ":" in host:
        raise ValueError("Use brackets around IPv6 in a TCP endpoint, for example [2001:db8::1]:443.")
    host = _ip(host)
    return f"[{host}]:{int(port)}" if ":" in host else f"{host}:{int(port)}"


def _domain(value):
    name = value.removesuffix(".")
    if 0 < len(name) <= 253:
        try:
            name = name.encode("idna").decode("ascii").lower()
        except UnicodeError:
            raise ValueError("Invalid internationalized DNS name.") from None
        labels = name.split(".")
        if len(name) <= 253 and not labels[-1].isdigit() and all(
            re.fullmatch("[a-z0-9-]{1,63}", label) and label[0] != "-" and label[-1] != "-"
            for label in labels
        ):
            return name
    raise ValueError("Expected a DNS name or hostname without a URL, IP address, port or wildcard.")


def windows_key(value):
    """Compare Windows identifiers without expanding a character into several.

    This is a conservative comparison, not a volume's specific upcase table.
    Keep ASCII distinct from non-ASCII lookalikes. A key still casefolds to
    the original SQLite search key so older indexes can narrow candidates.
    """
    if value.isascii():
        return value.lower()
    result = []
    for char in value:
        folded = char.casefold()
        if len(folded) > 1:
            folded = char.lower()
        if len(folded) != 1 or folded.isascii() != char.isascii():
            folded = char
        result.append(folded)
    return "".join(result)


def account_components(user, domain, host):
    """Retain spelling and reject inconsistent inline and separate domains."""
    if not isinstance(user, str) or not isinstance(domain, str):
        return None
    if user != user.strip() or domain != domain.strip():
        return None
    if any(len(v) > 512 or not v.isprintable() for v in (user, domain)):
        return None
    if domain == "-":
        domain = ""
    inline = ""
    if "\\" in user:
        inline, user = user.split("\\", 1)
        if not inline:
            return None
    elif "@" in user:
        user, inline = user.rsplit("@", 1)
        if not inline:
            return None
    if (not user or windows_key(user) in {"-", "n/a", "unknown", "anonymous logon"}
            or any("\\" in part or "@" in part for part in (user, inline, domain))):
        return None

    def qualifier(value):
        if value and windows_key(value) == windows_key(host.partition(".")[2]):
            return value.partition(".")[0]
        return value

    if inline and domain and windows_key(qualifier(inline)) != windows_key(qualifier(domain)):
        return None
    return user, qualifier(inline or domain)


def _name(value):
    if not value.strip() or value.strip() in (".", "..") or len(value) > 255:
        raise ValueError("Expected a Windows name of 1–255 characters. Dot and parent components are invalid.")
    if INVALID_NAME.intersection(value):
        raise ValueError("Use a single Windows name without path separators, reserved characters or wildcards.")
    return windows_key(value)


def windows_component(value, limit):
    """A complete Windows name that can be compared without trimming."""
    return (isinstance(value, str) and 0 < len(value) <= limit and value.isprintable()
            and value.strip() == value and not value.endswith(".") and "\ufffd" not in value
            and not INVALID_NAME.intersection(value))


def link_machine(value, limit):
    """Reject ambiguous machine labels, including UNC syntax and email addresses."""
    if not windows_component(value, limit):
        return False
    if value.replace(".", "").isdigit():
        try:
            ipaddress.IPv4Address(value)
        except ValueError:
            return False
    return all(c.isalnum() or c in "-_." for c in value) and all(
        part and not part.startswith("-") and not part.endswith("-") for part in value.split("."))


def link_share(value):
    """Compare only a recorded UNC share, without a child path or a mapped drive."""
    if not isinstance(value, str) or not value.startswith("\\\\") or len(value) > 512:
        return None
    parts = value[2:].removesuffix("\\").split("\\")
    if len(parts) != 2:
        return None
    server, share = parts
    if link_machine(server, 253) and windows_component(share, 255):
        return windows_key(server), windows_key(share)


def sid(value):
    """Return a canonical principal SID, excluding the null SID and invalid widths."""
    match = _SID.fullmatch(value) if isinstance(value, str) else None
    if not match or int(match[1]) >= 1 << 48:
        return ""
    parts = [int(part) for part in match[2][1:].split("-")]
    if max(parts) >= 1 << 32:
        return ""
    canonical = "s-1-" + str(int(match[1])) + "-" + "-".join(map(str, parts))
    return "" if canonical == "s-1-0-0" else canonical


def _account(value):
    if "\\" in value:
        domain, user = value.split("\\", 1)
        if "@" in value:
            raise ValueError(r"Use DOMAIN\user, user@example.org or an unqualified account.")
        return ("." if domain == "." else _name(domain)) + "\\" + _name(user)
    if "@" in value:
        user, domain = value.split("@", 1)
        return _name(user) + "@" + _domain(domain)
    return sid(value) or _name(value)


def _path(value, task=False):
    path = value.replace("/", "\\")
    if task:
        if path.startswith("\\\\"):
            raise ValueError("Use a task name or a path under the Task Scheduler root.")
        path = "\\" + path.lstrip("\\")
    if not task and (root := NT_DRIVE.match(path) or VARIABLE.match(path)):
        # Preserve the namespace or variable literally. Never resolve a case
        # path using the examiner's environment.
        prefix = root[0].casefold()
    elif DRIVE.match(path):
        prefix = path[:3].casefold()
    elif path.startswith("\\\\"):
        prefix = "\\\\"
    elif path.startswith("\\"):
        prefix = "\\"
    else:
        raise ValueError(r"Use an absolute Windows path such as C:\folder\file, \folder\file or \\host\share\file.")
    parts = [_name(part) for part in path[len(prefix):].split("\\") if part]
    if prefix == "\\\\" and (len(parts) < 2 or path.startswith("\\\\\\")):
        raise ValueError(r"UNC paths must start with \\host\share.")
    if not parts:
        raise ValueError("Include a folder, file or task name.")
    return prefix + "\\".join(parts)


def _registry(value):
    parts = value.split("\\")
    root = HIVES.get(windows_key(parts[0]))
    if (len(parts) < 2 or not root or
            any(not p or p != p.strip() or p in (".", "..") or "/" in p or len(p) > 255 for p in parts[1:])):
        raise ValueError("Use backslashes and an exact registry key rooted at HKLM, HKCU or Amcache.")
    return "\\".join([root, *(windows_key(part) for part in parts[1:])])


def _value(value):
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Enter a nonempty indicator value.")
    if (len(value) > 32767 or CONTROL.search(value) or "*" in value or
            ("?" in value and "?" in NT_DRIVE.sub("", value, count=1))):
        raise ValueError("Remove wildcards or control characters and keep the value under 32,768 characters.")
    return value.strip()


def key(kind, value):
    """Return the matching key for a single typed string, or raise ValueError."""
    kind = _kind(kind)
    literal = value
    value = _value(value)
    # parse() trims examiner input. Removing whitespace from a recorded
    # identifier could create a match between different names.
    if kind in ("filename", "path", "task", "service", "account") and literal != value:
        raise ValueError("Cannot compare a name or path by trimming recorded whitespace.")
    if kind == "ip":
        return _ip(value)
    if kind == "tcp":
        return _tcp(value)
    if kind == "sha256":
        if not HASH.fullmatch(value):
            raise ValueError("SHA-256 requires exactly 64 hexadecimal digits.")
        return value.lower()
    if kind == "domain":
        return _domain(value)
    if kind == "account":
        return _account(value)
    if kind == "registry":
        return _registry(value)
    if kind in ("path", "task"):
        return _path(value, task=kind == "task")
    return _name(value)


def _infer(value):
    if DRIVE.match(value) or VARIABLE.match(value) or value.startswith(("\\", "/")):
        return "path"
    # Keep a single DOMAIN\user separator unambiguous for account lookups.
    if value.count("\\") >= 2 and value.partition("\\")[0].casefold() in HIVES:
        return "registry"
    if (value.startswith("[") and ":" in value) or value.count(":") == 1:
        return "tcp"
    if ":" in value or re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}", value):
        return "ip"
    if HASH.fullmatch(value):
        return "sha256"
    if "\\" in value or "@" in value or sid(value):
        return "account"
    return "filename"


def parse(text):
    """Validate all rows, retaining first spelling and first nonempty label per key.

    The input limit counts UTF-8 bytes, including any BOM. A CSV header and
    blank lines do not count towards the 128-row limit. Duplicates do.
    """
    if not isinstance(text, str):
        raise ValueError("Paste indicators or UTF-8 CSV text.")
    try:
        too_large = len(text) > MAX_BYTES or len(text.encode("utf-8")) > MAX_BYTES
    except UnicodeEncodeError as error:
        line = 1 + text[:error.start].replace("\r\n", "\n").replace("\r", "\n").count("\n")
        raise ValueError(f"Line {line} — Invalid Unicode. Supply UTF-8 text.") from None
    if too_large:
        raise ValueError("Indicator input exceeds 128 KiB.")
    text = text.removeprefix("\ufeff")
    source = io.StringIO(text, newline="")
    reader = csv.reader(source, skipinitialspace=True, strict=True)
    header = None
    rows = 0
    found = {}
    while True:
        line = reader.line_num + 1
        start = source.tell()
        try:
            row = next(reader)
            if not text[start:source.tell()].strip():
                continue
            if any("\0" in cell for cell in row):
                raise ValueError("Unexpected NUL character. Save the list as UTF-8.")
            if not rows and header is None and [s.strip().casefold() for s in row[:2]] == ["type", "observable"]:
                header = [s.strip().casefold() for s in row]
                if any(header.count(name) > 1 for name in ("type", "observable", "assessment", "label")):
                    raise ValueError("Duplicate CSV column. Each indicator field must appear once.")
                continue
            rows += 1
            if rows > MAX_INDICATORS:
                raise ValueError("Supply up to 128 indicator rows.")
            label = ""
            if header is not None:
                if len(row) != len(header):
                    raise ValueError(f"Expected {len(header)} CSV columns to match the header.")
                fields = dict(zip(header, row))
                label = fields.get("assessment", "").strip() or fields.get("label", "")
                label = " ".join(label.split())[:180]
            if len(row) == 1:
                value = _value(row[0])
                kind = _infer(value)
            elif len(row) == 2 or header is not None:
                kind = _kind(row[0])
                value = _value(row[1])
            else:
                raise ValueError("Use type,value or a Type,Observable CSV header. Quote values containing commas.")
            canonical = key(kind, value)
            entry = found.setdefault((kind, canonical),
                                     {"kind": kind, "value": value, "key": canonical, "label": label})
            if not entry["label"]:
                entry["label"] = label
        except StopIteration:
            break
        except (ValueError, csv.Error) as exc:
            raise ValueError(f"Line {line} — {exc}") from None
    if not found:
        raise ValueError("Enter at least one indicator.")
    return list(found.values())
