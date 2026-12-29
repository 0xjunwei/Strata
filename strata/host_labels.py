"""Search recorded computer labels offline. Never resolve aliases, addresses or endpoints."""
from . import case, review

KINDS = (case.EVENTS, case.TRANSCRIPTS, case.unix_artifacts.AUTH, *case.configured_names.KINDS)
LIMITS = ("Matches compare complete host labels ignoring ASCII case and one final DNS dot. "
          "Fields over 256 KiB or with ambiguous metadata are skipped. "
          "Configuration can differ from a running system. Names can be reused, relayed or spoofed. "
          "Check the source and clock independently. Clear UTC bounds to include undated settings.")
MAX_METADATA = 256 * 1024
_PLACEHOLDERS = {"unknown", "localhost", "localhost6", "ip6-localhost", "none", "null", "unspecified"}


def label_key(value):
    # Keep suffixes intact. Reject numeric addresses, templates and display strings.
    if not isinstance(value, str) or not 1 <= len(value) <= 254 or not value.isascii():
        return None
    label = value.removesuffix(".").lower()
    if (not case.transcripts._machine(label) or label.partition(".")[0] in _PLACEHOLDERS
            or not any(c.isalpha() for c in label)):
        return None
    return label


def key(value):
    result = label_key(value)
    if not result:
        raise ValueError("Enter a complete ASCII host name with a letter. Omit placeholders, IP addresses and spaces.")
    return result


def match(kind, action, time, locator, path, data, needle):
    """Return the field role with its original spelling. Never search generic metadata."""
    if kind == case.EVENTS:
        role, value = "Event header · Computer", data.get("Computer")
    elif kind == case.TRANSCRIPTS and action in ("Transcript started", "Command time recorded", "Transcript ended"):
        role, value = "Transcript header · Machine", data.get("Machine")
        if not isinstance(value, str) or not case.transcripts._machine(value):
            return {}
    elif kind == case.unix_artifacts.AUTH and action in (
            "SSH authentication accepted", "SSH authentication failed", "PAM session opened", "PAM session closed",
            "Login session reported"):
        role, value = "Authentication log · Computer", data.get("Computer")
    elif kind in case.configured_names.KINDS:
        setting = case.configured_names.verified_role(kind, action, time, locator, path, data)
        if not setting or setting in ("Display name", "Host name template"):
            return {}
        role, value = "Configuration · " + setting, path
    else:
        return {}
    return {role: value} if label_key(value) == needle else {}


# Limit the payload before it reaches Python. Preserve the original byte count
# even for invalid UTF-8 and never coerce a blob in place of a text column.
METADATA_SQL = """CASE WHEN typeof(e.details)='text' AND length(CAST(e.details AS BLOB))<=?
                  THEN CAST(e.details AS BLOB) END"""


def metadata(raw):
    if isinstance(raw, bytes):
        try:
            return review.unique_metadata(raw.decode("utf-8"))
        except UnicodeDecodeError:
            return None


def rows(db):
    """Use the investigation row layout, reading only sources with a host role."""
    slots = ",".join("?" for _ in KINDS)
    return db.execute(f"""SELECT e.id,s.kind,e.name,e.path,e.action,e.time,e.locator,{METADATA_SQL},
                          NULL,NULL,s.path,s.sha256,e.entity
                          FROM sources s CROSS JOIN events e ON e.source_id=s.id
                          WHERE s.kind IN ({slots}) ORDER BY s.id,e.id""", (MAX_METADATA, *KINDS))


def matches(kind, action, time, locator, path, raw, needle):
    data = metadata(raw)
    return int(bool(data and match(kind, action, time, locator, path, data, needle)))
