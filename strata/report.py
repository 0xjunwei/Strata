"""Print-ready findings for offline review. All case content is inert text."""
import json
import re
from collections import defaultdict
from html import escape


_LIMITS = {
    "BAM/DAM": "SID-associated activity can reflect process start or exit. A package identifier cannot establish a file path.",
    "Task definitions": "The task file describes configuration at collection. A separate event is needed to establish a start.",
    "Registry TaskCache": "Name and ID mappings can differ. Verify the hive view and logs before interpreting missing keys.",
    "Amcache": "Inventory supports recorded file presence. The key time cannot date a launch. Large-file hashes may cover only a prefix.",
    "SRUM network usage": "Intervals aggregate traffic. They cannot identify the files or prove receipt. ESE logs were not replayed.",
    "UserAssist": "Explorer activity in a profile. Check for corroborating process creation records.",
    "Prefetch": "Limited execution slots. A referenced path requires corroboration. A Prefetch hash is not a file digest.",
    "PCA launches": "Compatibility assistant path and time. Corroborate user context independently.",
    "Memory observations": "Selected Volatility CSV fields. Check capture times, process context and PID reuse.",
    "Windows events": "Selected Windows logs and event IDs only. Corroborate the host, session, account and logon type before attributing an action.",
    "USN Journal": "A record can combine several reasons. A close flag alone cannot establish user activity.",
    "MFT": "A file record is a snapshot. Its timestamps cannot establish when a deletion occurred.",
    "Recycle Bin": "The recorded time refers to movement into the bin. Permanent deletion may occur later.",
    "Firewall records": "Confirm wall time and the recorded offset. Multiple copies of a row may survive in memory. Corroborate endpoints and PID independently.",
    "PowerShell transcripts": "A recorded header or time marker cannot prove who ran a command. Check the original wall time and any supplied offset or zone. Command bodies and output are omitted.",
    "Cloud transfers": "A client completion entry describes the recorded transfer. Confirm the date basis, file contents and recipient independently.",
    "Shortcuts": "Times belong to the recorded target. A tracker match alone cannot prove movement or execution.",
    "Jump Lists": "A DestList time dates an entry modification. Confirm any use of the target with independent evidence.",
    "RecentDocs": "The Registry key shares its last-write time across entries. Individual references are undated.",
    "Browser visits": "History can include redirects, imported or synced visits. A URL or page title alone "
                      "cannot establish a local connection, user intent or download.",
    "Browser downloads": "The event time records the download start. Check the recorded state and corroborate "
                         "completion, file contents and later use separately.",
    "Zone.Identifier": "This stream contains editable, undated metadata. Its SHA-256 covers the stream alone. "
                       "Verify the file contents, transfer and any subsequent execution separately.",
}


def source_hash_label(kind):
    return "Zone.Identifier stream SHA-256" if kind == "Zone.Identifier" else "Source SHA-256"


def zone_citation(kind, details):
    """Keep the stream and MFT provenance without carrying URLs into compact reports."""
    if kind != "Zone.Identifier" or not isinstance(details, dict):
        return {}
    citation = {"Hash scope": "Zone.Identifier stream"}
    value = details.get("ZoneId")
    if type(value) is int and 0 <= value < 2**32:
        citation["ZoneId"] = value
    zone = details.get("Zone")
    if isinstance(zone, str) and 0 < len(zone) <= 80:
        citation["Zone"] = zone
    storage = details.get("Stream storage")
    if storage in ("Resident", "Nonresident", "Export"):
        citation["Stream storage"] = storage
    if storage in ("Resident", "Nonresident"):
        for field in ("NTFS reference", "Target path", "MFT source"):
            value = details.get(field)
            if isinstance(value, str) and value:
                citation[field] = value if len(value) <= 768 else value[:767] + "…"
        for field in ("MFT SHA-256", "Attribute list SHA-256"):
            digest = details.get(field)
            if isinstance(digest, str) and re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                citation[field] = digest
        if "Attribute list SHA-256" in citation:
            from .paths import _valid
            for field in ("Attribute list base", "Stream FILE reference"):
                if _valid(details.get(field)):
                    citation[field] = details[field]
            for field in ("Attribute list instance", "Attribute list entries", "Attribute list offset",
                          "Attribute list bytes", "Attribute list entry offset", "Stream attribute instance"):
                value = details.get(field)
                if type(value) is int and 0 <= value <= 256 * 1024:
                    citation[field] = value
            if details.get("Attribute list storage") in ("Resident", "Nonresident"):
                citation["Attribute list storage"] = details["Attribute list storage"]
    return citation


def history_citation(kind, details):
    """Project only the reconstruction fields into bounded samples and path exports."""
    if kind not in ("Browser downloads", "Browser visits") or not isinstance(details, dict):
        return {}
    view = details.get("History view")
    if view not in ("Committed WAL", "Rollback candidate"):
        return {}
    citation = {"History view": view}
    comparison = details.get("History comparison")
    if comparison in ("View only", "Changed from main", "Same as main"):
        citation["History comparison"] = comparison
    sidecar = details.get("History sidecar")
    if isinstance(sidecar, str) and sidecar.casefold() in ("history-wal", "history-journal"):
        citation["History sidecar"] = sidecar
    frame = details.get("WAL commit frame")
    if view == "Committed WAL" and type(frame) is int and 0 < frame < 2**32:
        citation["WAL commit frame"] = frame
    for key in ("History sidecar SHA-256", "History view SHA-256"):
        value = details.get(key)
        if isinstance(value, str) and re.fullmatch(r"[a-fA-F0-9]{64}", value):
            citation[key] = value
    caution = details.get("History caution")
    if isinstance(caution, str) and caution:
        citation["History caution"] = caution if len(caution) <= 512 else caution[:511] + "…"
    return citation


# Prevent invisible direction changes in names and metadata from disguising extensions.
_UNSAFE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069\ud800-\udfff]")


def _text(value):
    if value is None:
        return "—"
    if isinstance(value, (dict, list)):
        value = json.dumps(value, ensure_ascii=False)
    return escape(_UNSAFE.sub(lambda m: f"\\u{ord(m[0]):04x}", str(value)))


def _fields(pairs):
    return "<dl>" + "".join(
        f"<div><dt>{_text(key)}</dt><dd><bdi>{_text(value)}</bdi></dd></div>" for key, value in pairs
    ) + "</dl>"


def _finding(number, entry):
    record = entry["record"]
    facts = [
        ("Observation", record["action"]),
        ("Event time (UTC)", record["time"] or "Undated"),
        ("Recorded path or name", record["path"]),
        ("Grouping key", record["entity"]),
    ]
    if record.get("path_status") or record.get("historical_path"):
        facts.extend([
            ("Volume path", record.get("historical_path")),
            ("Path status", record.get("path_status")),
            ("Path evidence", record.get("path_explanation")),
        ])
    facts.extend([
        ("Case record ID", record["id"]),
        ("Source", record["source"]),
        ("Record locator", record["locator"]),
        (source_hash_label(record["kind"]), record["sha256"]),
    ])
    details = record.get("details")
    citation = history_citation(record["kind"], details)
    if citation:
        facts.extend(citation.items())
        details = {k: v for k, v in details.items() if k not in citation or v != citation[k]}
    metadata = "<h4>Parser details</h4>" + _fields(details.items()) if details else ""
    limit = _LIMITS.get(record["kind"])
    if citation:
        limit += " Check the main file and sidecar hashes. Verify the locator in the reconstructed History view."
    caution = f'<p class="limit">{_text(limit)}</p>' if limit else ""
    return f"""<article>
<div class="label">Finding {number:02d} &nbsp; / &nbsp; {_text(record['kind'])}</div>
<h3><bdi>{_text(record['name'])}</bdi></h3>
<aside><h4>Investigator note</h4>
<p class="note">{_text(entry['note'] or 'No note recorded.')}</p>
<small>Saved (UTC) &nbsp; {_text(entry['saved_utc'])}</small></aside>
<h4>Evidence record</h4>{_fields(facts)}{caution}{metadata}</article>"""


def _image(image):
    if not image:
        return ""
    fields = [("Image format", image.get("format")), ("Logical disk bytes", image.get("disk_size")),
              ("Partition scheme", image.get("scheme")), ("NTFS volume", image.get("volume")),
              ("Serial number", image.get("serial")), ("Byte offset", image.get("offset")),
              ("Volume bytes", image.get("size"))]
    if member := image.get("member"):
        fields.extend([("ZIP disk member", member.get("name")), ("Member CRC-32", member.get("crc32")),
                       ("Member SHA-256", member.get("sha256"))])
    parts = [_fields([("Image component", part["name"]), ("Bytes", part["bytes"]), ("SHA-256", part["sha256"])])
             for part in image.get("parts", [])]
    warnings = "".join(f'<p class="warning">{_text(w)}</p>' for w in image.get("warnings", []))
    return "<h2>Disk image</h2>" + _fields(fields) + warnings + "".join(parts)


def _coverage(case):
    groups = defaultdict(list, {kind: [] for kind in case["kinds"]})
    for source in case["sources"]:
        groups[source["kind"]].append(source)
    rows, warnings = [], []
    for kind, inputs in groups.items():
        records = sum(s["n"] for s in inputs)
        issues = sum(s["issues"] for s in inputs)
        first = min((s["first"] for s in inputs if s.get("first")), default=None)
        last = max((s["last"] for s in inputs if s.get("last")), default=None)
        if first and last:
            bounds = _text(first) if first == last else f"{_text(first)} – {_text(last)}"
        else:
            bounds = "Undated" if records else "No records" if inputs else "No input"
        rows.append(f'<tr><th scope="row">{_text(kind)}<small>{bounds}</small></th><td>{len(inputs):,}</td>'
                    f'<td>{records:,}</td><td>{issues:,}</td></tr>')
        for source in inputs:
            if not source["issues"]:
                continue
            messages = source.get("warnings") or []
            if isinstance(messages, str):
                try:
                    messages = json.loads(messages)
                except ValueError:
                    messages = [messages]
            if not isinstance(messages, list):
                messages = [messages]
            items = "".join(f"<li>{_text(w)}</li>" for w in messages)
            if source["issues"] > len(messages):
                items += f'<li>{source["issues"] - len(messages):,} additional issues without saved messages</li>'
            warnings.append(f'<div class="warning"><b>{_text(kind)}</b> · <bdi>{_text(source["path"])}</bdi>'
                            f'<ul>{items}</ul></div>')
    return f"""<h2>Evidence coverage</h2>
<p>Counts and observed event times cover the whole case. Missing inputs, retention limits and parser issues can leave gaps.
An empty result cannot establish absence of activity.</p>
<table><thead><tr><th scope="col">Artifact family</th><th scope="col">Inputs</th>
<th scope="col">Records</th><th scope="col">Issues</th></tr></thead><tbody>{''.join(rows)}</tbody></table>
{('<h3>Source warnings</h3>' + ''.join(warnings)) if warnings else ''}"""


_STYLE = """
*{box-sizing:border-box}
body{margin:0;background:#f1f5f3;color:#192c28;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",sans-serif}
main{max-width:930px;margin:32px auto;background:white;padding:40px 5%;border-top:5px solid #14634e;overflow-wrap:anywhere}
header,footer{display:flex;align-items:baseline;justify-content:space-between;gap:10px;flex-wrap:wrap}
header{color:#14634e;border-bottom:1px solid #bdcec6;padding-bottom:16px}
header strong{font-size:22px;letter-spacing:-.04em}
h1,h2,h3,h4,p,dl,ul{margin:0 0 .7em}
h1,h2,h3,h4,.label{break-after:avoid;line-height:1.25}
h1{font-size:2.1em;margin:24px 0 .3em;letter-spacing:-.025em}
h2{font-size:1.45em;margin:32px 0 14px}
h3{font-size:1.25em;margin-top:8px}
h4,.label{font-weight:700;text-transform:uppercase;letter-spacing:.095em;font-size:.78em;color:#17634e}
article{border-top:2px solid #377260;padding:20px 0}
aside,.warning{border-left:3px solid #218466;background:#f0f7f4;padding:14px 18px;margin:14px 0 20px}
.note,bdi{white-space:pre-wrap}
small,dt,.limit,footer{color:#4c615b;font-size:.9em}
dl{margin-bottom:16px}
dl div{display:grid;grid-template-columns:minmax(0,27%) 1fr;gap:16px;padding:6px 0;border-bottom:1px solid #dce5e0}
dd{margin:0;min-width:0;font:.9em/1.5 ui-monospace,Consolas,monospace}
.limit{margin:0 0 20px}
.warning,.demo{color:#78430d;border-color:#bb781e;background:#fff7e7}
.demo{text-align:center;padding:7px;border:1px solid;font-size:.88em;text-transform:uppercase;letter-spacing:.13em;font-weight:bold}
ul{padding-left:18px;margin:6px 0 0}
table{border-collapse:collapse;width:100%;margin:16px 0 22px;font-variant-numeric:tabular-nums}
td,th{text-align:right;padding:7px 5px;border-bottom:1px solid #dce5e0}
th:first-child{text-align:left}
th small{display:block;font-weight:400;font-variant-numeric:tabular-nums}
thead th{color:#49625a;font-weight:500;border-bottom:1px solid #87a39a}
footer{padding-top:16px;border-top:1px solid #bdcec6;margin-top:28px}
@media screen and (max-width:620px){
 main{margin:0;padding:22px 16px}body{font-size:14px}dl div{display:block}dt{margin-bottom:3px}
 th,td{font-size:.9em;padding:5px 2px}
}
@page{margin:16mm}
@media print{
 body{font-size:10pt;background:white}main{padding:0;margin:0;max-width:none}
 dl div,aside,tr,.warning{break-inside:avoid}
 header,h1,h2,h3,h4,.label{break-after:avoid-page}
 .demo:last-child{position:fixed;bottom:-11mm;left:0;right:0;margin:0;padding:0;border:0;font-size:8pt}
 article{padding:12pt 0}dl div{padding:3pt 0}
 p{widows:3;orphans:3}
}
"""


def render(report):
    """Render the same selected findings and case context as the JSON export."""
    case = report["case"]
    title = _text(case["title"])
    count = len(report["findings"])
    label = "finding" if count == 1 else "findings"
    demo = '<p class="demo">Demo case · Synthetic evidence</p>' if case.get("demo") else ""
    provenance = _fields([("Exported (UTC)", report["exported_utc"]),
                          ("Case database SHA-256", report["case_sha256"])])
    entries = "".join(_finding(i, item) for i, item in enumerate(report["findings"], 1))
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="format-detection" content="telephone=no,email=no,address=no">
<title>{title} · STRATA findings</title><style>{_STYLE}</style></head><body><main>
{demo}<header><strong>STRATA</strong><span class="label">Findings report · v{_text(report['strata'])}</span></header>
<h1><bdi>{title}</bdi></h1>
<p>{count:,} selected {label} · Event times in UTC</p>{provenance}
<p class="limit">The database digest identifies the case file. Investigator notes are separate.
Confirm significant findings against the original artifacts. A shared path or name alone cannot establish file identity.</p>
<h2>Selected records</h2>{entries or '<p>No findings selected.</p>'}
{_image(case.get('image'))}{_coverage(case)}
<footer>Source hashes identify the acquired artifacts. Control and direction marks may appear as escaped code points.
Handle this report as sensitive case material.</footer>{demo}
</main></body></html>""".encode("utf-8")
