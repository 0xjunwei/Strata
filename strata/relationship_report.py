"""Print an investigator's selected path with inert, source-level citations."""
from .report import _STYLE, _text, history_citation, source_hash_label, zone_citation


_CSS = """
body{background:#edf1f6;color:#1b3048}
main{border-color:#183855;max-width:990px}
header,footer{color:#244969;border-color:#c6d4e3}
header span,.guide,dt,footer{color:#475f77}
.stats{color:#155da2;font-weight:600}
.cases,.strip{display:flex;flex-wrap:wrap;gap:10px}
.cases{margin:18px 0 24px}
.case{flex:1 1 250px;min-width:0;padding:10px 14px;border:1px solid #c6d4e3;background:#f5f8fb}
.case strong{display:block;margin-bottom:4px;color:#155da2}
article,aside,.case{break-inside:avoid}
article{border-color:#234a72;padding:14px 0}
.strip{align-items:baseline;font-weight:600;color:#274f75;font-variant-numeric:tabular-nums}
.step{background:#183855;color:white;padding:2px 8px}
.time{margin-left:auto;font-size:.92em}
h2{font-size:1.18em;margin:12px 0 6px}
dl{margin:0}
dl div{padding:4px 0;border-color:#d7e1ec;grid-template-columns:minmax(0,23%) 1fr}
aside{background:#eef5fc;border-color:#286cac;padding:12px 16px;margin:0 0 18px 14px}
aside .strip{color:#154e89}
aside h3{font-size:1.06em;margin:8px 0 5px}
aside p{margin:8px 0 0;font-size:.94em}
.role{display:block}
@media screen and (max-width:620px){
 .time{flex-basis:100%}
 aside{margin-left:0;padding:10px}
}
@media print{
 body{background:white}
 main{max-width:none}
 article{padding:8pt 0}
 aside{padding:6pt 10pt;margin:0 0 10pt 8pt}
 .step{background:none;color:#183855;padding:0}
 .case,aside{background:none}
 .case{padding:6pt}
 dl div{padding:2pt 0}
}
"""


def _value(value):
    # Preserve visible boundaries around each evidence field, including in print.
    safe = _text(value).replace("\n", r"\u000a").replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    return f"<bdi>{safe}</bdi>"


def _field(label, value):
    return f"<div><dt>{label}</dt><dd>{_value(value)}</dd></div>"


def _case(record):
    return ("Case A", "Case B")[record["case"]]


def _step(number, record):
    fields = [("Name", record["name"])]
    if record["path"]:
        fields.append(("Path", record["path"]))
    if record.get("path_status"):
        fields.append(("Path status", record["path_status"]))
    if record["record"] is not None:
        fields.append(("EVTX EventRecordID", record["record"]))
    fields.extend([("Source", record["source"]), ("Record locator", record["locator"]),
                   (source_hash_label(record["kind"]), record["sha256"] or "Unavailable")])
    fields.extend(history_citation(record["kind"], record.get("history")).items())
    fields.extend(zone_citation(record["kind"], record.get("zone")).items())
    return f"""<article><div class="strip">
<span class="step">Step {number:02d}</span><span>{_case(record)}</span>
<span>Case row ID {_value(record['id'])}</span>
<span class="time">UTC · {_value(record['time'] or 'Undated')}</span></div>
<h2>{_value(record['kind'])} · {_value(record['action'])}</h2>
<dl>{''.join(_field(*pair) for pair in fields)}</dl></article>"""


def _roles(number, record, fields):
    values = "".join(f'<span class="role">{_value(field)}</span>' for field in fields)
    return f"<div><dt>Step {number:02d} · {_case(record)} fields</dt><dd>{values or 'Unspecified'}</dd></div>"


def _link(number, link, previous, following):
    scope = _field("Scope", link["scope"]) if link["scope"] else ""
    value = _field("Shared value", link["value"])
    if link.get("to_value", link["value"]) != link["value"]:
        value = (_field("From value", link["value"]) + _field("To value", link["to_value"]) +
                 _field("Normalized value", link["canonical"]))
    return f"""<aside><div class="strip">Link between steps {number:02d} and {number + 1:02d}</div>
<h3>{_value(link['label'])} · {_value(link['kind'])}</h3>
<dl>{value}{scope}
{_roles(number, previous, link['from_fields'])}
{_roles(number + 1, following, link['to_fields'])}</dl>
<p><strong>Interpretation</strong> · {_value(link['caution'])}</p></aside>"""


def render(result) -> str:
    """Render in selection order. Never guess a missing edge or a case assignment."""
    records, links, cases = result["records"], result["links"], result["cases"]
    if not 1 <= len(records) <= 24 or len(links) != len(records) - 1:
        raise ValueError("A path needs 1–24 records and one link per adjacent pair.")
    if len(cases) not in (1, 2) or any(type(r["case"]) is not int or not 0 <= r["case"] < len(cases)
                                      for r in records):
        raise ValueError("Each record must identify a case in the report.")
    legend = "".join(
        f'<div class="case"><strong>Case {letter}</strong>{_value(case["title"])}</div>'
        for letter, case in zip("AB", cases))
    path = []
    for index, record in enumerate(records):
        if index:
            path.append(_link(index, links[index - 1], records[index - 1], record))
        path.append(_step(index + 1, record))
    counts = (f"{len(records)} record{'s' if len(records) != 1 else ''} · "
              f"{len(links)} link{'s' if len(links) != 1 else ''}")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="format-detection" content="telephone=no,email=no,address=no,date=no,url=no">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>Investigation path · STRATA</title><style>{_STYLE}{_CSS}</style></head>
<body><main><header><strong>STRATA {_value(result['version'])}</strong>
<span>Generated (UTC) · {_value(result['generated'])}</span></header>
<h1>Investigation path</h1><p class="stats">{counts} · All times UTC</p>
<p class="guide">Steps follow the investigator’s selection order. Check the timestamps to establish chronology.
Shared fields alone cannot establish causation, transfer or identity.</p>
<div class="cases">{legend}</div>{''.join(path)}
<footer>Source SHA-256 identifies the original artifact. For recovered History rows, check the sidecar hash
and verify the locator in the reconstructed view.</footer>
</main></body></html>"""
