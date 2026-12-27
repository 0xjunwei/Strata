"""Printable IOC sweep. Only generated ordinal numbers become fragment links."""
from .report import _STYLE, _text, citation_fields, source_hash_label


_CSS = """
main{max-width:1080px;padding:36px clamp(18px,4vw,56px)}
a{color:var(--link);text-underline-offset:.2em}
.metrics,.cases{display:flex;flex-wrap:wrap;gap:14px;margin:18px 0}
.metrics{padding:14px 0;border-block:1px solid var(--border)}
.metrics div{flex:1 1 130px;color:var(--slate);font-size:.9em}
.metrics strong{display:block;color:var(--navy);font-size:1.8em}
.cases section{min-width:0;flex:1 1 270px;padding:16px;background:var(--panel)}
.cases p,.cases ul,.cases h3{margin-bottom:0}
.cases ul{color:#78430d;margin-top:8px}
table{table-layout:fixed;font-size:.94em}
th,td{vertical-align:top;padding:10px 8px}
th:first-child{width:48%}
tbody th{font-weight:400}
td strong,td small,th bdi,.marker{display:block}
td strong{font-size:1.12em}
td small,.marker{color:var(--slate)}
.marker{font-size:.83em;margin-bottom:4px;font-weight:600}
article h2{margin:0 0 12px;font-size:1.22em}
article h3{font-size:1.05em;margin:18px 0 8px}
article h4{margin:12px 0 6px}
.sample{break-inside:avoid}
.sample h4{background:var(--panel);padding:9px 10px}
.sample dl div{padding:4px 0}
.span{font-size:.93em;margin-bottom:4px}
.count{font-variant-numeric:tabular-nums;color:var(--navy)}
code{font:.94em/1.45 ui-monospace,Consolas,monospace}
@media screen and (max-width:640px){
 main{margin:0;padding:18px 12px}
 table{font-size:.87em}th:first-child{width:40%}th,td{padding:8px 4px}
 .metrics div{flex-basis:40%}
}
@media print{
 main{padding:0;max-width:none}
 a{color:inherit;text-decoration:none}:target{outline:none}
 .metrics div,.cases section{flex:1}.cases section{padding:0}
 .sample h4{padding:4pt 0;border-bottom:1pt solid #7392ad}
 .sample dl div{padding:2pt 0}th,td{padding:5pt}
 .back{display:none}
}
"""


def _value(value):
    """Isolate bidirectional text and keep embedded line breaks visible in evidence."""
    safe = _text(value).replace("\n", r"\u000a").replace("\u2028", r"\u2028").replace("\u2029", r"\u2029")
    return f"<bdi>{safe}</bdi>"


def _case(number, case):
    warnings = "".join(f"<li>{_value(w)}</li>" for w in case["warnings"])
    return f"""<section><div class="label">Case {number}</div><h3>{_value(case['title'])}</h3>
<p>{case['total']:,} records indexed</p>{f'<ul>{warnings}</ul>' if warnings else ''}</section>"""


def _indicator(number, indicator):
    label = indicator.get("label")
    return (f'<span class="marker">{number:02d} · {_value(indicator["kind"])}'
            + (f" · {_value(label)}" if label else "")
            + f'</span><code>{_value(indicator["value"])}</code>')


def _summary(number, indicator, results):
    title = _indicator(number, indicator)
    if any(r["count"] for r in results):
        title = f'<a href="#indicator-{number}">{title}</a>'
    cells = []
    for row in results:
        undated = f"<small>{row['undated']:,} undated</small>" if row["undated"] else ""
        cells.append(f'<td><strong>{row["count"]:,}</strong>{undated}</td>')
    return f'<tr><th scope="row">{title}</th>{"".join(cells)}</tr>'


def _sample(number, sample):
    fields = [
        ("Observation", sample["action"]),
        ("Event time (UTC)", sample["time"] or "Undated"),
        ("Matched field", sample["field"]),
        ("Observed value", sample["observed"]),
        ("Name", sample["name"]),
    ]
    if sample["kind"] != "Cloud transfers":
        fields.append(("Path", sample["path"]))
    fields.append(("Case row ID", sample["id"]))
    if sample.get("record") is not None or sample["kind"] == "Windows events":
        fields.append(("EVTX EventRecordID", sample.get("record")))
    fields.extend([
        ("Source file", sample["source"]),
        (source_hash_label(sample["kind"]), sample["sha256"] or "Unavailable"),
        ("Record locator", sample["locator"]),
    ])
    fields.extend(citation_fields(sample))
    rows = "".join(f"<div><dt>{key}</dt><dd>{_value(value)}</dd></div>" for key, value in fields)
    return (f'<section class="sample"><h4>Sample {number} · {_value(sample["kind"])}</h4>'
            f"<dl>{rows}</dl></section>")


def _detail(number, case, row, limit):
    title = f'<h3>Case {number} · {_value(case["title"])}</h3>'
    if not row["count"]:
        return title + "<p>No matching records.</p>"
    sources = " · ".join(f"{_value(kind)} ({count:,})" for kind, count in row["by_source"].items())
    fields = " · ".join(f"{_value(k)} ({n:,})" for k, n in row.get("by_field", {}).items())
    roles = f'<p class="span">First matching field per record · {fields}</p>' if fields else ""
    if row.get("sample_limited"):
        roles += '<p class="span">Large examples reached the text limit. The count includes every match.</p>'
    samples = row["samples"][:limit]
    records = "".join(_sample(i, sample) for i, sample in enumerate(samples, 1))
    times = (f'First (UTC) {_value(row["first"])} · Last (UTC) {_value(row["last"])}'
             if row["first"] or row["last"] else "No dated matches")
    return f"""{title}<p class="span">{times} · {row['undated']:,} undated</p>
<p class="span">{sources}</p>{roles}<p class="count">Showing {len(samples):,} of {row['count']:,} matching records</p>
{records}"""


def render(result) -> str:
    """Present one completed sweep without opening case files or evidence paths."""
    indicators, cases, limit = result["indicators"], result["cases"], result["limit"]
    if not 1 <= len(cases) <= 2 or any(len(c["results"]) != len(indicators) for c in cases):
        raise ValueError("Expected one result per indicator in each of one or two cases.")
    if type(limit) is not int or limit < 0:
        raise ValueError("Invalid sample limit.")
    cards = "".join(_case(i, case) for i, case in enumerate(cases, 1))
    columns = "".join(f'<th scope="col">Case {i}<br>{_value(c["title"])}</th>' for i, c in enumerate(cases, 1))
    rows, details = [], []
    for number, indicator in enumerate(indicators, 1):
        results = [case["results"][number - 1] for case in cases]
        rows.append(_summary(number, indicator, results))
        if any(row["count"] for row in results):
            sections = "".join(_detail(i, case, row, limit)
                               for i, (case, row) in enumerate(zip(cases, results), 1))
            details.append(f'<article id="indicator-{number}"><h2>{_indicator(number, indicator)}</h2>'
                           f'{sections}<a class="back" href="#overview">Back to counts</a></article>')
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="format-detection" content="telephone=no,email=no,address=no">
<title>Indicator sweep · STRATA</title><style>{_STYLE}{_CSS}</style></head><body><main>
<header><strong>STRATA</strong><span class="label">IOC report · v{_value(result['version'])}</span></header>
<h1>Indicator sweep</h1><p>Generated (UTC) &nbsp; {_value(result['generated'])}</p>
<div class="metrics"><div><strong>{len(indicators):,}</strong>Indicators checked</div>
<div><strong>{len(details):,}</strong>With matches</div>
<div><strong>{len(indicators) - len(details):,}</strong>Without matches</div></div>
<div class="cases">{cards}</div>
<aside>A match alone does not establish compromise. A zero count cannot prove the indicator was absent.
Check collection scope, retention and parser warnings in each case.</aside>
<h2 id="overview">Matching records by case</h2>
<p>Each record counts once per indicator in its case, even if several fields match.
The same record may match multiple indicators. Counts cannot establish unique executions.</p>
<table><thead><tr><th scope="col">Indicator</th>{columns}</tr></thead><tbody>{''.join(rows)}</tbody></table>
<h2>Evidence samples</h2>
<p>Samples are limited to {limit:,} per indicator per case. Counts include all matching records.
First and last times refer to dated observations only. Check input hashes against the original evidence.
For recovered History rows, verify the locator in the reconstructed view.
Case row IDs are local to each database. EVTX record IDs are specific to a log.</p>
{''.join(details) or '<p>No matching records to display.</p>'}
<footer>Control characters and direction marks may appear as escaped code points. Handle this report as sensitive case material.</footer>
</main></body></html>"""
