"""Inert, printable investigation leads with direct evidence citations."""
from .report import _STYLE, _text, _fields


def _citation(record):
    yield "UTC", record["time"] or "Undated"
    yield "Activity", record["action"]
    yield "Target", record["path"] or record["name"]
    for key, label in (("computer", "Computer"), ("provider", "Provider"), ("channel", "Channel"),
                       ("event_id", "Event ID"), ("record", "EVTX EventRecordID"),
                       ("indexed_time", "Indexed time"), ("indexed_time_status", "Logged time status"),
                       ("detection_time_raw", "Defender Detection Time"),
                       ("system_time_raw", "Recorded SystemTime"), ("creation_filetime", "Creation FILETIME"),
                       ("creation_status", "Event creation status"), ("event_time_raw", "Recorded Sysmon UtcTime"),
                       ("event_time_status", "Sysmon clock status")):
        if record.get(key) is not None:
            yield label, record[key]
    yield from record.get("process_roles", {}).items()
    yield from record.get("logon_fields", {}).items()
    yield from record.get("service_fields", {}).items()
    yield from record.get("task_fields", {}).items()
    yield from record.get("rdp_fields", {}).items()
    yield from record.get("defender_fields", {}).items()
    yield from record.get("srum_fields", {}).items()
    if record.get("omitted_process_fields"):
        yield "Sysmon fields omitted", record["omitted_process_fields"]
    yield "Source", record["source"]
    yield "Locator", record["locator"]
    yield "Source SHA-256", record["sha256"]


def _entry(number, row):
    records = []
    for r in row["records"]:
        records.append('<div class="source"><b>Case row ' + _text(r["id"]) + ' · ' + _text(r["kind"]) +
                       '</b>' + _fields(_citation(r)) + '</div>')
    return f"""<article id="entry-{number}"><div class="label">{_text(row['group'])} · {_text(row['rule'])}</div>
<h3>{number}. {_text(row['title'])}</h3><p>{_text(row['summary'])}</p>
<p class="limit">{_text(row['limit'])}</p><details><summary>Evidence sample · {len(records)} records</summary>
{''.join(records)}</details></article>"""


def render(data):
    summary = "".join('<li>' + _text(group["name"]) + " · " +
                      ("Skipped" if group.get("skipped") else f'{group["shown"]:,} of {group["count"]:,} shown') +
                      '</li>' for group in data["groups"])
    warnings = "".join('<p>' + _text(item) + '</p>' for item in data["warnings"])
    telemetry = _fields([(f"{t['provider']} {t['code']} · {t['action']}",
                          f"{t['count']:,} rows · {t['undated']:,} undated · {t['first'] or '—'} to {t['last'] or '—'}")
                         for t in data["telemetry"]])
    entries = "".join(_entry(i, row) for i, row in enumerate(data["leads"], 1))
    title = _text(data["title"])
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Investigation leads · {title}</title>
<style>{_STYLE}
summary{{cursor:pointer;color:var(--link);font-weight:600;margin-bottom:12px}}
.source{{break-inside:avoid}} article{{break-inside:auto}}
@media print{{details::details-content{{display:block;content-visibility:visible}}}}
</style></head><body><main><header><strong>STRATA {_text(data['version'])}</strong><span>{_text(data['generated'])}</span></header>
<h1>Investigation leads</h1><h2>{title}</h2>
<p>These observations are prompts for review. Check source records before making a finding. A quiet or missing log cannot establish that an activity never occurred.</p>
<ul>{summary}</ul><aside>Indexed with STRATA {_text(data.get('indexed') or '· version unknown')}. The timeline uses logged UTC. Recorded clock fields retain their original spelling.
Source hashes identify the underlying artifacts. Repeated rows across different checks may describe the same activity.</aside>
{warnings}<details><summary>Event coverage by provider and ID</summary>
<p>Selected indexed records across this case. Zero rows may reflect retention, collection or parser limits.
Time ranges may contain gaps.</p>{telemetry}</details>
{entries}<footer>Local case review · Sensitive evidence</footer></main></body></html>"""
