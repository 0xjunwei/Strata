"""Offline, printable review of the records returned by connections.compare."""
from .report import _STYLE, _fields, _text


_CSS = """
main{max-width:1080px;padding:36px clamp(18px,4vw,56px)}
a{color:var(--link);text-underline-offset:.19em}
nav,.metrics,.cases,.route{display:flex;gap:12px;flex-wrap:wrap}
nav{gap:20px;margin-top:22px;font-size:.9em}
.metrics{padding:16px 0;border-block:1px solid var(--border)}
.metrics div{flex:1 1 150px;color:var(--slate);font-size:.9em}
.metrics b{display:block;color:var(--navy);font-size:1.9em;font-weight:625}
.cases section,.route div{flex:1 1 260px;min-width:0}
.cases{margin:16px 0}.cases section{background:var(--panel);padding:15px}
.cases p{margin:0}.route{margin:12px 0}.route div{border-left:2px solid var(--border);padding-left:12px}
.route span,small,.item strong,.item a{display:block}
td,th{text-align:left;vertical-align:top;font-size:.9em}
table{table-layout:fixed}
.index th:first-child{width:16%}.index th:last-child{width:17%}
.records th:first-child{width:43%}
.records td,.records th{padding-block:10px}
.item{font-weight:400}
.item a{font-size:.9em;margin-top:4px}
code{font:.94em/1.45 ui-monospace,Consolas,monospace}
.delta{font-variant-numeric:tabular-nums;white-space:nowrap;font-weight:600}
.candidate{margin-top:16px;padding:8px 10px;background:var(--panel);color:var(--navy);font-weight:600}
.conflict{margin-top:12px;padding-top:10px;border-top:1px solid #ccd6e1;break-inside:avoid}
.property{margin-bottom:3px}.property span{color:var(--slate);margin-right:8px}
.source{border-top:1px solid var(--border);padding:10px 0;break-inside:avoid}
.source code{display:block;margin-top:4px}
.basis{margin:14px 0 20px;font-size:.94em}
.records,.index{margin:8px 0 18px}
@media screen and (max-width:700px){
 main{margin:0;padding:18px 14px}.metrics div{flex-basis:42%}
 .records thead,.index thead{display:none}
 tr{display:block;margin:14px 0;padding:10px 0;border-top:1px solid var(--border)}
 .records td,.records th,.index td,.index th,.index th:first-child{display:block;width:auto;border:0;padding:2px 0}
}
@media print{
 main{padding:0;max-width:none}nav{display:none}
 a{color:inherit;text-decoration:none}:target{outline:none}
 article{break-before:page;border-top:1pt solid var(--navy)}
 .metrics div{flex:1}.cases section,.route div{flex:1}
 .cases section{padding:0}.records td,.records th{padding-block:4pt}
 .records{margin-bottom:12pt}.basis{margin:8pt 0}
}
"""


def _delta(pair):
    # Keep a fourth decimal place when the source times differ by a partial microsecond.
    value = pair["delta_ms"]
    places = 3 if round(value, 3) == value else 4
    return f'<span class="delta">{value:+.{places}f} ms</span>'


def _case(side, summary):
    counts = " · ".join(f"{_text(code)} × {_text(count)}" for code, count in summary["counts"].items())
    digest = summary.get("case_sha256")
    checksum = f'<small>Case SHA-256</small><code>{_text(digest)}</code>' if digest else ""
    return f"""<section><div class="label">{side.title()} case</div>
<h3><bdi>{_text(summary['title'])}</bdi></h3>{checksum}
<small>Selected event ID × count</small><p>{counts}</p>
<small>Invalid rows skipped &nbsp; {_text(summary['invalid'])}</small></section>"""


def _index(matches):
    if not matches:
        return '<p class="warning">No mutually unique pair met the criteria in this direction.</p>'
    rows = []
    for number, pair in enumerate(matches, 1):
        support = pair.get("account_context")
        context = f"<small>1149 · {_text(support)}</small>" if support else ""
        rows.append(f"""<tr><th scope="row"><a href="#pair-{number}">{number:02d} · {_text(pair['protocol'])}</a></th>
<td><bdi>{_text(pair['client_host'])}</bdi><small>{_text(pair['client_time'])}</small></td>
<td><bdi>{_text(pair['server_host'])}</bdi><small>{_text(pair['server_time'])}</small></td>
<td><bdi>{_text(pair['account'])}</bdi><small>{_text(pair['outcome'])}</small>{context}</td>
<td>{_delta(pair)}</td></tr>""")
    return f"""<table class="index"><thead><tr><th>Pair</th><th>Client · UTC</th><th>Server · UTC</th>
<th>Server account</th><th>UTC delta</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"""


def _citation(record, side, sources):
    # All fragment IDs use internal numbers. A path or digest alone can recur in both cases.
    key = (side, record["source"], record.get("sha256"))
    number = sources.setdefault(key, len(sources) + 1)
    digest = record.get("sha256")
    prefix = f"SHA-256 {_text(digest[:12])}…" if digest else "Hash unavailable"
    channel = f'<small>{_text(record["channel"])}</small>' if record.get("channel") else ""
    details = "".join(f"<small>{label} <bdi>{_text(record[key])}</bdi></small>"
                      for key, label in (("locator", "Locator"), ("system_time_raw", "Recorded SystemTime"),
                                         ("creation_filetime", "Creation FILETIME"),
                                         ("creation_status", "Event creation status"),
                                         ("event_time_raw", "Recorded Sysmon UtcTime"),
                                         ("event_time_status", "Sysmon clock status"))
                      if record.get(key) is not None)
    return f"""<strong>{_text(record['role'])} · {_text(record['event'])}</strong>
<code>{_text(record['time'] or 'Logged UTC unavailable')}</code>
<small><bdi>{_text(record['computer'])}</bdi> · {_text(record['provider'])}</small>{channel}
<small>{side.title()} · EVTX record {_text(record.get('record'))} · Case row {_text(record['id'])}</small>{details}
<a href="#source-{number}">S{number:02d} · {prefix}</a>"""


def _properties(record):
    return "".join(f'<div class="property"><span>{_text(key)}</span><code><bdi>{_text(value)}</bdi></code></div>'
                   for key, value in record["fields"].items())


def _evidence(pair, side, sources):
    rows = []
    for record in pair[side]:
        fields = _properties(record)
        marker = '<div class="label">Time anchor</div>' if record["id"] == pair[side + "_id"] else ""
        rows.append(f'<tr><th scope="row" class="item">{marker}{_citation(record, side, sources)}</th>'
                    f'<td>{fields or "No additional fields"}</td></tr>')
    return f"""<h4>{side.title()} evidence</h4><table class="records">
<thead><tr><th>Observation · UTC</th><th>Recorded fields</th></tr></thead><tbody>{''.join(rows)}</tbody></table>"""


def _pair(pair, number, sources):
    return f"""<article id="pair-{number}">
<div class="label">Pair {number:02d} &nbsp; / &nbsp; {_text(pair['protocol'])}</div>
<h3>{_text(pair['outcome'])} · <bdi>{_text(pair['account'])}</bdi></h3>
<div class="route"><div><small>Client · UTC</small><bdi>{_text(pair['client_host'])}</bdi>
<span>{_text(pair['source_ip'])}</span><code>{_text(pair['client_time'])}</code></div>
<div><small>Server · UTC</small><bdi>{_text(pair['server_host'])}</bdi>
<span>{_text(pair['target_ip'] or 'Server IP unavailable')}</span><code>{_text(pair['server_time'])}</code></div></div>
<p>Server minus client &nbsp; {_delta(pair)}</p>
<p class="basis">{_text(pair['basis'])}</p>
{_evidence(pair, 'client', sources)}{_evidence(pair, 'server', sources)}
<nav><a href="#overview">Back to overview</a><a href="#sources">Source files</a></nav></article>"""


def _candidate(candidate, sources):
    def record(row, side):
        return f'<div class="conflict">{_citation(row, side, sources)}{_properties(row)}</div>'

    count = candidate["client_count"]
    shared = f" · {_text(count)} competing client events" if count > 1 else ""
    body = record(candidate["anchor"], "server")
    if "conflict" in candidate:
        side = "client" if candidate["conflict_side"] == "client" else "server"
        body += f'<strong>{side.title()} conflict · {_text(candidate["conflict"])}</strong>'
        body += "".join(record(row, side) for row in candidate["conflict_evidence"])
    return f'<div class="candidate">Server row {_text(candidate["anchor"]["id"])}{shared}</div>{body}'


def _unmatched(items, sources):
    if not items:
        return "<p>No unmatched client anchors.</p>"
    rows = []
    for item in items:
        ids = ", ".join(_text(i) for i in item["candidate_ids"])
        candidates = "".join(_candidate(candidate, sources) for candidate in item["candidates"])
        rows.append(f'<tr><th scope="row" class="item">{_citation(item["anchor"], "client", sources)}'
                    f'{_properties(item["anchor"])}</th>'
                    f'<td>{_text(item["reason"])}<small>Candidate server case rows &nbsp; {ids or "None"}</small>{candidates}</td></tr>')
    return f"""<p>These client records lacked sufficient support or competed for a match.
A candidate number points to a row in the server case. No server session is assigned here.</p>
<table class="records"><thead><tr><th>Client event · UTC</th><th>Reason</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table>"""


def _sources(sources):
    items = []
    for (side, path, digest), number in sources.items():
        checksum = f"SHA-256 &nbsp; {_text(digest)}" if digest else "SHA-256 unavailable"
        items.append(f'<div id="source-{number}" class="source"><strong>S{number:02d} · {side.title()} case</strong>'
                     f' &nbsp; <bdi>{_text(path)}</bdi><code>{checksum}</code></div>')
    return "".join(items) or "<p>No source files cited.</p>"


def render(data):
    """Render an existing comparison without reopening a case or resolving any evidence path."""
    matches, unmatched = data["matches"], data["unmatched"]
    accounts = len({m["account"] for m in matches})
    sources = {}
    pairs = "".join(_pair(pair, i, sources) for i, pair in enumerate(matches, 1))
    pending = _unmatched(unmatched, sources)
    exported = _fields([("Exported (UTC)", data["exported_utc"])]) if data.get("exported_utc") else ""
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="format-detection" content="telephone=no,email=no,address=no">
<title>Connections · STRATA</title><style>{_STYLE}{_CSS}</style></head><body><main id="overview">
<header><strong>STRATA</strong><span class="label">Connections · v{_text(data['strata'])}</span></header>
<h1>Cross-host connections</h1>{exported}
<div class="metrics"><div><b>{len(matches):,}</b>Matched pairs</div><div><b>{len(unmatched):,}</b>Unmatched client events</div>
<div><b>{accounts:,}</b>Server account names</div><div><b>±{_text(data['window'])} s</b>Time tolerance</div></div>
<div class="cases">{_case('client', data['client'])}{_case('server', data['server'])}</div>
<nav><a href="#matches">Matched pairs</a><a href="#unmatched">Unmatched events</a>
<a href="#method">Method and limits</a><a href="#sources">Source files</a></nav>
<h2 id="matches">Matched pairs</h2>
<p>The signed delta is the server event time minus the client event time.
A negative value means the server timestamp is earlier. The delta cannot measure network latency.</p>
{_index(matches)}
<aside>{_text(data['limits'])}</aside>
<h2 id="method">Method and limits</h2>
<p>STRATA compares client and server events in the indicated direction. A pair requires a single eligible
counterpart on both sides within the time tolerance. Supporting records can fall outside this window.
The counts above cover selected events only. Missing matches cannot rule out a connection.</p>
<p><strong>Startup evidence.</strong> On each named computer, a Kernel-General 12 or Security 4608
record at or between two event times prevents a local process, logon or activity ID link.
STRATA checks the two computers separately. An absence of startup records cannot prove uninterrupted uptime.
Local PID links stop at recorded Sysmon process boundaries. Missing logs and timestamp ties can hide PID reuse.
Verify IP assignment separately when the supporting traffic and the session span a restart.</p>
<p><strong>RDP.</strong> Compare client 1025 with server 21 or 25. Find the last matching 1024 or 1102
in the preceding 120 seconds using client activity and process IDs. Check outbound Sysmon 3 within ±5 seconds
of 1025 for that process, the same client address and a single matching TCP destination.
Check the port recorded in the target. STRATA uses 3389 when no port is specified.
Conflicting targets at the latest matching timestamp leave the connection unresolved.
Separate outbound traffic within ±24 hours of the server event supports its IP association.
Check any 1149 in the preceding ten seconds, including the session timestamp, against the same activity ID,
client address and user name. Conflicting account qualifiers supply context only.</p>
<p><strong>WinRM.</strong> Compare client 6 with server 91. In the 10 seconds up to and including 91, verify the server
process ID against Sysmon 1 for wsmprovhost.exe. Link its logon ID and the shell SID to Security 4624
type 3. Check the account name and any recorded domain. A logon recorded after provider creation or a
provider recorded after the shell can make a pair ambiguous but cannot support a match.
Separate outbound traffic within ±1 hour of event 6 supports the client IP association.
An explicit credential attempt and service ticket alone cannot identify an operator or establish which commands ran.</p>
<p class="limit">For each S reference, verify the source file digest and locate the EVTX record by EventRecordID.
Check its provider, event ID, computer, UTC timestamp and recorded fields. Case row numbers are local to each database.</p>
{pairs}
<h2 id="unmatched">Unmatched client events</h2>{pending}
<h2 id="sources">Source files</h2>
<p>Each SHA-256 covers the cited source as recorded at import. Verify against the corresponding original file.</p>
{_sources(sources)}
<footer>Handle this report as sensitive case material.<a href="#overview">Back to overview</a></footer>
</main></body></html>""".encode("utf-8")
