// Exercise the timeline formatter without a case, network access or a browser.
const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const { test } = require("node:test");
const { runInNewContext } = require("node:vm");

const page = {
  window: { addEventListener() {} },
  document: { getElementById: () => ({ addEventListener() {} }) },
  location: { pathname: "/" },
  URLSearchParams,
  fetch: () => new Promise(() => {})  // Hold initialization at the summary request.
};
runInNewContext(readFileSync(join(__dirname, "../strata/static/app.js"), "utf8"), page);

function logon(fields = {}, action = "Logon succeeded") {
  const data = {
    Provider: "Microsoft-Windows-Security-Auditing", "Event ID": 4624, "Record ID": 9,
    LogonType: "3", TargetUserName: "Example", IpAddress: "192.0.2.4", Computer: "host.invalid",
    ...fields
  };
  const html = page.eventLabel({
    kind: "Windows events", path: "Example", action, entity: "event:Logon:example",
    details: JSON.stringify(data)
  }, true);
  return {html, hint: page.logonGuidance(data)};
}

test("logon outcomes, type codes and endpoint roles remain distinct", () => {
  const {html, hint} = logon();
  for (const text of ["Logon succeeded", "Network (type 3)", "Source 192.0.2.4",
                      "Host host.invalid", "Event 4624", "Record 9"]) assert.ok(html.includes(text));
  assert.match(hint, /does not establish a remote desktop session/);
  const failure = logon({"Event ID": 4625, LogonType: 10}, "Logon failed");
  assert.match(failure.html, /Logon failed.*Remote interactive \(type 10\)/);
  assert.match(failure.hint, /attempt failed/);
  assert.match(logon({"Event ID": 4634}, "Session ended").hint, /end of a session/);
});

test("only interpret known types on supported Security audit events", () => {
  assert.ok(logon({LogonType: 0}).html.includes("System (type 0)"));
  assert.ok(logon({LogonType: "98"}).html.includes("Logon type 98"));
  assert.doesNotMatch(logon({Provider: "Other"}).html, /Network/);
  assert.doesNotMatch(logon({"Event ID": 4688}).html, /Network/);
  assert.doesNotMatch(logon({LogonType: null}).html, /Logon type/);
  const unknown = logon({LogonType: "<b>3<\/b>"}).html;
  assert.doesNotMatch(unknown, /<b>|Network/);
  assert.match(unknown, /&lt;b&gt;3/);
});
test("large record citations retain the source locator's exact decimal digits", () => {
  const exact = "18446744073709551615";
  const data = {"Record ID":Number(exact)};
  assert.equal(page.exactRecordId(data, "EVTX record "+exact+" · event 129"), exact);
  assert.equal(page.exactRecordId(data, null), "See source locator");
  assert.equal(page.exactRecordId({"Record ID":54}, "EVTX record 55 · event 1"), 54);
});

test("zone inventory paginates streams and isolates issues outside the first page", () => {
  const sources = Array.from({length: 37}, (_, i) => ({
    kind: "Zone.Identifier", path: "file-" + i, n: 1, bytes: 73, sha256: "a".repeat(64), issues: 0
  }));
  const clean = page.zoneInventory(sources, 37);
  assert.doesNotMatch(clean, /Issues only|file-36/);
  sources[36] = {...sources[36], path: "<unavailable>", bytes: null, sha256: null, n: 0,
    issues: 1, warnings: '["<missing>"]'};
  assert.match(page.zoneInventory(sources, 36), /Issues only \(1\)/);
  const review = page.zoneInventory(sources, 36, 0, true);
  assert.match(review, /Show all \(37\)/);
  assert.match(review, /&lt;unavailable&gt;.*&lt;missing&gt;/);
  assert.doesNotMatch(review, /<missing>|file-0|data-zone-review/);
});

test("transcript labels separate unknown, skipped, ambiguous and dated local times", () => {
  const context = fields => page.transcriptContext({"Recorded time":"20251102013000", ...fields}).join(" ");
  const zone = {"IANA zone":"America/New_York"};
  assert.match(context({}), /Local 2025-11-02 01:30:00 Offset unknown/);
  assert.match(context({"UTC offset":"+05:45"}), /Offset \+05:45/);
  assert.match(context({...zone, "UTC offset":"-04:00"}), /America\/New_York Offset -04:00/);
  assert.match(context({...zone, "Local time status":"Ambiguous"}), /Ambiguous · two possible instants/);
  assert.match(context({...zone, "Local time status":"Skipped"}), /Skipped local time/);
  assert.doesNotMatch(context({"IANA zone":"<test>"}), /<test>/);
});

test("memory clocks distinguish an unresolved exit from the primary observation", () => {
  const html = page.eventLabel({kind:"Memory observations", path:"tool.exe", source:"pslist.csv",
    action:"Memory process observed", details:JSON.stringify({"Exit time status":"Zone unspecified"})});
  assert.match(html, /Exit · Zone unspecified/);
  assert.doesNotMatch(html, /Creation ·/);
  assert.equal(page.memoryClockContext({"Load time status":"<bad>"}).join(""), "Load · &lt;bad&gt;");
});

test("record details preserve wide integers without changing quoted text or safe numbers", () => {
  const note = '資料 \\"USN\\": 9007199254740993 \\\\server\\12345678912345678';
  const raw = '{"USN":9007199254740993,"size":18446744073709551615,"signed":-9223372036854775807,' +
    '"other":[9007199254740991,0.12345678912345678,1.25e+17,null,true],"note":' + JSON.stringify(note) + '}';
  const data = page.parseEvidenceJSON(raw);
  assert.equal(data.USN, "9007199254740993");
  assert.equal(data.size, "18446744073709551615");
  assert.equal(data.signed, "-9223372036854775807");
  assert.deepEqual([...data.other], [Number.MAX_SAFE_INTEGER, 0.12345678912345678, 1.25e17, null, true]);
  assert.equal(data.note, note);
  assert.equal(page.parseEvidenceJSON(JSON.stringify({details: raw})).details, raw);
});
