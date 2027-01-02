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
runInNewContext(readFileSync(join(__dirname, "../strata/static/memory-map.js"), "utf8"), page);
runInNewContext(readFileSync(join(__dirname, "../strata/static/time-comparison.js"), "utf8"), page);

runInNewContext(readFileSync(join(__dirname, "../strata/static/investigation.js"), "utf8"), page);

test("Recycle Bin path, clock and paired size labels stay independent", ()=>{
  assert.equal(page.binLabels({}).length,0);
  assert.equal(page.binLabels({"Original path status":"Recorded","Time status":"Recorded UTC"}).length,0);
  for(const size of [false,"False"])
    assert.deepEqual([...page.binLabels({"Original path status":"Truncated path field","Time status":"Zero FILETIME",
      "Paired size matches":size})],["Truncated path field","Zero FILETIME","Paired size differs"]);
});

test("Receipt labels show version, clock and filename issues without inventing a match", ()=>{
  assert.deepEqual([...page.receiptLabels({"Filename check":"Matches identifier"})],[]);
  const d={"Receipt version":"<v>","Filename check":"Filename differs from identifier","Time status":"InstallDate absent"};
  assert.deepEqual([...page.receiptLabels(d)],["Receipt version <v>",d["Filename check"],d["Time status"]]);
  const rendered=page.eventLabel({kind:"macOS package receipts",action:"Package receipt recorded",
    path:"org.example.tools",entity:"artifact:1:0",details:JSON.stringify(d)},false);
  assert.match(rendered,/Receipt version &lt;v&gt;/);
  assert.doesNotMatch(rendered,/<v>/);
});

test("macOS start clocks show recorded precision and never borrow a crash time", ()=>{
  const d={"Start UTC":"2025-01-01T00:00:01.1234000Z"};
  for(const [n,text] of [[4,"00:00:01.1234"],[7,"00:00:01.1234000"],[9,"00:00:01.123400000"]])
    assert.equal(page.macStartTime({...d,"Start fraction digits":n}),text);
  assert.equal(page.macStartTime({"Start UTC":"2025-01-01T00:00:01.0000000Z","Start fraction digits":0}),"00:00:01");
  assert.equal(page.macStartTime({"Crash UTC":d["Start UTC"],"Start issue":"No procLaunch"}),"No procLaunch");
});

test("Minidump process flags keep zero and absent clocks out of the PID pivot", () => {
  const render=MiscInfoStream=>page.minidumpProcess({Layout:"Minidump · MemoryListStream",MiscInfoStream});
  assert.equal(render(undefined),"");
  assert.match(render({status:"Size mismatch",count:1}),/Size mismatch/);
  assert.doesNotMatch(render({status:"Recorded",pid:0}),/data-dump-pid/);
  const html=render({status:"Recorded",pid:26,creation_seconds:0,stream_offset:"<bad>",count:1});
  assert.match(html,/Zero clock/);
  assert.match(html,/data-dump-pid="26"/);
  assert.doesNotMatch(html,/<bad>|1970/);
});

test("WhereFroms labels keep position, escape text and omit other attribute data", () => {
  const labels = page.whereFromsLabels({"Item 1 status":"Empty", "Item 2 host":"<img>",
    "Quarantine locator":"OMIT_LOCATOR", "URL":"https://example.org/OMIT_PATH"});
  assert.deepEqual([...labels], ["Item 1 · <bdi>Empty</bdi>", "Item 2 · <bdi>&lt;img&gt;</bdi>",
    "Quarantine on same inode"]);
});

test("Stop codes show only opposite source cases and preserve exclusion reasons", () => {
  const row={status:"Recorded",kind:"Dump header",counterpart_cases:[1,7]};
  assert.equal(page.stopCodePeers(row),"Event 41 · B, H");
  assert.equal(page.stopCodePeers({...row,kind:"Event 41",counterpart_cases:[0]}),"Dump · A");
  assert.equal(page.stopCodePeers({...row,counterpart_cases:[]}),"No match");
  for(const status of ["Zero","Unavailable","Possible fill","Conflicting codes","Incomplete citation"]){
    assert.equal(page.stopCodePeers({...row,status}),status);
  }
  assert.match(page.dumpHeader({"Dump signature":"PAGEDU64"}),/not indexed/);
  assert.equal(page.dumpHeader({Layout:"LiME v1"}),"");
});

test("GPT inspection preserves exact byte offsets and leaves deferred checks unresolved", () => {
  const values = [];
  const context = { document: { createElement: () => ({
    set textContent(s) { values.push(s); },
    set innerHTML(s) { assert.fail("Metadata must be plain text"); },
    append() {}
  }) } };
  runInNewContext(readFileSync(join(__dirname, "../strata/static/gpt.js"), "utf8"), context);
  const header = {copy:"Primary", region:"Header", status:"Matched", offset:"512",
                  stored:"00000000", computed:"00000000"};
  const backup = {copy:"Backup", region:"Header", status:"Deferred until import", offset:"9223372036854776320"};
  context.gptDetails({status:"Backup deferred", sector_bytes:512, shared_fields:"Not compared",
    entry_arrays:"Not compared", checks:[header, {...header,region:"Entry array",offset:"1024"},
      backup, {...backup,region:"Entry array",offset:null}], limits:"<untrusted>"});
  assert.ok(values.includes("Byte 9223372036854776320"));
  assert.ok(values.includes("<untrusted>"));
  assert.equal(values.filter(s=>s==="Deferred until import").length,2);
  assert.equal(values.filter(s=>s==="Computed ").length,2);
  assert.ok(!values.includes("Byte null"));
  assert.ok(values.includes("Partition checks unavailable"));
  assert.ok(values.includes("Partition checks deferred"));
  const item={slot:3,offset:"9223372036854776321",first:"18446744073709551614",last:"18446744073709551615"};
  const layout={slots:128,used:1,entry_bytes:128,first_usable:"34",last_usable:"515",
    issues:[{reason:"Outside usable range",affected:1,example:[item]}]};
  const check=()=>context.gptDetails({status:"Backup deferred",sector_bytes:512,
    checks:[header,{...header,region:"Entry array",layout},backup,backup]});
  check();
  assert.ok(values.includes("Slot 3 at byte 9223372036854776321"));
  assert.ok(values.includes("LBAs 18446744073709551614–18446744073709551615"));
  item.offset="<img>";
  check();
  assert.ok(values.includes("Unreadable partition checks"));
  assert.ok(!values.includes("Slot 3 at byte <img>"));
  context.gptDetails({checks:[header]});
  assert.ok(values.includes("Unreadable metadata"));
});

test("APFS pivots distinguish log inodes and event numbers from node IDs", () => {
  const row={kind:"macOS FSEvents",details:{"Log inode":"17","FSEvent ID":"16","Volume path":"/a"}};
  assert.equal(page.nodeSearch(row,"/a"),null);
  row.details["Node ID"]="18446744073709551615";
  assert.equal(page.nodeSearch(row,"/a"),"18446744073709551615");
  assert.equal(page.nodeSearch(row,"16"),"/a");
  assert.equal(page.nodeSearch({details:{"Referenced file ID":"99"}},"/a"),"99");
});

test("File handles keep literal labels separate from PID pivots and escape context", () => {
  assert.equal(page.nameSpacing(" A  "),"1 leading space · 2 trailing spaces");
  assert.equal(page.nameSpacing("A B"),"");
  const row={action:"Memory handle observed",matches:{},details:{PID:"0",Handle:"0x44","Object type":"File",
    "Object name":"73 ","Object name basis":"Literal CSV Name field","Name spacing":"<unsafe>"}};
  assert.equal(page.memoryFilePivot(row,"memory-file").value,"73 ");
  assert.equal(page.memoryFilePivot(row,"memory-file-name").value,"0");
  assert.match(page.fileHandleContext(row,row.details).join(" "),/File handle 0x44.*&lt;unsafe&gt;/);
  delete row.details["Object name basis"];
  assert.equal(page.memoryFilePivot(row,"memory-file"),null);
  assert.match(page.fileHandleContext(row,row.details).join(" "),/unverified/);
  row.details["Object type"]="Key";
  assert.equal(page.fileHandleContext(row,row.details).length,0);
});

test("Login address labels keep remote text and both binary interpretations distinct", () => {
  const data={"Remote host":"client.example","IPv4 candidate":"192.0.2.9","IPv6 candidate":"c000:209::"};
  assert.deepEqual(Array.from(page.loginLabels(data)),
    ["Host text · client.example","IPv4 candidate · 192.0.2.9","IPv6 candidate · c000:209::"]);
  assert.equal(page.loginLabels({"Address comparison":"All address bytes zero"}).length,0);
  const html=page.loginSummary({...data,"Remote host":"<tag>","Address comparison":"Different IP literals"});
  assert.ok(html.includes("&lt;tag&gt;") && !html.includes("<tag>"));
  assert.ok(html.includes('class="loginConflict"'));
});

test("Unified Log pivots keep exact tick text and never use a PID as a boot ID", () => {
  const id="12345678-90AB-4def-8456-123456789abc";
  const row={"Boot UUID":id,"Mach timestamp":"18446744073709551615",PID:0};
  const key=page.unifiedSearch(row,"");
  assert.equal(key,id+"@18446744073709551615");
  assert.equal(page.unifiedSearch(row,key),id);
  assert.equal(page.unifiedSearch({PID:42},""),null);
  assert.equal(page.unifiedSearch({"Boot UUID":id},""),null);
  assert.ok(page.unifiedLabels(row).includes("PID 0"));
});

test("Journal sequence pivots keep integer text exact and omit incomplete addresses", () => {
  const id="AB".repeat(16), number="18446744073709551615";
  const d={"Sequence ID":id,"Sequence number":number,"Sequence status":"Recorded"};
  assert.equal(page.sequenceSearch(d,""),id+":"+number);
  assert.equal(page.sequenceSearch(d,id+":"+number),id);
  d["Sequence status"]="Repeated";
  assert.equal(page.sequenceSearch(d,""),null);
});

test("Linux modification examples keep mixed outcomes distinct and bound case references", () => {
  const refs=page.modificationCitations({"Same UTC example":"B · R2","Different UTC example":"H · R73",
    "Unresolved example":"A · R0","Shared digits example":"<C> · R2"});
  assert.deepEqual(Array.from(refs, pair=>Array.from(pair)),[["Different UTC","H · R73"],["Same UTC","B · R2"]]);
});

test("DNS labels distinguish absent coverage, limited parsing and empty responses", () => {
  const d={"DNS role":"Response","Question type":1,"Answer count":2,"Answers inspected":1};
  assert.equal(page.dnsAnswerLabel(d),"DNS answer coverage unavailable");
  assert.equal(page.dnsAnswerLabel({...d,"DNS role":"Request"}),"");
  assert.equal(page.dnsAnswerLabel({...d,"DNS answer review":"Limited"}),"A · Limited · 1 of 2 answers inspected");
  assert.equal(page.dnsAnswerLabel({...d,"DNS answer review":"No answers","Answer count":0}),"A · No answers");
  assert.equal(page.dnsAnswerLabel({...d,"DNS answer review":"Direct addresses","Answer count":"1"}),"A · 1 direct answer");
  assert.match(page.dnsCoverage({dns_responses:{Limited:2}},1),/Check DNS response counts/);
  assert.match(page.dnsCoverage({dns_responses:{"<svg>":1}},1),/Check DNS response counts/);
  const records=[{Answer:1,"DNS offset":33,Type:"A",Address:"192.0.2.3","TTL (raw)":0}];
  assert.match(page.evidenceValue("Packet capture","DNS address records",records),/TTL \(raw\) 0 · offset 33/);
});

test("Packet clock examples keep exact signed text, tied counts and bounded record citations", () => {
  const d={"Earlier packet example":"A · R2","Earlier packet delta (s)":"-0.000000001","Earlier packet (rows)":2,
    "Equal packet example":"B · R0","Equal packet delta (s)":"0.000000000","Equal packet (rows)":1,
    "Later packet example":"H · R3","Later packet delta (s)":"<time>","Later packet (rows)":1};
  assert.deepEqual(Array.from(page.packetClockExamples(d,false), x=>[x.ref,x.count,x.delta]),
    [["A · R2",2,"-0.000000001"]]);
  assert.equal(page.packetClockExamples(d,true).length,0);
  assert.equal(page.packetClockExamples({"Sysmon example":"B · R22"},true)[0].ref,"B · R22");
});

test("Namespace comparisons cite different unsigned values within one case", () => {
  const d={"Namespace review":"Different NetNS values","First NetNS":"4026531993","First NetNS example":"A · R1",
    "Second NetNS":"4294967295","Second NetNS example":"A · R2"};
  assert.deepEqual(Array.from(page.namespaceExamples(d,true), x=>[x.ref,x.value]),
    [["A · R1","4026531993"],["A · R2","4294967295"]]);
  for(const ref of ["B · R2","A · R1","A · R0","<script>",["A · R2"]])
    assert.equal(page.namespaceExamples({...d,"Second NetNS example":ref},true).length,0);
  for(const value of [0,true,"0","01","4294967296","4026531993","<tag>"])
    assert.equal(page.namespaceExamples({...d,"Second NetNS":value},true).length,0);
  const socket={...d,NetNS:"42","Alternative NetNS":"7","Alternative NetNS example":"H · R3"};
  assert.equal(page.namespaceExamples(socket,false)[0].ref,"H · R3");
  assert.equal(page.namespaceExamples({...socket,NetNS:"7"},false).length,0);
});

test("Socket examples require a positive count and a plain record citation for each orientation", () => {
  const d={"Local matches packet source example":"A · R3","Local matches packet source (rows)":2,
    "Local matches packet destination example":"H · R8","Local matches packet destination (rows)":1};
  assert.deepEqual(Array.from(page.endpointExamples(d), x=>[x.role,x.ref,x.count]),
    [["source","A · R3",2],["destination","H · R8",1]]);
  for(const ref of ["A · R0","Z · R3","<B> · R2",["A · R1"]]){
    d["Local matches packet source example"]=ref;
    d["Local matches packet destination (rows)"]=0;
    assert.equal(page.endpointExamples(d).length,0);
  }
});

test("macOS link citations require exact names or complete prefixes and an opposite source", () => {
  const link={path:"/Tools/current",details:{"Entry type":"Symbolic link"}};
  const child={path:"/Tools/current/tool",details:{PID:0}};
  const other={path:"/Tools/current2/tool",details:{PID:0}};
  assert.ok(page.descriptorPeer(child,link));
  assert.ok(page.descriptorPeer(link,child));
  assert.ok(page.descriptorPeer({...child,path:link.path},link));
  assert.equal(page.descriptorPeer(other,link),false);
  assert.equal(page.descriptorPeer(child,{...link,details:{"Entry type":"Folder"}}),false);
  const refs=page.descriptorCitations({"Exact symlink example":"B · R3","Symlink prefix example":"A · R2",
    "Descriptor example below prefix":"B · R0"});
  assert.deepEqual(Array.from(refs, pair=>Array.from(pair)),[["link name","B · R3"],["link prefix","A · R2"]]);
});

test("Handle reparse pivots accept only case and record citations", () => {
  const refs = page.handleCitations({"Exact reparse example":"A · R12","Reparse prefix example":"H · R3"});
  assert.deepEqual(Array.from(refs, pair=>Array.from(pair)), [["name","A · R12"],["prefix","H · R3"]]);
  for(const ref of ["A · R0","I · R1","B · R01","<x>","A · R1 · B","A · R1\n"])
    assert.equal(page.handleCitations({"Reparse prefix example":ref}).length, 0);
});

test("File handle pivots use the comparison path, never the process or object offset", () => {
  const path="\\Reports\\Café.txt ";
  const row={path:"reader.exe",details:{PID:0,"Volume-relative path":path,Offset:"0x10"}};
  assert.equal(page.handleSearch(row,"0"),path);
  assert.equal(page.handleSearch(row,path),"0");
  assert.equal(page.handleSearch({details:{"NTFS reference":"ntfs:7:3"}},path),null);
  delete row.details["Volume-relative path"];
  assert.equal(page.handleSearch(row,"0"),null);
});

test("macOS pivots preserve PID zero, path spelling and non-path exclusions", () => {
  const row={path:"/Café/Name ",details:{PID:0,Comparison:"Path only"}};
  assert.equal(page.descriptorSearch(row,"73"),row.path);
  assert.equal(page.descriptorSearch(row,row.path),"0");
  assert.equal(page.descriptorSearch({...row,details:{Inode:"73"}},row.path),null);
  row.details.Comparison="Label outside comparison";
  assert.equal(page.descriptorSearch(row,"73"),null);
});

test("Linux inode pivots retain decimal text and refuse escaped or relative path labels", () => {
  const row = {details:{Inode:"18446744073709551615"},path:"/Report (deleted)"};
  assert.equal(page.inodeSearch(row,row.path), row.details.Inode);
  assert.equal(page.inodeSearch(row,"11"), row.path);
  for(const path of ["bytes /%FF.log","file.txt","socket:[11]"]){
    assert.equal(page.inodeSearch({...row,path},"11"), null);
  }
});

test("Download comparison retains exact byte counts and separates snapshots", () => {
  const download = {"Received bytes":"9223372036854775807","Size comparison":"Received size differs"};
  assert.deepEqual(Array.from(page.downloadHashValues(download,{path:"copy.exe"})),
    ["copy.exe","Unknown","9223372036854775807","Received size differs"]);
  const stream = {"File size":"0","Download rows":2};
  assert.deepEqual(Array.from(page.downloadHashValues(stream,{kind:"MFT",historical_path:"\\Tools\\a.exe"})),
    ["\\Tools\\a.exe","NTFS snapshot","0","2 downloads"]);
});

test("Review discovery searches only grouped catalog metadata and retains filter hints", () => {
  const choices = {window: {}};
  runInNewContext(readFileSync(join(__dirname, "../strata/static/choices.js"), "utf8"), choices);
  const entries = Array.from(page.investigationReviews()).flatMap(([group, rows]) =>
    Array.from(rows, ([id, label, hint, keywords]) => ({group, id, label, hint, keywords})));
  const find = query => {
    const matches = choices.choiceFilter(query);
    return entries.filter(r => matches(r.group, r.label, r.id, r.keywords)).map(r => r.id);
  };
  assert.equal(entries.length, 70);
  assert.deepEqual(find("macos receipt"), ["packages"]);
  assert.deepEqual(find("InstallHistory.plist"), ["packages"]);
  assert.deepEqual(find("linux dpkg"), ["packages"]);
  assert.deepEqual(find("trashinfo"), ["linux-trash"]);
  assert.deepEqual(find("junction"), ["ntfs-links"]);
  assert.deepEqual(find("mft symlink"), ["ntfs-links"]);
  assert.deepEqual(find("apfs symlink"), ["disk-links"]);
  assert.deepEqual(find("ext4 symlink"), ["ext4-links", "disk-links"]);
  assert.equal(find("disk")[0], "disk-uids");
  assert.deepEqual(find("disk ownership"), ["disk-uids", "inode-owner"]);
  assert.deepEqual(find("4688 pslist"), ["windows-process-clocks"]);
  assert.deepEqual(find("ips pslist"), ["macos-process-starts"]);
  assert.deepEqual(find("psscan visibility"), ["windows-processes"]);
  assert.deepEqual(find("pslist effective"), ["linux-task-ids"]);
  assert.deepEqual(find("pslist minidump"), ["windows-dump-process"]);
  assert.deepEqual(find("modscan"), ["windows-modules"]);
  assert.deepEqual(find("ndjson boot"), ["macos-unified"]);
  assert.deepEqual(find("bugcheck 41"), ["windows-stop-codes"]);
  assert.deepEqual(find("physical virtual gaps"), ["memory-ranges"]);
  assert.deepEqual(find("systemd seqnum"), ["journal-sequences"]);
  assert.deepEqual(find("handles ntfs"), ["windows-handles"]);
  assert.deepEqual(find("pam_unix sudo"), ["linux-pam"]);
  assert.deepEqual(find("auditd user_start"), ["audit-sessions"]);
  assert.deepEqual(find("lsof apfs"), ["macos-descriptors"]);
  assert.deepEqual(find("kerberos 4648"), ["logon-guids"]);
  assert.deepEqual(find("fsevents apfs"), ["macos-nodes"]);
  assert.deepEqual(find("lsof ext4"), ["linux-inodes"]);
  assert.deepEqual(find("memory linux inode"), ["linux-inodes"]);
  assert.deepEqual(find("chromium ntfs"), ["download-hashes"]);
  assert.equal(entries.find(r => /^c/i.test(r.label)).id, "hostnames");
  assert.deepEqual(find("quarantine uuid"), ["macos-quarantine"]);
  assert.equal(new Set(find("")).size, entries.length);
  assert.equal(entries[0].id, "filename");
  assert.ok(entries.every(r => r.hint && r.label && r.group));
  assert.deepEqual(find("  sha-256  FILE  "), ["sha256"]);
  assert.deepEqual(find("safari downloads"), ["macos"]);
  assert.deepEqual(find("memory Mach-O"), ["memory-captures"]);
  assert.deepEqual(find("minidump"), ["windows-dump-process", "memory-captures"]);
  assert.deepEqual(find("cron spool"), ["linux-cron"]);
  assert.deepEqual(find("Linux core"), ["linux-coredumps"]);
  assert.deepEqual(find("WER windows"), ["wer"]);
  assert.deepEqual(find("gid apfs"), ["inode-owner", "apfs-owner"]);
  assert.deepEqual(find("auth active"), ["directory-auth"]);
  assert.deepEqual(find("time zone"), ["timezones"]);
  assert.deepEqual(find(".*"), []);
  assert.deepEqual(find("<b>"), []);
});

test("A source count request cannot restore stale rows or export links after editing the window", async () => {
  const controls=new Map();
  function $(id){
    if(!controls.has(id)) controls.set(id,{
      value:"2025-01-01T12:00",disabled:false,validity:{valid:true},reportValidity(){return true;},
      addEventListener(name,fn){this[name]=fn;},removeAttribute(name){delete this[name];},
      replaceChildren(){this.innerHTML="";}
    });
    return controls.get(id);
  }
  let finish;
  const api=()=>new Promise(resolve=>{finish=resolve;});
  const context={$,api,URLSearchParams,document:{activeElement:$("from")},info:{sources:[]}};
  runInNewContext(readFileSync(join(__dirname,"../strata/static/window-coverage.js"),"utf8"),context);
  const request=$("countWindow").onclick();
  $("to").value="2025-01-01T12:01";
  $("to").input();
  finish({total:0,matching_sources:0,sources:[],fingerprint:"obsolete"});
  await request;
  assert.equal($("windowResults").hidden,true);
  assert.equal($("windowRows").innerHTML,"");
  assert.equal($("windowStatus").textContent,"");
  assert.equal($("windowJSON").href,undefined);
  assert.equal($("windowCSV").href,undefined);
  assert.equal($("countWindow").disabled,false);
});

test("Journal boundary messages apply only to a single imported USN source", () => {
  const fields={from:{value:"2025-01-01T12:00"},to:{value:"2025-01-01T12:01"},
    viewWindow:{},assessment:{},logWindows:{}};
  const info={sources:[{kind:"Linux authentication"}]};
  const context={info,$:id=>fields[id]};
  runInNewContext(page.assess.toString()+";assess()",context);
  assert.equal(fields.assessment.textContent,"");
  info.sources.push({kind:"USN Journal",first:"2025-01-01T12:00:01.0000000Z",last:"2025-01-01T12:00:02.0000000Z"});
  context.assess();
  assert.match(fields.assessment.textContent,/starts after/);
  info.sources.push({kind:"USN Journal"});
  context.assess();
  assert.match(fields.assessment.textContent,/each USN journal separately/);
  fields.from.value="2025-01-01T12:02";
  context.assess();
  assert.equal(fields.viewWindow.disabled,true);
  assert.match(fields.assessment.textContent,/end of the window/);
});

test("Timeline summaries preserve whole UTC seconds, exact IDs and original filter text", () => {
  const timeline={pathLabels:[], $:()=>({addEventListener(){}})};
  runInNewContext(readFileSync(join(__dirname, "../strata/static/timeline.js"), "utf8"),timeline);
  const label=timeline.timelineFieldValue;
  assert.equal(label("start","2026-03-12T07:58",{}),"2026-03-12 07:58:00");
  assert.equal(label("end","2026-03-12T09:01:42",{}),"2026-03-12 09:01:42");
  assert.equal(label("uid","00042",{}),"00042");
  assert.equal(label("q","<img>   α",{}),"<img>   α");
  const choice={selectedOptions:[{textContent:"Other IDs"}]};
  assert.equal(label("zone_id","4294967295",choice),"4294967295");
  assert.equal(label("zone_id","other",choice),"Other IDs");
  assert.equal(label("time_scope","undated",{selectedOptions:[{textContent:"Undated only"}]}),"Undated only");
});

test("Interface labels keep unusable addresses distinct and escape displayed fields", () => {
  const row={kind:"macOS network interfaces",action:"Network interface listed",path:"en0 <x>",
    details:JSON.stringify({"Address type":"Unsupported"})};
  const label=page.eventLabel(row,true);
  assert.match(label,/MAC address · Unsupported/);
  assert.match(label,/Undated configuration/);
  assert.match(label,/en0 &lt;x&gt;/);
  assert.doesNotMatch(label,/file reference|<x>/i);
  assert.equal(page.interfaceLabels({"Same address in cases":"A, C"})[0],"Same address in A, C");
});

test("Disk UID pages preserve listing context and reject mixed groups", () => {
  const make=(uid,i=0,source="1",kind="Linux ext4 metadata")=>({
    case_index:i,kind,details:{"Compared UID":String(uid),"Disk source ID":source}});
  const account=(uid,i,source)=>make(uid,i,source,"Unix passwd entries");
  const records=Array.from({length:25},(_,uid)=>make(uid));
  records.push(account(24),account(24),make(24,1),account(24,1));
  const groups=page.inventoryGroups(records);
  assert.equal(groups.length,26);
  assert.equal(groups.slice(0,25).at(-1).listings.length,2);
  assert.equal(groups.slice(25)[0].listings[0].case_index,1);
  for(const row of [account(1),account(0,1),account(0,0,"2")])
    assert.throws(()=>page.inventoryGroups([make(0),row]),/Inconsistent/);
  assert.throws(()=>page.inventoryGroups([account(0)]),/Inconsistent/);
});

test("Minidump coverage distinguishes absent, conflicting and unindexed systems", () => {
  const render=SystemInfoStream=>page.minidumpSystem({Layout:"Minidump · MemoryListStream",SystemInfoStream});
  assert.match(render(),/not indexed/);
  assert.match(render({status:"Absent"}),/No SystemInfoStream/);
  assert.match(render({status:"Multiple streams",count:2}),/2 system streams/);
  assert.match(render({status:"Short stream",stream_bytes:"24"}),/24 bytes/);
  assert.equal(page.minidumpSystem({Layout:"LiME v1"}),"");
  const html=render({status:"Recorded",architecture:"<unsafe>",build:1234});
  assert.match(html,/&lt;unsafe&gt;/);
  assert.doesNotMatch(html,/<unsafe>/);
});

test("Journal labels keep reception distinct from transport and boot-relative time", () => {
  const render=status=>page.journalContext({"Time status":status,"Monotonic microseconds":"9911",
    Transport:"<test>"}).join(" ");
  assert.match(render("Recorded UTC"),/Reception UTC Transport &lt;test&gt;/);
  assert.match(render("Repeated"),/Repeated reception time/);
  assert.match(render("Missing"),/Missing reception time/);
  assert.match(render("Outside UTC range"),/Reception outside UTC range/);
  assert.doesNotMatch(render("<invalid>"),/9911|<test>|<invalid>/);
  const native=page.journalContext({"Sequence number":"18446744073709551615","Compressed fields":2});
  assert.match(native.join(" "),/Sequence 18446744073709551615 Entry clocks only/);
  assert.doesNotMatch(page.journalContext({"Sequence number":"<img>"}).join(" "),/<img>/);
});

test("Monthly task detail groups preserve trigger order, literal Last values and disabled state", () => {
  const context={window:{},$:()=>({before(){}}),document:{createElement:()=>({setAttribute(){}})}};
  runInNewContext(readFileSync(join(__dirname,"../strata/static/tasks.js"),"utf8"),context);
  const base={type:"CalendarTrigger"};
  const groups=context.window.taskTriggerGroups({"Trigger schedules":[
    {...base,number:1,pattern:"Monthly",months:["December","May"],days_of_month:["2","Last"]},
    {...base,number:2,enabled:false,pattern:"Monthly by weekday",weeks_of_month:["Last"],weekdays:["Tuesday"]},
    {...base,number:3,pattern:"Monthly",notes:["Monthly recurrence details are not interpreted."]}
  ]});
  const days=Object.fromEntries(groups[0][1]), week=Object.fromEntries(groups[1][1]);
  assert.equal(days.Months,"December, May");
  assert.equal(days["Days of month"],"2, Last");
  assert.equal(days["Week positions"],undefined);
  assert.equal(groups[1][0],"Configured trigger 2");
  assert.equal(week["Trigger enabled"],false);
  assert.equal(week["Week positions"],"Last");
  assert.equal(week.Weekdays,"Tuesday");
  assert.equal(week.Months,undefined);
  assert.match(Object.fromEntries(groups[2][1])["Parser notes"],/not interpreted/);
});

test("Cron rows keep the spool filename separate from the configured user field", () => {
  const label=(details,path)=>page.eventLabel({kind:"Linux cron",action:"Schedule",path,details:JSON.stringify(details)},true);
  const spool=label({"Spool filename":"example",Schedule:"@hourly"},"example");
  assert.match(spool,/example.*@hourly · Spool filename only · Undated configuration/);
  assert.doesNotMatch(spool,/User field/);
  const system=label({User:"<example>",Schedule:"0 2 * * MON"},"weekly");
  assert.match(system,/User field · &lt;example&gt;/);
  assert.doesNotMatch(system,/<example>|Spool filename/);
});

test("ext4 clocks show whole seconds and unresolved status without interpreting case markup", () => {
  assert.deepEqual([...page.ext4ClockContext({"Link status":"Stored","Target form":"Relative",
    "Target display":"Percent-escaped bytes","Stored target":"<x>"})],["Relative target","Escaped target","&lt;x&gt;"]);
  assert.deepEqual([...page.ext4ClockContext({"Link status":"Target contains NUL","Stored target":"OMIT"})],["Target omitted"]);
  assert.equal(page.ext4ClockContext({Precision:"seconds"}).join(""),"Whole seconds");
  assert.equal(page.ext4ClockContext({Precision:"nanoseconds"}).length,0);
  assert.deepEqual([...page.ext4ClockContext({"Path display":"Percent-escaped bytes",
    "Name bytes (hex)":"<private>","Time status":"Invalid nanoseconds"})],["Escaped path","Invalid nanoseconds"]);
  assert.deepEqual([...page.ext4ClockContext({"Path display":"<bad>","Directory status":"<bad>"})],[]);
  assert.deepEqual([...page.ext4ClockContext({"Directory status":"Duplicate name","Directory entry offset":24,
    "Path display":"Percent-escaped bytes"})],["Duplicate name","Entry +24","Escaped path"]);
  assert.deepEqual([...page.ext4ClockContext({"Directory status":"Incomplete directory",
    "Directory entry offset":"<bad>"})],["Incomplete directory"]);
  assert.equal(page.ext4ClockContext({Precision:"seconds","Time status":"All-zero creation field"}).join(""),
               "All-zero creation field");
  assert.equal(page.ext4ClockContext({"Time status":"<synthetic>"}).join(""),"&lt;synthetic&gt;");
});
runInNewContext(readFileSync(join(__dirname, "../strata/static/capture-check.js"), "utf8"), page);

test("Gzip coverage labels decoded offsets and escapes paths and warnings", () => {
  const s={kind:"Linux authentication",path:"<test>/auth.log.3.gz",n:0,issues:1,warnings:'["<invalid>"]'};
  const html=page.coverageSource(s);
  assert.match(html,/SHA-256 cover the gzip file/);
  assert.match(html,/offsets refer to the decoded log/);
  assert.match(html,/&lt;test&gt;/);
  assert.match(html,/&lt;invalid&gt;/);
  assert.equal(page.gzipSource({...s,kind:"Linux cron"}),false);
  assert.equal(page.gzipSource({...s,path:"auth.log.2"}),false);
});

test("Quarantine labels escape both host roles and distinguish legacy records", () => {
  const row=details=>page.eventLabel({kind:"macOS quarantine",action:"Quarantine event recorded",
    path:"Example",details:JSON.stringify(details)});
  const html=row({"Quarantine rowid":"3","Origin URL host":"<bad>","Data URL host":"a&b"});
  assert.match(html,/Origin host · &lt;bad&gt;/);
  assert.match(html,/Data host · a&amp;b/);
  assert.doesNotMatch(html,/<bad>|not indexed/);
  assert.match(row({}),/URL roles not indexed/);
  const wal=row({"History view":"Committed WAL", "History comparison":"<changed>"});
  assert.match(wal,/Committed WAL · &lt;changed&gt;/);
  assert.doesNotMatch(wal,/Main database only|<changed>/);
  assert.match(page.browserExportWarning({kind:"macOS quarantine"}),/sensitive/);
});

test("Audit labels escape node text, preserve serial digits and avoid PID attribution", () => {
  const details=JSON.stringify({"Record type":"USER_AUTH","Audit serial":"9007199254740993",
    "Audit node":"<lab>","Log PID":"1234",SourceIp:"2001:db8::41",Command:"OMIT_TOKEN"});
  const html=page.eventLabel({kind:"Linux Audit authentication",action:"Audit authentication failed",path:"Brook",details},false);
  for(const label of ["Serial 9007199254740993","Node &lt;lab&gt;","Address 2001:db8::41","Brook","USER_AUTH"])
    assert.ok(html.includes(label));
  assert.doesNotMatch(html,/<lab>|1234|OMIT_TOKEN/);
});

test("Safari visit comparisons escape stored labels and exclude URL fields", () => {
  const details={"History view":"<log>","History comparison":"Changed from main",url:"https://example.org/OMIT_TOKEN"};
  const label=page.eventLabel({kind:"macOS Safari history",path:"example.org",
    action:"Safari visit recorded",details:JSON.stringify(details)},false);
  assert.match(label,/&lt;log&gt;/);
  assert.match(label,/Changed from main/);
  assert.doesNotMatch(label,/<log>|OMIT_TOKEN/);
  assert.doesNotMatch(page.browserExportWarning({kind:"macOS Safari history"}),/Main database only/);
});

test("Safari download labels identify the entry and escape names without exposing URLs", () => {
  const data={"Download index":"0","Destination name":"<file>.zip","Entry clocks":"Finish precedes addition",
    "DownloadEntryURL":"https://example.org/OMIT_TOKEN","Progress bytes":"9007199254740993"};
  const label=page.eventLabel({kind:"macOS Safari downloads",path:"example.org · <file>.zip",
    action:"Safari download added",details:JSON.stringify(data)},false);
  assert.match(label,/&lt;file&gt;.zip/);
  assert.match(label,/Entry 0 · Finish precedes addition/);
  assert.doesNotMatch(label,/<file>|OMIT_TOKEN|9007199/);
  assert.match(page.browserExportWarning({kind:"macOS Safari downloads"}),/destination names/);
});

test("Descriptor context preserves FD zero and treats platform labels as text", () => {
  const label = page.memoryClockContext({"CSV method":"lsof",FD:0,Platform:"<em>X</em>"}).join(" ");
  assert.match(label,/FD 0/);
  assert.match(label,/Open time unknown/);
  assert.doesNotMatch(label,/<em>/);
  assert.deepEqual([...page.memoryClockContext({"CSV method":"sockstat",FD:0})],[]);
});

test("Closing a disk check forgets the selection and cancels a late start", async () => {
  const elements = new Map(), requests = [];
  const get = id => {
    if(!elements.has(id)) elements.set(id, {
      addEventListener(type, fn){ this["on"+type]=fn; },
      removeAttribute(key){ delete this[key]; },
      showModal(){ this.open=true; },
      close(){ this.open=false; this.onclose(); },
      focus(){}
    });
    return elements.get(id);
  };
  let resolveStart;
  const fetch = async (url, options) => {
    assert.equal(url,"disk-check");
    const data=JSON.parse(options.body);
    requests.push(data);
    if(data.action==="start") await new Promise(resolve=>{ resolveStart=resolve; });
    return {ok:true,json:async()=>({job:"temporary",status:"running"})};
  };
  const info={image:{parts:[{name:"untrusted label",sha256:"a".repeat(64)}]}};
  runInNewContext(readFileSync(join(__dirname,"../strata/static/disk-check.js"),"utf8"),
    {$:get,info,fetch});
  get("provenance").onclick({target:{closest:()=>({dataset:{diskInput:"1"}})}});
  assert.equal(get("diskPath").value,"");
  get("diskPath").value="chosen-copy.raw";
  const pending=get("diskForm").onsubmit({preventDefault(){}});
  get("diskClose").onclick();
  resolveStart();
  await pending;
  assert.equal(get("diskPath").value,"");
  assert.equal(get("diskResults").hidden,true);
  assert.equal(get("diskJSON").href,undefined);
  assert.equal(requests[0].file,"chosen-copy.raw");
  assert.deepEqual(requests[1],{action:"clear",job:"temporary"});
  assert.equal(requests.length,2);
});

test("SRUM context keeps exact integer digits and the recorded SID", () => {
  const raw='{"UserID":"S-1-5-18","Bytes sent":18446744073709551615,"Bytes received":0}';
  const context=raw=>page.srumContext(raw,"Network usage interval").join(" ");
  const label=context(raw);
  assert.match(label,/18,446,744,073,709,551,615 B sent/);
  assert.match(label,/0 B received/);
  assert.match(label,/User SID S-1-5-18/);
  assert.doesNotMatch(context('{"UserID":"invalid"}'),/User SID/);
  assert.equal(context('{"SRUM metadata status":"Check fields"}'), "Check fields");
  assert.doesNotMatch(page.srumContext(raw,"Other").join(" "), /B sent|User SID/);
  for(const invalid of ["-1","true","1.5","18446744073709551616",'"123456789012345678"']){
    const text=context('{"Bytes sent":'+invalid+',"Bytes received":0}');
    assert.match(text,/Invalid byte count · sent/);
    assert.match(text,/0 B received/);
    assert.doesNotMatch(text,/B sent/);
  }
});

test("APFS quarantine labels escape values and keep missing UUIDs separate", () => {
  assert.equal(page.attributeLabels({"Quarantine flags (hex)":"0083","Event identifier":"<tag>"}).join(" · "),
               "Flags 0083 · &lt;tag&gt;");
  assert.equal(page.attributeLabels({"Time status":"Zero clock","Identifier status":"No event UUID",
    "Event identifier":"hidden"}).join(" · "),"Zero clock · No event UUID");
  assert.match(page.browserExportWarning({activity:"disk-links"}),/sensitive/);
  assert.match(page.browserExportWarning({activity:"ntfs-links"}),/sensitive/);
  assert.match(page.browserExportWarning({activity:"apfs-quarantine"}),/sensitive/);
});

test("APFS directory clocks distinguish parents and keep case text inert", () => {
  const items=page.apfsEntryContext({"Parent inode":"1152921504606846975","Time status":"<synthetic>"});
  assert.equal(items.join(" · "),"Parent inode 1152921504606846975 · &lt;synthetic&gt;");
  assert.equal(page.apfsEntryContext({}).length,0);
  assert.equal(page.apfsEntryContext({"Target status":"<text>"}).length,0);
  assert.equal(page.apfsEntryContext({"Target status":"Inode unavailable","Parent inode":"16",
    "Referenced file ID":"<unsafe>","Time status":"Zero directory clock"}).join(" · "),
    "Inode unavailable · Parent inode 16 · Zero directory clock");
  assert.equal(page.evidenceText("macOS APFS metadata","Recorded timestamp","2024-07-03T09:46:40Z<test>"),
               "2024-07-03<wbr>T09:46:40Z&lt;test&gt;");
});

test("profile clocks label local time and keep missing and inconsistent readings distinct", () => {
  const labels=page.networkProfileLabels({DateCreated:"2025-11-02T01:30:00.123",
    "DateCreated status":"Local · weekday mismatch","DateLastConnected status":"Missing"});
  assert.equal(labels[0],"Created · 2025-11-02 01:30:00.123 local · weekday mismatch");
  assert.equal(labels[1],"Last connected · Missing");
  assert.doesNotMatch(labels.join(" "),/UTC|2025.*Z/);
});

test("older JSON revivers retain the integer spelling of SRUM counters", () => {
  const legacy = { ...page, JSON: {
    parse: (raw,revive) => revive ? JSON.parse(raw,(k,v)=>revive(k,v)) : JSON.parse(raw)
  }};
  runInNewContext(readFileSync(join(__dirname, "../strata/static/app.js"), "utf8"), legacy);
  for(const value of ["1.0","1e3",'"9007199254740993"']){
    const raw='{"Bytes sent":'+value+',"Bytes received":9007199254740993}';
    const text=legacy.srumContext(raw,"Network usage interval").join(" ");
    assert.match(text,/Invalid byte count · sent/);
    assert.match(text,/9,007,199,254,740,993 B received/);
  }
});

test("context windows keep both inclusive UTC seconds at the Windows clock limits", () => {
  for(const [value,from,to] of [
    ["1601-01-01T00:00:00.0000000Z","1601-01-01T00:00:00","1601-01-01T00:05:00"],
    ["9999-12-31T23:59:59.9999999Z","9999-12-31T23:54:59","9999-12-31T23:59:59"],
    ["2024-03-01T00:00:00+00:00","2024-02-29T23:55:00","2024-03-01T00:05:00"]
  ]) assert.deepEqual([...page.contextBounds(value)],[from,to]);
  for(const value of [null,42,"2024-01-01T12:00:00","2024-02-30T12:00:00Z",
                       "2024-02-01T12:00:00+01:00","1600-12-31T23:59:59Z"])
    assert.equal(page.contextBounds(value),null);
});

test("timeline clocks keep each tick, including trailing zeroes", () => {
  for(const part of ["0000000","1234560","1234561","9999999"]){
    const instant="2026-03-12T23:59:59."+part+"Z";
    const clock=page.eventTime(instant);
    assert.ok(clock.includes('datetime="'+instant+'"'));
    assert.ok(clock.includes('aria-label="'+instant+'"'));
    assert.equal(clock.replace(/<[^>]+>/g,""), "23:59:59."+part);
  }
  assert.match(page.eventTime(null),/Undated/);
  assert.doesNotMatch(page.eventTime('"><img>'),/<img>/);
});

test("Lastlog2 WAL comparison labels escape stored evidence", () => {
  const details={"History view":"Committed WAL","History comparison":"<changed>","Other":"OMIT_TOKEN"};
  const html=page.eventLabel({kind:"Linux lastlog2",action:"Last login entry recorded",path:"Vale",
    name:"Vale",details:JSON.stringify(details)});
  assert.match(html,/Committed WAL/);
  assert.match(html,/&lt;changed&gt;/);
  assert.doesNotMatch(html,/Main database only|<changed>|OMIT_TOKEN/);
});

test("Lastlog2 labels keep the remote host separate and escape stored text", () => {
  const details={"PAM service":"<test>",Terminal:"pts&2","Remote host":"node.example",
    "Time status":"Nonpositive or out of range","Other":"OMIT_TOKEN"};
  const html=page.eventLabel({kind:"Linux lastlog2",action:"Last login entry recorded",path:"Vale",
    name:"Vale",details:JSON.stringify(details)});
  for(const literal of ["PAM · &lt;test&gt;","pts&amp;2","Remote · node.example",
                        "Nonpositive or out of range","Main database only"]) assert.ok(html.includes(literal));
  assert.doesNotMatch(html,/<test>|OMIT_TOKEN/);
});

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

test("paired Sysmon previews identify both accounts and only show access masks on event 10", () => {
  const data = {Provider:"Microsoft-Windows-Sysmon",Category:"Sysmon",Computer:"example.invalid",
                SourceUser:"A  B",TargetUser:"<target>",SourceProcessId:7,TargetProcessId:9,
                SourceImage:"source.exe",TargetImage:"target.exe",GrantedAccess:"0x1000"};
  const preview=(id,extra={})=>page.eventLabel({kind:"Windows events",path:data.TargetImage,action:"Observation",
    details:JSON.stringify({...data,"Event ID":id,...extra})});
  const html=preview(10);
  assert.match(html,/Source image source.exe.*Source PID 7.*Source user A  B.*Target PID 9.*Target user &lt;target&gt;/);
  assert.match(html,/GrantedAccess 0x1000.*Host example.invalid/);
  assert.doesNotMatch(html, /<target>|Target image target.exe/);
  assert.doesNotMatch(preview(8), /GrantedAccess/);
  assert.doesNotMatch(preview(10,{"Sysmon fields omitted":"SourceUser, GrantedAccess"}), /Source user A|0x1000/);
  assert.doesNotMatch(preview(10,{Channel:"Security"}), /Source user|Target user/);
});

test("task previews keep queue, running, engine and child roles separate", () => {
  const data = {Category:"Task",Provider:"Microsoft-Windows-TaskScheduler",Computer:"example.invalid",
                RunningTaskInstanceId:"current",QueuedTaskInstanceId:"next",TaskInstanceId:"prior",
                EnginePID:9,Execution_ProcessID:10,ProcessID:11,ResultCode:0};
  const preview = (code,extra={})=>page.eventLabel({kind:"Windows events",path:"Task",action:"Reference",
    details:JSON.stringify({...data,"Event ID":code,...extra})});
  assert.match(preview(324), /Host example.invalid.*Running current.*Queued next/);
  assert.doesNotMatch(preview(324), /prior|PID|Result/);
  assert.doesNotMatch(preview(324,{"Task fields omitted":"RunningTaskInstanceId"}), /Running current/);
  assert.match(preview(322), /Running prior/);
  assert.doesNotMatch(preview(325), /Running/);
  assert.match(preview(129), /Task PID 11/);
  assert.doesNotMatch(preview(129), /Engine PID|10|prior/);
  assert.match(preview(201), /Instance prior.*Engine PID 9.*Result 0/);
  assert.doesNotMatch(preview(201,{Channel:"Security"}), /Instance|PID|Result/);
});

test("RDP previews retain separate server fields and reserve session IDs for session events", () => {
  const fields = {Category:"RDP", Provider:"Microsoft-Windows-TerminalServices-RemoteConnectionManager",
    Computer:"example.invalid", "Event ID":1149, Address:"192.0.2.4", User:"Example", DomainName:"LAB", SessionID:7};
  const preview = data=>page.eventLabel({kind:"Windows events",path:fields.User,action:"Authentication",
    details:JSON.stringify(data)});
  assert.match(preview(fields), /Domain LAB.*Client address 192.0.2.4.*Host example.invalid/);
  assert.doesNotMatch(preview(fields), /Session 7/);
  assert.doesNotMatch(preview({...fields,Channel:"Security"}), /Domain LAB/);
  const session = {...fields,"Event ID":25,Provider:"Microsoft-Windows-TerminalServices-LocalSessionManager"};
  assert.match(preview(session), /Session 7/);
  assert.match(preview({...session,DomainName:"<test>"}), /Domain &lt;test&gt;/);
});

test("failed target stays unknown even with a requester and no type", () => {
  const fields = {"Event ID":4625, TargetUserName:null, SubjectUserName:"Requester", LogonType:null,
                  Status:"0xc000006d", SubStatus:"0X00000000"};
  const {html,hint} = logon(fields, "Logon failed");
  assert.match(html, /Target account unavailable.*Source 192.0.2.4.*Status 0xc000006d.*SubStatus 0X00000000/);
  assert.doesNotMatch(html, /Requester/);
  assert.match(hint, /requesting session/);
  assert.doesNotMatch(logon({...fields,Status:"4294967296",SubStatus:"bad"}).html, /Status/);
  assert.doesNotMatch(logon({...fields,Provider:"Other"}).html, /Status|Target account unavailable/);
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
  assert.match(page.memoryClockContext({"Lifetime warning":"Exit < creation"}).join(""), /Exit &lt; creation/);
  assert.equal(page.memoryClockContext({Direction:"Not recorded"}).join(""), "Direction · Not recorded");
});

test("memory review shows only the selected citation with escaped roles and clocks", () => {
  const row = {kind:"Memory observations",memory:{PID:0,State:"<unknown>",Owner:"app.exe",
    "Recorded exit":"10:12:34", "Lifetime warning":"Exit < creation"},details:"excluded"};
  const summary = page.wallClockSummary(row);
  assert.match(summary, /PID 0/);
  assert.match(summary, /Exit &lt; creation/);
  const citation = page.reviewSource(row);
  assert.match(citation, /Recorded exit/);
  assert.match(citation, /app\.exe/);
  assert.doesNotMatch(summary + citation, /<unknown>|excluded/);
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

test("network direction requires the recorded initiation flag", () => {
  for (const value of [1, "true", "True"]) assert.equal(page.networkDirection(value), "Outbound");
  for (const value of [0, "false", "False"]) assert.equal(page.networkDirection(value), "Inbound");
  const network={Provider:"Microsoft-Windows-Sysmon", Category:"Sysmon", "Event ID":3, Initiated:true};
  assert.equal(page.networkLabels(network)[0], "Outbound");
  assert.equal(page.networkLabels({...network,Initiated_1:false})[0], "Direction unknown");
  assert.equal(page.networkLabels({...network,"Network fields omitted":"Initiated"})[0], "Direction unknown");
  for (const value of [undefined, null, "", -1, "yes", " true ", ["true"], [1]]) {
    assert.equal(page.networkDirection(value), "Direction unknown");
  }
  assert.equal(page.networkEndpoint("::1", 0), "[::1]:0");
  assert.equal(page.networkEndpoint("::1"), "::1");
  assert.equal(page.networkEndpoint(null, null), "Unknown");
});

test("transcript source panel displays both instants and escapes untrusted fields", () => {
  const offset = "18446744073709551615";
  const clock = {"Byte offset":offset, "Time basis":"<input>", "UTC candidates":[
    {UTC:"first", "UTC offset":"+11:00"}, {UTC:"second", "UTC offset":"+10:30"}
  ]};
  const html = page.reviewSource({kind:"PowerShell transcripts", clock});
  assert.ok(html.includes(offset));
  assert.ok(html.includes("&lt;input&gt;"));
  assert.doesNotMatch(html, /<input>|\[object Object\]/);
  assert.match(html, /first.*\+11:00\)\nsecond.*\+10:30/);
});

test("source panels retain firewall line and stream provenance with exact identifiers", () => {
  const digest="d".repeat(64);
  const firewall={"Byte offset":"9007199254740993","Record SHA-256":digest,"Time basis":"<local>"};
  const zone={"ZoneId":0,"Stream storage":"Resident","NTFS reference":"19:8"};
  const line=page.reviewSource({kind:"Firewall records",firewall,zone});
  assert.match(line,/9007199254740993/);
  assert.ok(line.includes(digest));
  assert.match(line,/&lt;local&gt;/);
  assert.doesNotMatch(line,/<local>|ZoneId/);
  const stream=page.reviewSource({kind:"Zone.Identifier",firewall,zone});
  assert.match(stream,/ZoneId.*>0<.*Resident.*19:8/);
  assert.doesNotMatch(stream,/Record SHA-256/);
});

test("download labels preserve browser state independently of timing and redirect warnings", () => {
  const fields = {"Download state":"Interrupted", "Download time status":"<check>",
    "Redirect chain status":"Incomplete", "History view":"Main database"};
  const labels = page.browserLabels("Browser downloads", fields);
  assert.deepEqual([...labels], ["Browser state · Interrupted", "&lt;check&gt;", "Incomplete", "Main database"]);
  assert.deepEqual([...page.browserLabels("Browser visits", fields)], ["Main database"]);
  assert.match(page.browserExportWarning({activity:"download"}), /URLs and local paths/);
});

test("Defender labels distinguish reported actions, blocked settings and result codes", () => {
  const labels = page.defenderLabels({Category:"Defender", "Action Name":"Quarantine",
    "Status Code":0, "Error Code":"0x1", "Defender fields omitted":"Path"});
  assert.deepEqual([...labels], ["Reported action · Quarantine", "Status code 0", "Error code 0x1", "Omitted · Path"]);
  const clock = page.defenderLabels({Category:"Defender", "Detection Time status":"Unusable clock"});
  assert.deepEqual([...clock], ["Unusable clock"]);
  const blocked = page.defenderLabels({Category:"Defender", "Blocked exclusion":"example"});
  assert.deepEqual([...blocked], ["Blocked exclusion · example"]);
});

test("Mach-O protections preserve separate raw words and warn on unknown flags", () => {
  const fields={initprot:"0x00000005",initial_rwx:"r-x",maxprot:"0x80000007",maximum_rwx:null,
    protection_warning:"Check <raw> bits"};
  const html=page.segmentProtection(fields);
  assert.match(html,/Initial · r-x · 0x00000005/);
  assert.match(html,/Maximum · Unresolved · 0x80000007/);
  assert.match(html,/Check &lt;raw&gt; bits/);
  assert.doesNotMatch(html,/ELF|rwx|<raw>/);
  assert.equal(page.segmentProtection({}),"");
  assert.match(page.machProtectionNote({Layout:"Mach-O core · arm64"}),/not indexed/);
  assert.equal(page.machProtectionNote({Layout:"LiME v1"}),"");
  const map={file_size:"12",coverage:{"Address role":"Virtual address","Mach-O protections":"LC_SEGMENT_64"},
    segments:[{...fields,segment:1,address_start:"0x1000",address_end:"0x1003",mapped_start:"0x1000",
      header_offset:"32",file_offset:"8",file_bytes:"4"}]};
  const result=page.memoryRange(map,"address","0xfff","2");
  assert.equal(result.parts[0].maxprot,null);
  assert.equal(result.parts[1].maxprot,fields.maxprot);
  assert.equal(result.parts[1].initial_rwx,"r-x");
  assert.match(page.memoryByte(map,"offset","8"),/0x1000.*Initial · r-x.*Maximum · Unresolved/);
});

test("Mach-O addresses distinguish declared extents, missing bytes and actual offsets", () => {
  const map={file_size:"514",coverage:{"Address role":"Virtual address","Mach-O command index SHA-256":"abc"},
    segments:[{segment:1,address_start:"0x1000",address_end:"0x1003",mapped_start:"0x1002",
      header_offset:"32",file_offset:"512",file_bytes:"2",high_vm:true,command_index:0,
      segment_flags:"0x00000005",declared_file_offset:"512",declared_file_bytes:"2"}]};
  const span=page.memoryRange(map,"address","0xfff","5");
  assert.equal(span.parts[0].command_index,null);
  assert.equal(span.parts[1].command_index,0);
  assert.equal(span.parts[1].file_offset,null);
  assert.equal(span.parts[2].file_offset,"512");
  assert.match(page.memoryByte(map,"address","0x1000"),/Unbacked.*Command index 0 at offset 32.*SG_HIGHVM · SG_NORELOC/s);
  assert.match(page.memoryByte(map,"offset","513"),/File offset 513.*Declared file offset 512/s);
  assert.match(page.memoryRangeCSV(span),/command_index_sha256,part_number/);
  assert.match(page.captureRangeResult({...span.selection,parts:span.parts}),/LC_SEGMENT_64.*Command index 0/);
  assert.doesNotMatch(page.machCommandHTML({...span.parts[1],segment_flags:"<raw>"}),/<raw>/);
});

test("Map lookup handles exact physical and virtual addresses without rounding", () => {
  const map={file_size:"9007199254741000",coverage:{"Address role":"Virtual address"},segments:[
    {segment:1,address_start:"0xffff800000000000",address_end:"0xffff800000000043",
     mapped_start:"0xffff800000000040",file_offset:"9007199254740993",file_bytes:"4"},
    {segment:2,address_start:"0x1234",address_end:"0x4567",file_offset:null,mapped_start:null,file_bytes:"0"}
  ]};
  const lookup=(by,raw)=>page.memoryByte(map,by,raw);
  assert.match(lookup("address","0xffff800000000043"),/File offset 9007199254740996$/);
  assert.match(lookup("offset","9007199254740994"),/0xffff800000000041/);
  assert.match(lookup("offset","0"),/Outside file-backed/);
  assert.match(lookup("offset",map.file_size),/Outside capture/);
  assert.match(lookup("address","0xffff80000000003f"),/Unbacked/);
  assert.match(lookup("address","0X1234"),/Unbacked/);
  assert.match(lookup("address","0xffff800000000044"),/Outside declared/);
  assert.match(lookup("address","18446744073709551616"),/exceeds/);
  for(const bad of ["","1.0","1e5","0x", "-12","12 "]) assert.match(lookup("address",bad),/Enter/);
  map.segments.push(map.segments[0]);
  assert.match(lookup("offset","9007199254740995"),/Ambiguous/);
});

test("Shutdown time labels escape settings and show replay information once", () => {
  const details={"Control set":"<untrusted>", "Time status":"Unset","Registry view":"Replayed"};
  const label=page.eventLabel({kind:"Windows shutdown clock",entity:"registry:1:0",
    path:"ShutdownTime",action:"ShutdownTime value recorded",details:JSON.stringify(details)});
  assert.match(label,/&lt;untrusted&gt; · Unset · Replayed/);
  assert.equal(label.split("Replayed").length,2);
  assert.doesNotMatch(label,/<untrusted>/);
});

test("OS version labels preserve conflicts, zero revisions and untrusted text", () => {
  const row=(kind,fields)=>page.eventLabel({kind,path:"Demo",action:"Declared",details:JSON.stringify(fields)});
  const windows=row("Windows OS version",{DisplayVersion:"<b>demo</b>",CurrentBuild:"01234",
    CurrentBuildNumber:"1235",UBR:0});
  for(const marker of ["Build values differ","CurrentBuild 01234","CurrentBuildNumber 1235","UBR 0","&lt;b&gt;"])
    assert.ok(windows.includes(marker),marker);
  assert.ok(!windows.includes("<b>") && !windows.includes("1235.0"));
  assert.match(row("macOS system version",{"Product version":"14.2","Build version":"23X001"}),/Version 14\.2 · Build 23X001/);
  assert.match(row("Linux OS release",{"Distribution ID":"example","Version ID":"02.5"}),/ID example · Version 02\.5/);
});

test("Source review buttons require a safe indexed ID and escape untrusted paths", () => {
  for(const id of [null, 0, -1, true, 1.5, "1", 2**53])
    assert.equal(page.sourceReview({id,n:2,path:"file"}),"");
  assert.equal(page.sourceReview({id:3,n:0,path:"empty"}),"");
  assert.match(page.sourceReview({id:"9007199254740993",n:2}),/data-review-source="9007199254740993"/);
  assert.equal(page.sourceReview({id:"9223372036854775808",n:2}),"");
  const html=page.sourceReview({id:42,n:2,path:'"><script>bad</script>'});
  assert.match(html,/data-review-source="42"/);
  assert.match(html,/Review source 42/);
  assert.doesNotMatch(html,/<script>/);
});

test("Memory ranges keep unmapped bytes separate and exact above 2^53", () => {
  const map={source:'=a,"b"',file_size:"9007199254740997",coverage:{"Address role":"Virtual address"},
    segments:[{segment:1,address_start:"0xfffffffffffffff8",address_end:"0xffffffffffffffff",
      high_vm:true,mapped_start:"0xfffffffffffffffc",file_offset:"9007199254740993",file_bytes:"4"}]};
  const result=page.memoryRange(map,"address","0xfffffffffffffff6","10");
  assert.equal(result.selection.end,"0xffffffffffffffff");
  assert.equal(result.selection.file_backed_bytes,"4");
  assert.deepEqual(Array.from(result.parts,p=>p.status),["Outside declared ranges","Unbacked","File-backed"]);
  assert.equal(result.parts[1].file_offset,null);
  assert.equal(result.parts[2].file_end,"9007199254740996");
  const reverse=page.memoryRange(map,"offset","9007199254740992","0x6");
  assert.deepEqual(Array.from(reverse.parts,p=>p.status),["Outside file-backed segments","File-backed","Outside capture"]);
  assert.equal(reverse.parts[1].address_end,result.selection.end);
  assert.match(page.memoryRangeCSV(reverse),/"'=a,""b"""/);
  assert.throws(()=>page.memoryRange(map,"address",result.selection.end,"2"),/64 bits/);
  for(const n of ["0","0x0","", "1.5"," 9","123\n","0x10000000000000000"])
    assert.throws(()=>page.memoryRange(map,"address","0",n));
});

test("UTC comparison keeps the signed nanosecond at second and epoch boundaries", () => {
  const a={time:"2024-12-31T23:59:59.999999999Z",unix_ns:"1735689599999999999",sha256:"a".repeat(64),locator:"1"};
  const b={time:"2025-01-01T00:00:00.0000000Z",unix_ns:"1735689600000000000",sha256:"b".repeat(64),locator:"2"};
  const compare=page.compareReadings;
  assert.equal(compare(a,b).difference_seconds,"+0.000000001");
  assert.equal(compare(b,a).difference_seconds,"-0.000000001");
  const tie=compare(a,{...a,sha256:a.sha256.toUpperCase()});
  assert.equal(tie.difference_seconds,"0.000000000");
  assert.match(tie.warnings.join(" "),/cannot establish event order.*Matching source hashes/);
  assert.equal(compare({...a,unix_ns:"-1"},{...b,unix_ns:"0"}).difference_seconds,"+0.000000001");
  for(const invalid of [{time:null},{unix_ns:null},{unix_ns:0},{unix_ns:"1.5"},{unix_ns:"1".repeat(22)}]){
    const unresolved=compare(a,{...b,...invalid});
    assert.equal(unresolved.difference_seconds,null);
    assert.match(unresolved.warnings.join(" "),/Unresolved/);
  }
});

test("UTC pair downloads keep citations, omit targets and notes, and guard spreadsheet cells", () => {
  const row={case_index:0,case_title:" @title",id:1,time:"1969-12-31T23:59:59.999999999Z",
    kind:"test",action:"-formula",source:'=src,"test"',locator:"offset 2",sha256:"invalid",
    path:"PRIVATE",note:"PRIVATE",details:"PRIVATE",historical_path:"PRIVATE"};
  const clock={unix_ns:"-1",hash_scope:"Source SHA-256",fields:{"Time basis":"Unix UTC"}};
  const a=page.readingForComparison(row,clock);
  const b=page.readingForComparison({...row,case_index:1,time:"1970-01-01T00:00:00.0000000Z",locator:null},
    {...clock,unix_ns:"0"});
  const result=page.compareReadings(a,b);
  assert.equal(a.case,"A");
  assert.equal(b.case,"B");
  assert.equal(a.sha256,null);
  assert.match(result.warnings.join(" "),/hash is missing.*locator is missing/);
  const csv=page.timeComparisonCSV(result);
  assert.doesNotMatch(csv+JSON.stringify(result),/PRIVATE/);
  for(const literal of ["' @title","'-formula",'"\'=src,""test"""',",-1,",",+0.000000001,","Source SHA-256","Unix UTC"]){
    assert.ok(csv.includes(literal),literal);
  }
  assert.ok(page.timeComparisonCSV(page.compareReadings(b,a)).includes(",-0.000000001,"));
});

test("Mac save forwards one bounded selection and never retries failures as downloads", async () => {
  const messages=[],status={};
  let busy=false,finish;
  const controls={
    querySelector(){return status;},
    getAttribute(){return String(busy);},
    setAttribute(){busy=true;},
    removeAttribute(){busy=false;}
  };
  page.Blob=Blob;
  page.window.webkit={messageHandlers:{saveSelection:{postMessage(body){
    messages.push(body);
    return new Promise(resolve=>{finish=resolve;});
  }}}};
  try{
    const send=text=>page.downloadLocal("time-comparison","json",text,controls);
    await send("Ω".repeat(8*1024*1024+1));
    assert.match(status.textContent,/exceeds 16 MiB/);
    assert.equal(messages.length,0);
    const first=send("one");
    await send("two");
    assert.equal(messages.length,1);
    assert.equal(messages[0].text,"one");
    finish(true);
    await first;
    assert.equal(status.textContent,"Selection saved.");
    assert.equal(busy,false);
    page.window.webkit.messageHandlers.saveSelection.postMessage=()=>{throw Error("OMIT");};
    await send("three");
    assert.match(status.textContent,/Could not save/);
    assert.doesNotMatch(status.textContent,/OMIT/);
    assert.equal(busy,false);
  }finally{
    delete page.window.webkit;
    delete page.Blob;
  }
});

test("Privacy settings separate the stored decision from a modification and escape service labels", () => {
  const row = {kind:"macOS privacy settings", action:"Privacy setting recorded", path:"org.example.viewer"};
  const label = page.eventLabel({...row, details:JSON.stringify({"TCC service":"<service>","Client bundle ID":row.path,
    "Stored decision":"Allowed","Client form":"Bundle identifier","Time status":"Row modified"})});
  assert.match(label,/Stored · Allowed/);
  assert.match(label,/Row modified/);
  assert.match(label,/&lt;service&gt;/);
  assert.doesNotMatch(label,/<service>/);
});

test("ELF32 lookup bounds apply to virtual addresses and preserve the final byte", () => {
  const map={coverage:{Layout:"ELF32 core · ARM"}, file_size:"8192", segments:[
    {segment:1, address_start:"0xfffff000", address_end:"0xffffffff", file_offset:"4096",
      file_bytes:"4096", mapped_start:"0xfffff000", p_paddr:"0x0", permissions:"r--"}
  ]};
  const at=(start,count)=>page.memoryRange(map,"address",start,count);
  assert.equal(at("0xfffff000","4096").parts[0].file_end,"8191");
  assert.equal(at("4294967295","1").parts[0].file_offset,"8191");
  assert.throws(()=>at("0xffffffff","2"),/ELF32 virtual addresses/);
  assert.match(page.memoryByte(map,"address","4294967296"),/0xffffffff/);
  assert.equal(page.memoryRange(map,"offset","4294967296","1").parts[0].status,"Outside capture");
  map.coverage.Layout="ELF64 core · x86_64";
  assert.equal(at("0xffffffff","2").parts[1].status,"Outside declared ranges");
});

test("Prefetch separates retained slots from recorded counts and keeps untrusted labels inert", () => {
  const labels=page.prefetchLabels({"Run slot":8, "Run count":0, "FILETIME status":"<untrusted>"}).join(" ");
  assert.match(labels,/Slot 8/);
  assert.match(labels,/Recorded count 0/);
  for(const [review,label] of [["One candidate","Candidate path"],["Multiple paths","Ambiguous paths"],
                              ["Unicode mismatch","Unicode mismatch"],["Invalid filename section","Invalid filename section"]]){
    const text=page.prefetchLabels({"Path review":review,"Candidate executable path":"PRIVATE"}).join(" ");
    assert.equal(text,label);
  }
  assert.equal(page.prefetchLabels({"Path review":"<untrusted>"}).length,0);
  assert.match(labels,/&lt;untrusted&gt;/);
  assert.doesNotMatch(labels,/<untrusted>/);
});

test("profile event labels escape stored text and retain code zero and exact record IDs", () => {
  const details={"Event ID":10000, "Record ID":Number("9007199254740993"), Computer:"<host>", Category:"Network profile",
    "Profile GUID":"<bad>", "Category code":0, "Profile fields omitted":"Name"};
  const html=page.eventLabel({kind:"Windows events", action:"Network profile connected", path:"Example",
    locator:"EVTX record 9007199254740993 · event 10000", details:JSON.stringify(details)});
  for(const value of ["Host &lt;host&gt;","GUID &lt;bad&gt;","Category code 0","Omitted · Name","Record 9007199254740993"])
    assert.ok(html.includes(value),value);
  assert.doesNotMatch(html,/<host>|<bad>/);
  assert.equal(page.profileEventLabels({...details, Category:"Service"}).length,0);
});

test("Bitmap runs preserve clear bits, zero positions and exact page citations", () => {
  const coverage={"Bitmap bits":"4",Layout:"Windows bitmap dump · x64","Address role":"Physical address"};
  const map={file_size:"20480",coverage,segments:[
    {segment:1,address_start:"0x0",address_end:"0xfff",file_bytes:"0",header_offset:"8248",
     bitmap_bit:"0",base_page:"0",page_count:"1",file_offset:null,mapped_start:null},
    {segment:2,address_start:"0x1000",address_end:"0x2fff",file_bytes:"8192",header_offset:"8248",
     bitmap_bit:"1",base_page:"1",page_count:"2",file_offset:"12288",mapped_start:"0x1000"},
    {segment:3,address_start:"0x3000",address_end:"0x3fff",file_bytes:"0",header_offset:"8248",
     bitmap_bit:"3",base_page:"3",page_count:"1",file_offset:null,mapped_start:null}]};
  const result=page.memoryRange(map,"address","0x0","0x4001");
  const [first,stored,last,outside]=result.parts;
  assert.equal(page.memoryOffsetLabel(coverage),"Bitmap byte offset");
  assert.equal(result.continuity.unbacked_bytes,"8192");
  assert.equal(first.file_offset,null);
  assert.match(page.dumpRunLines(first),/Start bit 0/);
  assert.equal(stored.file_offset,"12288");
  assert.equal(last.bitmap_bit,"3");
  assert.equal(outside.bitmap_bit,null);
  assert.doesNotMatch(page.dumpRunLines({...last,bitmap_bit:"<bad>"}),/<bad>/);
});

test("Windows physical page runs preserve descriptor offsets, page zero and gaps", () => {
  const map={file_size:"16384",coverage:{"Address role":"Physical address",Layout:"Windows complete dump · x64"},
    segments:[{segment:1,header_offset:"152",address_start:"0x0",address_end:"0xfff",file_offset:"8192",
      file_bytes:"4096",mapped_start:"0x0",base_page:"0",page_count:"1"},
      {segment:2,header_offset:"168",address_start:"0x3000",address_end:"0x3fff",file_offset:"12288",
      file_bytes:"4096",mapped_start:"0x3000",base_page:"3",page_count:"1"}]};
  const [first,gap,last]=page.memoryRange(map,"address","0xfff","8194").parts;
  assert.equal(first.base_page,"0");
  assert.equal(gap.base_page,null);
  assert.equal(gap.file_offset,null);
  assert.equal(last.header_offset,"168");
  assert.equal(last.file_offset,"12288");
  assert.equal(page.dumpRunLines(gap),"");
  assert.match(page.dumpRunLines(first),/base page 0/);
  assert.doesNotMatch(page.dumpRunLines({...last,page_count:"<bad>"}),/<bad>/);
});

test("ELF load citations keep slot zero, exact alignment and an unmapped p_offset separate", () => {
  const map={file_size:"8192",coverage:{Layout:"ELF64 core · x86_64","ELF table offset":"64"},segments:[
    {segment:1,program_header_index:0,header_offset:"64",address_start:"0x1000",address_end:"0x1fff",
     file_bytes:"0",mapped_start:null,file_offset:null,p_offset:"4096",p_align:"9223372036854775808"},
    {segment:2,program_header_index:2,header_offset:"176",address_start:"0x3000",address_end:"0x3fff",
     file_bytes:"4096",mapped_start:"0x3000",file_offset:"4096",p_offset:"4096",p_align:"1"}
  ]};
  const result=page.memoryRange(map,"address","0xfff","0x3001");
  const [gap,empty,,backed]=result.parts;
  assert.equal(gap.program_header_index,null);
  assert.equal(empty.file_offset,null);
  assert.equal(empty.p_offset,"4096");
  assert.equal(backed.program_header_index,2);
  assert.match(page.elfLoadLines(empty),/Header index 0/);
  assert.match(page.elfLoadLines(empty),/9223372036854775808/);
  assert.match(page.memoryRangeCSV(result),/program_header_index,p_offset,p_align/);
  assert.match(page.memoryByte(map,"address","4096"),/Header index 0 · Unbacked/);
  assert.match(page.memoryByte(map,"offset","4096"),/Header index 2/);
  assert.match(page.elfLoadNote({Layout:map.coverage.Layout}),/not indexed/);
  assert.equal(page.elfLoadLines({}),"");
  assert.doesNotMatch(page.elfLoadLines({...empty,p_offset:"<untrusted>"}),/<untrusted>/);
});

test("Map checks distinguish older cases and never render untrusted status text", () => {
  assert.match(page.memoryMapCheck({"Map check":"Checksum matched"}),/Map checksum matched/);
  assert.match(page.memoryMapCheck({"Map check":"Structure only"}),/Structure only/);
  assert.doesNotMatch(page.memoryMapCheck({"Map check":"<tag>"}),/<tag>/);
  const html=page.coverageSource({kind:"Memory observations",memory_map_error:true,
    path:"<synthetic>.dmp",sha256:"0123",n:0,issues:0,bytes:1024});
  assert.match(html,/Memory map unavailable/);
  assert.match(html,/&lt;synthetic&gt;/);
  assert.doesNotMatch(html,/Review segments|Map only|Checksum matched/);
});

test("Capture checks need a managed view and keep verdicts, hashes and downloads scoped", () => {
  assert.equal(page.captureCheckControls(),"");
  page.location.pathname="/token/view/case-id/";
  assert.match(page.captureCheckControls(),/Start verification/);
  page.location.pathname="/";
  const html=page.captureCheckResult({result:"Map differs",case_sha256:"<bad>",segments:2,
    layout:"<script>",checked_utc:"<date>",case_bytes:"275",capture_sha256_check:"Matched",
    segment_check:"Different"},"job&unsafe");
  assert.match(html,/saved map disagrees/);
  assert.match(html,/job=job%26unsafe/);
  assert.match(html,/Segment headers · Different/);
  assert.doesNotMatch(html,/<bad>|<date>|<script>/);
});

test("Flat verification offers whole-file checks without mapped range claims", () => {
  assert.equal(page.captureCheckControls(null),"");
  page.location.pathname="/token/view/case-id/";
  const controls=page.captureCheckControls(null);
  page.location.pathname="/";
  assert.match(controls,/Only file size and SHA-256/);
  assert.doesNotMatch(controls,/hashRange|hashSelection|Range start/);
  const html=page.captureCheckResult({result:"Matched",segments:null,layout:"Unmapped input",
    source_id:1,case_sha256:"<bad>",case_bytes:"500",parser_platform:"<tag>",checked_utc:"time",
    capture_sha256_check:"Matched",segment_check:"Not applicable"},"local");
  assert.match(html,/No indexed map/);
  assert.match(html,/Source 1 · &lt;tag&gt; reader/);
  assert.doesNotMatch(html,/0 segments|Segment headers|<tag>|<bad>|undefined/);
});

test("Whole range digests require complete coverage and show escaped ordering metadata", () => {
  const span={axis:"file_offset",coverage:"Complete",file_backed_bytes:"3",requested_bytes:"3",
    start:"12",end:"14",range_order:"Increasing file offset",range_read:"<script>",range_sha256:"<digest>",parts:[]};
  const html=page.captureRangeResult(span);
  assert.match(html,/Whole range SHA-256/);
  assert.match(html,/Increasing file offset/);
  assert.match(html,/&lt;digest&gt;/);
  assert.doesNotMatch(html,/<script>|<digest>/);
  for(const coverage of ["Partial","No mapped bytes"]){
    const blocked=page.captureRangeResult({...span,coverage});
    assert.match(blocked,/Whole range SHA-256 withheld/);
    assert.doesNotMatch(blocked,/digest|wholeHash/);
  }
  assert.doesNotMatch(page.captureRangeResult({...span,range_sha256:undefined}),/Whole range/);
});

test("Verified memory parts keep wide coordinates, mark gaps and escape all fields", () => {
  const html=page.captureRangeResult({axis:"address",coverage:"Partial",file_backed_bytes:"2",requested_bytes:"3",
    start:"0xfffffffffffffffD",end:"0xffffffffffffffff",address_role:"<address>",offset_kind:"Descriptor offset",
    parts:[{segment:1,status:"File-backed",header_offset:"<script>",bytes:"2",part_sha256:"<payload>"},
      {status:"Unbacked",bytes:"1",part_sha256:null}]});
  assert.match(html,/0xffffffffffffffff/);
  assert.match(html,/2 of 3 bytes hashed/);
  assert.match(html,/No hash/);
  assert.match(html,/Descriptor offset &lt;script&gt;/);
  assert.doesNotMatch(html,/<script>|<payload>|<address>/);
  assert.equal(page.captureRangeResult(undefined),"");
  assert.match(page.captureRangeResult(null),/withheld/);
});

test("RecentDocs order stays key-local, safely escaped and absent for old cases", () => {
  const labels=data=>page.recentDocsLabels(data).join(" · ");
  const ranked={"RecentDocs list":"RecentDocs\\<item>", "MRU order":"Listed", "MRU position":2,
                "MRU slots":3, "MRUListEx byte offset":4, "MRU missing values":1};
  assert.equal(labels({}),"");
  assert.equal(labels(ranked),"RecentDocs\\&lt;item&gt; · MRU 2 of 3 · Missing references");
  assert.match(labels({"MRU order":"Not listed"}),/Outside MRU list/);
  for(const invalid of [{"MRU position":0},{"MRU slots":1},{"MRUListEx byte offset":8},
                        {"MRU order":"<bad>"},{"MRU position":"2"}]){
    assert.match(labels({...ranked,...invalid}),/Order unavailable/);
  }
});

test("Memory gaps preserve large counts, original offsets and escaped citations", () => {
  const data={scope:"all",offset:0,total:2,total_bytes:"18446744073709551612",offset_kind:"descriptor",
    coverage:{"Address role":"Virtual <address>"},
    intervals:[{kind:"between",bytes:"18446744073709551611",address_start:"0x3",address_end:"0xfffffffffffffffd",
      previous_segment:2,previous_header_offset:"18446744073709551610",next_segment:1,next_header_offset:"<bad>"},
      {kind:"unbacked",bytes:"1",segment:3,address_start:"0xffffffffffffffff",address_end:"0xffffffffffffffff",header_offset:"144"}]};
  const html=page.memoryGapHTML(data);
  assert.match(html,/18446744073709551612 bytes/);
  assert.match(html,/After Segment 2 · descriptor offset 18446744073709551610/);
  assert.match(html,/Before Segment 1 · descriptor offset &lt;bad&gt;/);
  assert.match(html,/Segment 3 · descriptor offset 144/);
  assert.doesNotMatch(html,/<address>|<bad>|Next gaps|Previous gaps/);
  assert.match(page.memoryGapHTML({...data,total:0,intervals:[]}),/No matching intervals/);
});

test("Host labels preserve role, suffix, spelling and escaped source text", () => {
  for(const value of ["DEMO.invalid.", "Lab_Node", "desk-21", "a".repeat(63)])
    assert.equal(page.validHostLabel(value),true);
  for(const bad of ["", ".","desk..", "x.y..", "Name ", "ø", "10.0.0.1", "localhost.", "none", "unknown.example",
                    "127", "a".repeat(64),"-a", "a-", "<desk>", "a?.example"])
    assert.equal(page.validHostLabel(bad),false);
  const label=(kind,data)=>page.hostLabelCaption({kind,details:JSON.stringify(data)});
  assert.equal(label("Windows events",{Computer:"Desk.Example",ClientName:"peer"}),"Event computer · Desk.Example");
  assert.equal(label("PowerShell transcripts",{Machine:"DESK"}),"Transcript machine · DESK");
  assert.equal(label("Linux authentication",{Computer:"<host>"}),"Authentication log · &lt;host&gt;");
  assert.equal(label("Linux hostname",{"Name role":"Static host name"}),"Configuration · Static host name");
});

test("timezone declarations distinguish signed bias from offsets and missing fields", () => {
  assert.equal(page.timezoneKind("Windows timezone settings"),true);
  assert.equal(page.timezoneKind("Linux timezone declaration"),true);
  assert.equal(page.timezoneKind("PowerShell transcripts"),false);
  assert.deepEqual([...page.timezoneLabels({"Control set":"ControlSet002","Bias (minutes)":-345,
    DynamicDaylightTimeDisabled:1})],["Configuration only","ControlSet002","Base bias -345 min",
    "Dynamic daylight time disabled"]);
  assert.deepEqual([...page.timezoneLabels({"Bias (minutes)":0})],["Configuration only","Base bias 0 min"]);
  assert.deepEqual([...page.timezoneLabels({Setting:"etc/timezone"})],["Configuration only","etc/timezone"]);
});

test("Range continuity requires consecutive addresses and offsets even across segment boundaries", () => {
  const segment=(i,base,offset,n)=>({segment:i,address_start:"0x"+base.toString(16),
    address_end:"0x"+(base+n-1n).toString(16),mapped_start:"0x"+base.toString(16),
    file_offset:String(offset),file_bytes:String(n)});
  const a=2n**53n+1n, f=a+12n;
  const map={file_size:String(f+17n),coverage:{"Address role":"Virtual address"},
    segments:[segment(1,a,f,2n),segment(2,a+2n,f+2n,3n),segment(3,a+5n,f+11n,5n)]};
  const lookup=(by,start,length)=>page.memoryRange(map,by,String(start),String(length));
  const full=lookup("address",a,5);
  assert.equal(full.continuity.mapping,"Contiguous");
  assert.equal(full.continuity.longest_end_part,2);
  assert.equal(full.continuity.longest_run_bytes,"5");
  const split=lookup("address",a,10);
  assert.equal(split.continuity.mapping,"Split");
  assert.equal(split.continuity.mapped_runs,2);
  assert.equal(split.continuity.first_jump_part,3);
  assert.equal(split.continuity.longest_start_part,1);
  assert.match(page.memoryContinuityHTML(split),/data-jump="3">First file offset jump · <span>Part 3<\/span>/);
  const offset=lookup("offset",f,18);
  assert.equal(offset.continuity.mapping,"Partial");
  assert.equal(offset.continuity.outside_capture_bytes,"1");
  assert.equal(offset.continuity.outside_segments_bytes,"7");
  assert.equal(offset.continuity.first_unmapped_part,3);
  assert.equal(offset.continuity.first_jump_part,null);
  const missing=lookup("address",0,a);
  assert.equal(missing.continuity.mapping,"Unmapped");
  assert.equal(missing.continuity.outside_declared_bytes,String(a));
  assert.equal(missing.continuity.longest_start_part,null);
  assert.doesNotMatch(page.memoryContinuityHTML(missing),/Longest run/);
  assert.match(page.memoryRangeCSV(missing),/outside_capture_bytes,/);
  assert.match(page.memoryRangeCSV(missing),/part_number,status/);
});

test("Unix UID labels distinguish the recorded role and preserve PAM digits", () => {
  const labels=(kind,action,data)=>page.uidContext({kind,action},data).join(" / ");
  const listing=data=>labels("macOS local accounts","Local account listed",data);
  const account={"Recorded UID":"00042","Recorded GID":"0",UID:42,"Name count":2};
  assert.equal(listing(account),"Listed UID 00042 / Primary GID 0 / Undated setting / First short name only");
  assert.equal(listing({...account,"Recorded GID":"<script>"}),"");
  assert.equal(listing({...account,"Recorded UID":false}),"");
  const pam=data=>labels("Linux authentication","PAM session opened",data);
  assert.equal(pam({UID:"00042"}),"PAM session UID 00042");
  assert.equal(pam({UID:"0"}),"PAM session UID 0");
  const by={"PAM by name":"Vale","PAM by UID":"00042","PAM by status":"Name and UID"};
  assert.equal(pam({UID:"0",...by}),"PAM session UID 0 / By Vale / By UID 00042");
  assert.equal(pam({...by,"PAM by name":"<img>"}),"");
  assert.equal(pam({"PAM by UID":"0","PAM by status":"UID only"}),"By UID 0");
  assert.equal(pam({"PAM by status":"Unresolved"}),"PAM by unresolved");
  for(const raw of ["UID 0","00","uid 00042","Vale-2"]) assert.ok(page.validPamBy(raw));
  for(const raw of ["UID 4294967295","UID -1","Name (uid=2)","<i>"]) assert.ok(!page.validPamBy(raw));
  for(const uid of ["4294967295","-1","٠","1.2",false,"<i>",["23"]])
    assert.equal(pam({UID:uid}),"");
  assert.equal(page.uidContext({kind:"Linux lastlog",action:"Last login slot recorded",
    locator:"Slot 42 · byte offset 12264"},{UID:42})[0],"Slot 42 · byte offset 12264");
  assert.equal(pam({UID:"42",Computer:"<example>"}),"PAM session UID 42 / Host &lt;example&gt;");
  assert.equal(page.uidContext({kind:"Linux authentication",details:"{"}).length,0);
  const task=data=>labels("Memory observations","Linux memory task observed",data);
  assert.equal(task({Platform:"Linux",UID:42,EUID:0}),"Task UID 42 / EUID 0");
  assert.equal(task({Platform:"Linux",EUID:42}),"");
  assert.equal(task({Platform:"macOS",UID:42}),"");
  assert.equal(task({Platform:"Linux",UID:42,EUID:"<script>"}),"Task UID 42");
});

test("Windows process context identifies the recorded view and exit separately", ()=>{
  const label=(method,exit)=>page.memoryClockContext({Process:"worker.exe","CSV method":method,
    "Exit evidence":exit,Args:"OMIT_ARGS"}).join(" / ");
  assert.equal(label("psscan","Recorded exit"),"Pool scan · may be stale / Exit recorded");
  assert.equal(label("pslist","No exit recorded"),"pslist");
  assert.equal(label("pstree","<i>"),"pstree");
  assert.equal(label("<i>","Recorded exit"),"");
});

test("Linux task IDs keep zero, missing and reserved IDs separate", ()=>{
  for(const raw of ["same","Different","incomplete","uid 0042","EUID 0","GID 4294967294","EGID 1"])
    assert.ok(page.validTaskIds(raw));
  for(const raw of ["","all","42","PID 0","EUID 4294967295","uid -1","gid ０","uid 0x10"])
    assert.equal(page.validTaskIds(raw),false);
  const row={kind:"Memory observations",action:"Linux memory task observed"};
  const labels=d=>page.uidContext(row,{Platform:"Linux","CSV method":"pslist",...d}).join(" / ");
  assert.equal(labels({UID:7,EUID:0,GID:1,EGID:1}),"Task UID 7 / EUID 0 / GID and EGID 1");
  assert.equal(labels({EUID:0,GID:4294967295,EGID:"<img>"}),"Task UID unavailable / EUID 0 / GID reserved / EGID unavailable");
});

test("ext4 ownership labels require the stored high and low ID words", () => {
  const data={"Creator OS code":0,"Owner UID":2147549226,"UID low (+2)":42,"UID high (+120)":32769,
    "Group GID":0,"GID low (+24)":0,"GID high (+122)":0};
  assert.equal(page.ext4OwnerContext(data).join(" / "),"Snapshot / Owner UID 2147549226 / Group GID 0");
  assert.equal(page.ext4OwnerContext({...data,"Creator OS code":1})[0],"Ownership unavailable");
  assert.equal(page.ext4OwnerContext({})[0],"Ownership unavailable");
  for(const value of [42,"2147549226","<script>",false,null])
    assert.doesNotMatch(page.ext4OwnerContext({...data,"Owner UID":value}).join(),/UID|script/);
  for(const text of ["UID 0","gid 42","UID 4294967294"]) assert.ok(page.validOwner(text));
  for(const text of ["42","uid 4294967295","UID -1","uid ４２","GID 3.5"]) assert.ok(!page.validOwner(text));
});

test("APFS inode labels use little-endian bytes and keep directory clocks separate", () => {
  const data={"Owner UID":2147549226,"UID bytes (+72)":"2a000180","Group GID":0,"GID bytes (+76)":"00000000"};
  assert.equal(page.apfsOwnerContext(data).join(" / "),"Stored inode / Owner UID 2147549226 / Group GID 0");
  assert.equal(page.apfsOwnerContext({})[0],"Ownership unavailable");
  for(const value of [42,"2147549226",false,null,"<script>"])
    assert.doesNotMatch(page.apfsOwnerContext({...data,"Owner UID":value}).join(),/UID|script/);
  assert.doesNotMatch(page.apfsOwnerContext({...data,"UID bytes (+72)":"8001002a"}).join(),/UID/);
  const row={kind:"macOS APFS metadata",action:"APFS metadata change time"};
  assert.ok(page.apfsInodeClock(row));
  assert.ok(!page.apfsInodeClock({...row,action:"APFS directory entry added"}));
  assert.ok(!page.apfsInodeClock({...row,kind:"Linux ext4 metadata"}));
});

test("Journal v3 labels preserve stored bytes, separate sentinel IDs and escape source fields", () => {
  const id="0800000000000300abcdef0123456789", parent="05000000000001000000000000000000";
  const row={kind:"USN Journal",entity:"usn3:1:"+id,action:"Rename · old name",path:"a.txt",
    details:JSON.stringify({"USN version":"3.0","File ID bytes":id,"Parent ID bytes":parent})};
  const text=page.eventLabel(row,true);
  for(const field of ["USN v3.0",id,"Parent "+parent]) assert.ok(text.includes(field));
  assert.doesNotMatch(text,/NTFS/);
  const invalid=page.eventLabel({...row,entity:"usn3:1:row-0",
    details:JSON.stringify({"USN version":"3.<x>","Parent ID bytes":"<img>","ID status":"unusable"})},true);
  assert.match(invalid,/Ungrouped/);
  assert.doesNotMatch(invalid,/<img>|<x>/);
});

test("Packet labels distinguish clockless captures, exact nanoseconds and older unresolved clocks", () => {
  const label=fields=>page.eventLabel({kind:"Packet capture",path:"example.invalid",action:"DNS request",
    details:JSON.stringify(fields)},false);
  const row=label({"Capture block":"pcapng simple",Interface:"0:0","Time status":"No timestamp"});
  assert.match(row,/pcapng simple · Interface 0:0 · No timestamp/);
  assert.match(label({"Ticks per second":"1000000000"}),/Nanosecond clock/);
  assert.doesNotMatch(label({"Time status":"Finer than 100 ns","Ticks per second":"1000000000"}),/Nanosecond clock/);
  assert.doesNotMatch(label({"Capture block":"<img>","Time status":"<script>"}),/<img>|<script>/);
});

test("CSV coverage separates skipped and unexamined data and escapes source names", () => {
  const r={status:"End of file",next_line:8,next_byte:"100",indexed:2,invalid:0,excluded:0,oversized:1};
  const source={kind:"Memory observations",id:7,n:2,path:'<img src=x> "x"',bytes:100,memory_csv:r};
  const render=changes=>page.memoryCSVReport({...source,memory_csv:{...r,...changes}});
  assert.match(render({}),/data-memory-source="7"/);
  assert.match(render({}),/Oversized <strong>1/);
  assert.doesNotMatch(render({}),/data-unresolved/);
  assert.match(render({unresolved:1}),/1<\/strong> indexed row has unresolved clocks/);
  assert.match(render({unresolved:2}),/data-memory-source="7" data-unresolved/);
  assert.doesNotMatch(render({unresolved:2}),/<img/);
  for(const unresolved of [3, -1, false, "1", null, 0.5])
    assert.match(render({unresolved}),/inconsistent/);
  assert.deepEqual([...page.memoryClockContext({"Creation time status":"Invalid clock",
    "Exit time status":"Zone unspecified","Inode modified time status":"<invalid>"})],
    ["Creation · Invalid clock","Exit · Zone unspecified","Inode modified · &lt;invalid&gt;"]);
  assert.doesNotMatch(render({status:"<script>"}),/<img|<script>/);
  assert.match(render({next_byte:"99"}),/inconsistent/);
  for(const bad of [{indexed:3},{next_byte:"1e3"},{invalid:-1},{next_line:0},{excluded:false}])
    assert.doesNotMatch(render(bad),/data-memory-source/);
  assert.equal(page.memoryCSVReport({...source,memory_csv:undefined}),"");
});

test("DHCP settings distinguish lease clocks from scheduled expiry and escape metadata", () => {
  const label=details=>page.eventLabel({kind:"Windows DHCP settings",action:"DHCP settings recorded",
    entity:"registry:1:1",path:"Client 192.0.2.14",details:JSON.stringify(details)},true);
  const dated=label({"Lease obtained (UTC)":"2026-03-12T08:00:00.0000000Z",
    "Scheduled expiry (UTC)":"2026-03-12T09:00:00.0000000Z",DhcpServer:"192.0.2.254"});
  assert.match(dated,/Lease obtained · Server 192\.0\.2\.254 · Scheduled expiry 2026-03-12 09:00:00 UTC/);
  const unresolved=label({Review:"DHCP disabled <test>",DhcpServer:"<input>"});
  assert.match(unresolved,/Obtained time unavailable/);
  assert.match(unresolved,/DHCP disabled &lt;test&gt;/);
  assert.doesNotMatch(unresolved,/registry:|<input>|Scheduled expiry/);
});

test("Windows bitmap byte lookup includes omitted pages and excludes undeclared tail bits", ()=>{
  const map={coverage:{"Bitmap bits":"10","Bitmap offset":"8248","Page bytes":4096},
    segments:[{base_page:"0",page_count:"7",file_offset:null},
              {base_page:"7",page_count:"2",file_offset:"12288"},
              {base_page:"9",page_count:"1",file_offset:null}]};
  assert.equal(page.dumpBitmapPages(map,8247n).length,0);
  assert.equal(page.dumpBitmapPages(map,8250n).length,0);
  assert.equal(page.dumpBitmapPages(map,8248n).at(-1).offset,"12288");
  const [first,last,...other]=page.dumpBitmapPages(map,8249n);
  assert.deepEqual({...first},{bit:"0",page:"8",address:"0x8000",offset:"16384"});
  assert.deepEqual({...last},{bit:"1",page:"9",address:"0x9000",offset:null});
  assert.equal(other.length,0);
});

test("LiME file offsets preserve full precision and never assign RAM to a header", ()=>{
  const start="9007199254740993",header={kind:"LiME header",segment:2,header_offset:start,
    file_offset:start,file_end:"9007199254741024",mapped_start:null,bytes:"32"};
  const map={file_size:"9007199254741026",coverage:{Layout:"LiME v1","Address role":"Physical address"},
    lime_fields:[["Version",4,7]],segments:[],file_regions:[header]};
  const label=page.memoryByte(map,"offset","9007199254740997");
  assert.match(label,/Version field · File offsets 9007199254740997–9007199254741000/);
  assert.match(label,/No physical address/);
  const [part]=page.memoryRange(map,"offset",start,"30").parts;
  assert.equal(part.region_segment,2);
  assert.equal(part.segment,null);
  assert.equal(part.region_header_offset,start);
  assert.match(page.coreRangePart(part,1),/For segment 2 · Full region 9007199254740993–9007199254741024/);
  const html=page.coreFileHTML({...map,scope:"headers",total:1,offset:0,total_bytes:"32",intervals:[header]});
  assert.match(html,/Structure only/);
  assert.match(html,/lime-file.json\?scope=headers/);
  assert.doesNotMatch(html,/virtual|PT_LOAD|PT_NOTE/i);
});

test("ELF file regions retain exact offsets, header zero and local-only exclusions", () => {
  const region={kind:"PT_NOTE",program_header_index:0,header_offset:"64",
    file_offset:"9007199254740993",file_end:"9007199254740995",bytes:"3"};
  const map={file_size:"9007199254741000",coverage:{Layout:"ELF64 core · x86_64"},segments:[
    {segment:1,address_start:"0x1000",address_end:"0x1003",mapped_start:"0x1000",file_offset:"4096",file_bytes:"4"}
  ],file_regions:[region]};
  assert.match(page.memoryByte(map,"offset",region.file_offset),/PT_NOTE.*Header index 0 at offset 64.*No virtual address/);
  assert.match(page.memoryByte(map,"offset",region.file_end),/No virtual address/);
  assert.match(page.memoryByte(map,"offset","9007199254740992"),/Outside file-backed/);
  assert.match(page.memoryByte(map,"address","0x1000"),/File offset 4096/);
  assert.doesNotMatch(JSON.stringify(page.memoryRange(map,"address","0x1000","2")),/file_regions/);
  const html=page.coreFileHTML({...map,scope:"notes",total:1,offset:0,total_bytes:"3",
    intervals:[{...region,kind:"<bad>",bytes:"<script>"}]});
  assert.match(html,/&lt;bad&gt;/);
  assert.match(html,/&lt;script&gt;/);
  assert.match(html,/0 · 64/);
  assert.match(html,/elf-file.csv\?scope=notes/);
  assert.doesNotMatch(html,/<script>|<bad>/);
});

test("Mach-O file view cites commands separately from mapped bytes and escapes fields", () => {
  const region={kind:"Note data",command_index:0,command_offset:"32",file_offset:"400",file_end:"415",bytes:"16"};
  const map={file_size:"513",coverage:{Layout:"Mach-O core · arm64"},segments:[
    {segment:1,address_start:"0x1000",address_end:"0x1000",mapped_start:"0x1000",file_offset:"512",file_bytes:"1"}
  ],file_regions:[region]};
  assert.match(page.memoryByte(map,"offset","415"),/Note data.*Command index 0 at offset 32.*No virtual address/);
  assert.match(page.memoryByte(map,"offset","416"),/Outside file-backed/);
  const html=page.coreFileHTML({...map,scope:"commands",total:1,offset:0,total_bytes:"40",
    intervals:[{...region,kind:"LC_NOTE",command_offset:"<script>",declared_file_offset:"<input>",declared_file_bytes:"1"}]});
  assert.match(html,/mach-file.csv\?scope=commands/);
  assert.match(html,/0 · &lt;script&gt;/);
  assert.match(html,/File offset &lt;input&gt; · 1 byte</);
  assert.doesNotMatch(html,/<script>|<input>|PT_LOAD|undefined/);
});

test("Core selection clips exact file bounds without mapping commands or leaking unselected rows", () => {
  const offset=2n**53n+5n;
  const map={file_size:String(offset+8n),coverage:{Layout:"Mach-O core · x86_64"},segments:[
    {segment:1,address_start:"0x1000",address_end:"0x1003",mapped_start:"0x1000",file_offset:String(offset+4n),file_bytes:"4"}
  ],file_regions:[
    {kind:"LC_THREAD",command_index:0,command_offset:"32",file_offset:"32",file_end:String(offset-1n)},
    {kind:"Note data",command_index:1,command_offset:"64",file_offset:String(offset),file_end:String(offset+3n)},
    {kind:"Segment data",command_index:2,command_offset:"104",file_offset:String(offset+4n),
     file_end:String(offset+7n),mapped_start:"0x1000",segment:1}
  ]};
  const result=page.memoryRange(map,"offset",String(offset+2n),"7");
  const [note,load,beyond]=result.parts;
  assert.equal(note.bytes,"2");
  assert.equal(note.region_offset,String(offset));
  assert.equal(note.address_start,null);
  assert.equal(load.address_start,"0x1000");
  assert.equal(beyond.region_kind,null);
  assert.equal(result.continuity.longest_start_part,2);
  assert.match(page.memoryRangeCSV(result),/region_command_index,region_program_header_index,region_header_offset/);
  assert.doesNotMatch(JSON.stringify(result),/LC_THREAD|file_regions/);
  assert.match(page.coreRangePart(note,1),/Command 1 at offset 64 · Full region/);
  assert.match(page.coreRegionCitation({...note,region_command_index:null,region_program_header_index:0}),/Program header 0/);
  assert.doesNotMatch(page.coreRangePart({...note,region_kind:"<tag>",region_header_offset:"<bad>"},1),/<tag>|<bad>/);
  assert.match(page.captureRangeResult({parts:[note],axis:"file_offset",start:"1",end:"2",requested_bytes:"2",
    file_backed_bytes:"0",coverage:"No mapped bytes"}),/Note data.*Command 1 at offset 64.*No hash/);
  assert.throws(()=>page.memoryRange(map,"offset","1","1"),/Incomplete file region/);
  map.file_regions[2].segment=3;
  assert.throws(()=>page.memoryRange(map,"offset",String(offset+4n),"1"),/Inconsistent mapped/);
});

test("A late memory map response keeps focus on the analyst's next control", async () => {
  let click,finish;
  const document={body:{}}, status={focus(){document.activeElement=this;}};
  const input={}, other={}, toggle={setAttribute(){}};
  const rows={querySelector:sel=>sel==="[tabindex]"?status:null};
  const panel={firstElementChild:toggle,lastElementChild:rows,querySelector:()=>({}),
    hasAttribute:()=>false,setAttribute(){},removeAttribute(){}};
  const button={dataset:{map:"0"},closest:()=>panel};
  const context={document,esc:String,num:String,api:()=>new Promise(resolve=>{finish=resolve;}),
    $:()=>({addEventListener:(event,handler)=>{if(event==="click") click=handler;}})};
  runInNewContext(readFileSync(join(__dirname, "../strata/static/memory-map.js"), "utf8"),context);
  for(const next of [input,other,button,document.body]){
    document.activeElement=button;
    const update=click({target:{closest:()=>button}});
    document.activeElement=next;
    finish({segments:[],total:0,offset:0,coverage:{Layout:"Bitmap"}});
    await update;
    assert.equal(document.activeElement,next===input||next===other?next:status);
    assert.match(rows.innerHTML,/Review address gaps/);
  }
});

test("Minidump coverage preserves entry zero, opaque types, descriptor offsets and selected bounds", () => {
  const other={kind:"Other stream",directory_index:0,directory_offset:"32",stream_type:4294967295,
    file_offset:"508",file_end:"511",bytes:"4"};
  const memory={kind:"Memory data",directory_index:1,directory_offset:"44",stream_type:5,
    file_offset:"512",file_end:"512",bytes:"1",segment:1,mapped_start:"0x1000",mapped_end:"0x1000",descriptor_offset:"100"};
  const map={file_size:"513",coverage:{Layout:"Minidump · MemoryListStream","Minidump directory SHA-256":"a".repeat(64)},
    segments:[{segment:1,address_start:"0x1000",address_end:"0x1000",mapped_start:"0x1000",header_offset:"100",
      file_offset:"512",file_bytes:"1"}],file_regions:[other,memory]};
  assert.match(page.memoryByte(map,"offset","511"),/Other stream.*Entry index 0 at offset 32.*Type 4294967295.*No virtual address/);
  const range=page.memoryRange(map,"offset","511","3"), [a,b,c]=range.parts;
  assert.equal(a.address_start,null);
  assert.equal(a.region_directory_index,0);
  assert.match(page.coreRegionCitation(a),/Entry 0 at offset 32.*Type 4294967295.*Full region 508–511/);
  assert.match(page.coreRangePart(b,2),/Entry 1 at offset 44.*Type 5.*Descriptor offset 100/);
  assert.equal(c.region_stream_type,null);
  assert.equal(c.status,"Outside capture");
  assert.match(page.memoryRangeCSV(range),/directory_sha256.*region_directory_index,region_stream_type/);
  const html=page.coreFileHTML({...map,scope:"streams",total:1,offset:0,total_bytes:"4",
    intervals:[{...other,stream_type:"<bad>",directory_offset:"<input>"}]});
  assert.match(html,/Type &lt;bad&gt;/);
  assert.match(html,/0 · &lt;input&gt;/);
  assert.match(html,/minidump-file.csv\?scope=streams/);
  assert.doesNotMatch(html,/<bad>|<input>|undefined|PT_LOAD/);
});

test("Hosts file rows show position and escape untrusted labels without implying a connection", () => {
  const event={kind:"Hosts file mappings",action:"Static name mapping",path:"app.example · 192.0.2.1",
    details:JSON.stringify({Line:8,"Name position":2})};
  const label=page.eventLabel(event,true);
  assert.match(label,/Line 8 · Name 2/);
  assert.match(label,/Undated configuration/);
  assert.doesNotMatch(label,/connected|process started|DNS query/i);
  const bad=page.eventLabel({...event,details:'{"Line":"<img>","Name position":"<script>"}'},true);
  assert.doesNotMatch(bad,/<img>|<script>/);
  assert.match(bad,/&lt;img&gt;/);
});

test("Trash labels keep the recorded local clock separate from UTC and flag repeated fields", () => {
  const event={kind:"Linux Trash metadata",action:"Trash entry recorded",path:"docs/a b.txt"};
  const label=d=>page.eventLabel({...event,details:JSON.stringify(d)},true);
  const entry={"Path basis":"Relative to trash parent","Time status":"Local time only",
    DeletionDate:"2024-11-03T01:15:00","Path occurrences":2};
  const value=label(entry);
  assert.match(value,/2024-11-03T01:15:00 · Local time only/);
  assert.match(value,/First Path used/);
  assert.doesNotMatch(value,/UTC|01:15:00Z/);
  const bad=label({...entry,DeletionDate:"<img>","Path basis":"<script>"});
  assert.doesNotMatch(bad,/<img>|<script>/);
  assert.match(bad,/&lt;img&gt;/);
});

test("Timer settings distinguish reset, default and unresolved targets", () => {
  const event={kind:"Linux systemd timers",action:"Timer setting recorded",path:"weekly.timer"};
  const label=d=>page.eventLabel({...event,details:JSON.stringify(d)},true);
  const entry={Directive:"OnBootSec",Setting:"5min","Reset at":"Line 6 · byte offset 65",
    "Target basis":"Filename default","Target unit":"weekly.service"};
  const value=label(entry);
  assert.match(value,/OnBootSec · 5min/);
  assert.match(value,/Cleared at Line 6 · byte offset 65/);
  assert.match(value,/weekly\.service \(default\)/);
  assert.doesNotMatch(value,/executed|started|enabled/i);
  assert.match(label({Directive:"OnCalendar",Setting:""}),/List reset.*Target unresolved/);
  assert.equal(label({Directive:"Unit",Setting:"one.service","Target unit":"one.service"}).split("one.service").length,2);
  const bad=label({...entry,Setting:"<img>","Reset at":"<iframe>","Target unit":"<script>"});
  assert.doesNotMatch(bad,/<img>|<iframe>|<script>/);
  assert.match(bad,/&lt;iframe&gt;/);
});

test("Launchd settings retain zeroes, missing fields and the recorded Disabled flag", () => {
  const label=d=>page.eventLabel({kind:"macOS launchd",action:"launchd schedule setting",
    path:"collect.plist",details:JSON.stringify(d)},true);
  const fields={Label:"<img>",Trigger:"StartCalendarInterval","Array index":0,Disabled:false,
    Weekday:0,Minute:0,Hour:0,"Omitted fields":"Month, Day"};
  const text=label(fields);
  assert.match(text,/StartCalendarInterval\[0\]/);
  assert.match(text,/Weekday 0 · Hour 0 · Minute 0/);
  assert.match(text,/Disabled = false/);
  assert.match(text,/&lt;img&gt;/);
  assert.doesNotMatch(text,/<img>|undefined|executed|enabled/i);
  assert.match(label({...fields,Review:"<script>"}),/&lt;script&gt;/);
  assert.doesNotMatch(label({...fields,Review:"Invalid"}),/Weekday 0/);
  assert.equal(page.launchdSetting({"Omitted fields":"Month, Day, Weekday, Hour, Minute"}),"All fields omitted");
  assert.equal(page.launchdSetting({Trigger:"StartInterval",Seconds:1}),"1 second");
});

test("Exception review separates address coverage, numeric codes and source offsets", () => {
  const render=ExceptionStream=>page.minidumpException({Layout:"Minidump · MemoryListStream",ExceptionStream});
  const info={status:"Recorded",thread_id:0,code:"0xc0000005",flags:"0x00000000",address:"0xffffffffffffffff",
    mapping:"File-backed",segment:2,descriptor_offset:"116",file_offset:"255",directory_index:0,
    directory_offset:"32",stream_offset:"384",stream_bytes:"168",code_offset:"392",address_offset:"408",
    parameter_count:0,status_name:"STATUS_ACCESS_VIOLATION"};
  assert.match(render(info),/Entry 0 at offset 32.*Descriptor offset 116/);
  assert.match(render(info),/0xffffffffffffffff.*File offset.*255.*Thread ID.*>0</);
  assert.doesNotMatch(render({...info,mapping:"Outside declared ranges"}),/File offset|Descriptor offset/);
  assert.match(render({status:"Short stream"}),/Short exception stream/);
  assert.match(render({status:"Invalid parameter count",parameter_count:16}),/Invalid parameter count \(16\)/);
  assert.match(render({status:"Multiple streams",count:2}),/No record selected/);
  assert.match(render({status:"Absent"}),/No exception stream/);
  assert.match(render(),/not indexed/);
  assert.equal(page.minidumpException({Layout:"LiME v1"}),"");
  const unsafe=render({...info,status_name:"<img>",address:"<svg>",directory_offset:"<bad>"});
  assert.doesNotMatch(unsafe,/<img>|<svg>|<bad>/);
  assert.match(unsafe,/&lt;img&gt;/);
});

test("Linux signal review requires an explicit choice in a managed ELF verification", () => {
  assert.equal(page.captureCheckControls("Virtual address",{"PT_NOTE index SHA-256":"a"}),"");
  page.location.pathname="/token/view/case-id/";
  try{
    assert.doesNotMatch(page.captureCheckControls("Virtual address"),/elfSignal/);
    assert.doesNotMatch(page.captureCheckControls(null,{"PT_NOTE index SHA-256":"a"}),/elfSignal/);
    const controls=page.captureCheckControls("Virtual address",{"PT_NOTE index SHA-256":"a"});
    assert.match(controls,/name="elfSignal" type="checkbox"/);
    assert.doesNotMatch(controls,/name="elfSignal"[^>]*checked/);
  }finally{page.location.pathname="/";}
  const data={status:"Recorded",si_signo:11,si_errno:0,si_code:0,code_name:"SI_USER",
    signal_name:"SIGSEGV",program_header_index:0,header_offset:"64",note_segment_offset:"256",
    note_segment_bytes:"148",note_offset:"256",descriptor_offset:"276",descriptor_bytes:128,
    matches_seen:1,notes_checked:1};
  const html=page.elfSignalResult(data);
  assert.match(html,/SI_USER \(0\)/);
  assert.match(html,/PT_NOTE index 0/);
  assert.match(html,/No fault address interpreted/);
  assert.doesNotMatch(html,/File offset|undefined/);
  assert.match(page.elfSignalResult({...data,si_addr:"0x0",mapping:"Unbacked"}),/0x0.*Unbacked/);
  assert.match(page.elfSignalResult({...data,code_name:"<img>"}),/&lt;img&gt;/);
  assert.doesNotMatch(page.elfSignalResult({...data,status:"Withheld"}),/SIGSEGV|PT_NOTE/);
});

test("Linux file mappings distinguish capture bytes, recorded file offsets and unavailable addresses", () => {
  page.location.pathname="/token/view/case-id/";
  try{
    const coverage={"PT_NOTE index SHA-256":"a"};
    assert.doesNotMatch(page.captureCheckControls(null,coverage),/elfMapping/);
    assert.doesNotMatch(page.captureCheckControls("Virtual address"),/elfMapping/);
    const html=page.captureCheckControls("Virtual address",coverage);
    assert.match(html,/name="elfMapping" type="checkbox"/);
    assert.doesNotMatch(html,/name="elfMapping"[^>]*checked/);
    assert.match(html,/id="mappingSelection" hidden disabled/);
  }finally{page.location.pathname="/";}
  const render=page.elfMappingResult;
  const data={status:"Recorded",address:"0x0",basis:"Analyst",mapping:"Unbacked",
    mapped_file_offset:"0",start:"0x0",end_exclusive:"0x1000",notes_checked:1,matches_seen:1,
    extent_bytes:"4096",captured_bytes:"0",unbacked_bytes:"4080",outside_declared_bytes:"16",
    mapping_index:0,entry_offset:"292",page_offset:"0",name_offset:"316",name_bytes:9,name_sha256:"<img>"};
  assert.equal(render(null),"");
  assert.match(render(data),/Virtual address.*0x0.*Mapped file offset.*>0<.*Unbacked/);
  assert.match(render(data),/Full mapping · 4096 bytes.*Stored in core.*>0<.*Unbacked.*4080.*Outside PT_LOAD.*16/);
  const damaged=render({status:"Incomplete note header",basis:"Analyst",address:"0x0",notes_checked:0,
    matches_seen:0,capture_offset:"4096",mapping:"File-backed",stopped_offset:"256"});
  assert.match(damaged,/Capture offset.*4096.*File-backed.*Stopped at offset 256/);
  assert.doesNotMatch(damaged,/Full mapping|Mapped file offset|undefined/);
  assert.match(render(data),/Mapping index 0.*&lt;img&gt;/);
  assert.doesNotMatch(render(data),/Capture offset|undefined|<img>/);
  assert.doesNotMatch(render({...data,status:"Withheld"}),/0x0|Mapping index/);
  assert.doesNotMatch(render({status:"No resolved fault address"}),/undefined|Mapped file offset/);
});

test("Linux program entry retains its own citation when NT_FILE is missing or ambiguous", () => {
  const source={status:"Recorded",address_bits:32,notes_checked:1,matches_seen:1,pairs:2,
    pair_index:0,tag_offset:"276",address_offset:"280",terminator_offset:"284",note_index_sha256:"<test>"};
  const m={basis:"NT_AUXV",address:"0x0",status:"No matching note",mapping:"Unbacked",
    permissions:"rw-",review:"<warning>"};
  const html=page.elfMappingResult(m,source);
  assert.match(html,/Program entry.*0x0.*Unbacked.*rw-.*&lt;warning&gt;/);
  assert.match(html,/CORE \/ NT_AUXV.*32-bit.*AT_NULL offset 284.*Pair index 0.*Address offset 280.*&lt;test&gt;/);
  assert.doesNotMatch(html,/undefined|<test>|<warning>|Mapped file offset|Fault address/);
  const unresolved=page.elfMappingResult({status:"No resolved entry address"},
    {...source,status:"Multiple AT_ENTRY pairs",stopped_offset:"292"});
  assert.match(unresolved,/Multiple AT_ENTRY pairs.*Stopped at offset 292/);
  assert.doesNotMatch(unresolved,/Pair index|Address offset|undefined/);
  assert.doesNotMatch(page.elfMappingResult({status:"Withheld"},source),/AT_ENTRY|Program entry source/);
});

test("Linux process note review requires an indexed core and exposes only recorded PID searches", () => {
  page.location.pathname="/token/view/case-id/";
  try{
    assert.doesNotMatch(page.captureCheckControls("Virtual address"),/elfProcess/);
    assert.doesNotMatch(page.captureCheckControls(null,{"PT_NOTE index SHA-256":"a"}),/elfProcess/);
    const controls=page.captureCheckControls("Virtual address",{"PT_NOTE index SHA-256":"a"});
    assert.match(controls,/name="elfProcess" type="checkbox"/);
    assert.doesNotMatch(controls,/name="elfProcess"[^>]*checked/);
  }finally{page.location.pathname="/";}
  assert.equal(page.elfProcessResult(null),"");
  assert.doesNotMatch(page.elfProcessResult({status:"Withheld",pr_pid:1234}),/1234|journal-pid|PT_NOTE/);
  const p={status:"Recorded",notes_checked:2,matches_seen:1,address_bits:32,account_id_bits:16,
    note_index_sha256:"<svg>",limits:"<script>",pr_pid:1234,pr_ppid:0,pr_uid:0,pr_gid:3,pr_pgrp:10,pr_sid:10,
    pr_pid_offset:"288",pr_ppid_offset:"292",pr_uid_offset:"284",pr_gid_offset:"286",pr_pgrp_offset:"296",
    pr_sid_offset:"300",tids_checked:1,equal_tid_notes:0};
  const html=page.elfProcessResult(p);
  assert.match(html,/data-journal-pid/);
  assert.match(html,/pr_pid 288/);
  assert.match(html,/0 of 1 usable IDs/);
  assert.match(html,/UID<\/dt><dd>0/);
  assert.match(html,/&lt;svg&gt;/);
  assert.doesNotMatch(html,/<svg>|<script>|undefined/);
  for(const pr_pid of [null,0,-1,"1234",2147483648,"<img>"])
    assert.doesNotMatch(page.elfProcessResult({...p,pr_pid}),/data-journal-pid|<img>/);
  assert.doesNotMatch(page.elfProcessResult({...p,status:"Multiple matching notes"}),/1234|journal-pid|pr_uid/);
});

test("Thread review is opt-in, escapes citations and keeps zero separate from missing fields", () => {
  page.location.pathname="/token/view/case-id/";
  try{
    assert.doesNotMatch(page.captureCheckControls("Virtual address"),/elfThreads/);
    assert.doesNotMatch(page.captureCheckControls(null,{"PT_NOTE index SHA-256":"a"}),/elfThreads/);
    const controls=page.captureCheckControls("Virtual address",{"PT_NOTE index SHA-256":"a"});
    assert.match(controls,/name="elfThreads" type="checkbox"/);
    assert.doesNotMatch(controls,/name="elfThreads"[^>]*checked/);
  }finally{page.location.pathname="/";}
  const row={tid:725,pr_cursig:0,pr_info_signo:null,review:"<img>",note_offset:"<svg>",descriptor_offset:"276",
    descriptor_bytes:336,program_header_index:0,header_offset:"64",note_segment_offset:"256",note_segment_bytes:"356",
    tid_offset:"308",cursig_offset:"288",signo_offset:"276"};
  const html=page.elfThreadRows([row]);
  assert.match(html,/pr_cursig<\/small>0/);
  assert.match(html,/pr_info.si_signo<\/small>—/);
  assert.match(html,/pr_pid 308/);
  assert.match(html,/&lt;img&gt;/);
  assert.doesNotMatch(html,/<img>|<svg>|undefined/);
  assert.equal(page.elfThreadResult(null),"");
  assert.doesNotMatch(page.elfThreadResult({status:"Withheld",records:[row]}),/725|PT_NOTE|Exact TID/);
  const failed=page.elfThreadResult({status:"Invalid note extent",notes_checked:1,matches_seen:1,
    program_header_index:0,header_offset:"64",stopped_offset:"612",note_index_sha256:"a".repeat(64)});
  assert.match(failed,/Stopped at offset 612/);
  assert.doesNotMatch(failed,/Exact TID|undefined/);
});

test("Minidump region review is explicit and retains capture coverage without an attribution", () => {
  page.location.pathname="/token/view/case-id/";
  try{
    const coverage={"Minidump directory SHA-256":"a"};
    assert.doesNotMatch(page.captureCheckControls(null,coverage),/dumpRegion/);
    assert.doesNotMatch(page.captureCheckControls("Virtual address"),/dumpRegion/);
    const html=page.captureCheckControls("Virtual address",coverage);
    assert.match(html,/name="dumpRegion" type="checkbox"/);
    assert.doesNotMatch(html,/useException|name="dumpRegion"[^>]*checked|elfMapping/);
    coverage.ExceptionStream={status:"Recorded"};
    assert.match(page.captureCheckControls("Virtual address",coverage),/Use recorded exception location/);
  }finally{page.location.pathname="/";}
  const render=page.dumpRegionResult;
  const record={status:"Recorded",basis:"Analyst",address:"0x0",address_stored:false,
    list_streams:1,state:"MEM_FREE",state_code:"0x10000",start:"0x0",end_inclusive:"0xfff",
    captured_bytes:"0",omitted_bytes:"4096",extent_bytes:"4096",region_index:0,entry_offset:"48",state_offset:"80"};
  assert.equal(render(null),"");
  assert.match(render(record),/Virtual address.*0x0.*Not stored.*MEM_FREE.*Stored in dump.*>0<.*4096/);
  assert.doesNotMatch(render(record),/protection|Allocation base|undefined|Region type/);
  assert.match(render({...record,review:"<tag>"}),/&lt;tag&gt;/);
  assert.doesNotMatch(render({...record,status:"Withheld"}),/0x0|MEM_FREE/);
  const incomplete=render({status:"Overlapping regions",address:"0x4000",address_stored:true,
    segment:1,descriptor_offset:"112",capture_offset:"256",list_streams:1});
  assert.match(incomplete,/Overlapping regions.*Capture offset.*256.*Memory descriptor offset 112/);
  assert.doesNotMatch(incomplete,/Region state|undefined|Full region/);
});

test("Minidump module fields stay separate from region evidence and escape case text", () => {
  const render=page.dumpModuleResult;
  assert.equal(render({status:"Withheld",address:"hidden"}),"");
  assert.equal(render({status:"No resolved exception location"}),"");
  assert.match(render({status:"No module list"}),/No module list/);
  const html=render({status:"Overlapping module ranges",list_streams:1,directory_index:0,
    directory_offset:"32",stream_offset:"100",stream_bytes:"220",address:"hidden",start:"hidden"});
  assert.match(html,/Overlapping module ranges.*ModuleListStream.*Directory index 0/);
  assert.doesNotMatch(html,/hidden|undefined|Declared image/);
  assert.match(render({status:"<test>",list_streams:2}),/&lt;test&gt;/);
});

test("Minidump thread review is separate from ELF and shows conflicting map coordinates safely", () => {
  assert.equal(page.captureCheckControls("Virtual address",{"Minidump directory SHA-256":"a"}),"");
  page.location.pathname="/token/view/case-id/";
  try{
    assert.doesNotMatch(page.captureCheckControls("Virtual address",{"PT_NOTE index SHA-256":"a"}),/dumpThreads/);
    assert.doesNotMatch(page.captureCheckControls(null,{"Minidump directory SHA-256":"a"}),/dumpThreads/);
    const controls=page.memoryMapControls({"Address role":"Virtual address","Minidump directory SHA-256":"a"});
    assert.match(controls,/name="dumpThreads" type="checkbox"/);
    assert.doesNotMatch(controls,/elfThreads|elfSignal|name="dumpThreads"[^>]*checked/);
  }finally{page.location.pathname="/";}
  const row={record_index:0,tid:2314,tid_offset:"580",stack_descriptor_offset:"604",stack_rva:"268",
    stack_check:"Different RVA",stack_bytes:"5",stack_address:"0xffff800000002000",review:"<img>",
    start_segment:1,start_descriptor_offset:"112",mapped_start_offset:"256",exception_tid_match:true};
  const info={status:"Review required",stream_name:"ThreadListStream",directory_index:4,directory_offset:"80",
    stream_offset:"576",stream_bytes:"52",record_bytes:48,list_streams:1,declared_count:1,exception_status:"Recorded",
    exception_tid:2314,exception_tid_offset:"384",exception_matches:1,records:[row],distinct_tids:1,flagged_records:1,
    directory_sha256:"a".repeat(64)};
  const html=page.dumpThreadResult(info)+page.dumpThreadRows([row]);
  assert.match(html,/Exception TID 2314 · 1 matching record/);
  assert.match(html,/Stack RVA 268.*Mapped file offset 256/);
  assert.match(html,/0xffff800000002000/);
  assert.match(html,/&lt;img&gt;/);
  assert.doesNotMatch(html,/<img>|undefined/);
  assert.doesNotMatch(page.dumpThreadResult({...info,status:"Withheld"}),/2314|Exact TID/);
  assert.match(page.dumpThreadResult({...info,records:null,status:"List size differs"}),/No thread fields decoded/);
  assert.match(page.dumpThreadRows([{...row,exception_tid_match:null}]),/Exception TID<\/small>—/);
});

test("Range diagrams keep integer proportions and interval labels remain escaped", () => {
  const parts=[{bytes:"9223372036854775807",status:"File-backed",address_start:"0x0",
    address_end:"0x7ffffffffffffffe",file_offset:"0",file_end:"9223372036854775806",
    segment:1,header_offset:"128"},{bytes:"9223372036854775808",status:"<gap>",
      address_start:"0x7fffffffffffffff",address_end:"0xfffffffffffffffe"}];
  const diagram=page.addressStrip(parts,"18446744073709551615");
  assert.match(diagram,/x="0" width="4999"/);
  assert.match(diagram,/x="4999" width="5001"/);
  assert.equal(page.addressStrip(Array(257).fill(parts[0]),"12"),"");
  const list=page.rangeParts(parts,0);
  assert.match(list,/&lt;gap&gt;/);
  assert.match(list,/9223372036854775806/);
  assert.doesNotMatch(list,/<gap>|undefined|null/);
});

test("Address spans keep exact bounds, escaped values and selected case letters", () => {
  const span={address_start:"0xffffffffffffffff",address_end:"0xffffffffffffffff",bytes:"1",backing:[]};
  const render=()=>page.spanRows([span],3);
  assert.match(render(),/No map/);
  assert.match(render(),/0xffffffffffffffff<\/bdi>/);
  span.backing.push({case_index:1,first_part:2,last_part:4});
  assert.match(render(),/One map/);
  assert.match(render(),/B · intervals 2–4/);
  span.backing.push({case_index:3,first_part:1,last_part:1});
  assert.match(render(),/Several maps/);
  assert.match(render(),/D · interval 1/);
  span.backing.push({case_index:4,first_part:1,last_part:1});
  span.address_end="<img>";
  assert.match(render(),/Every map/);
  assert.match(render(),/&lt;img&gt;/);
  assert.doesNotMatch(render(),/<img>|undefined|null/);
});

test("Combined intervals preserve zero-based references and escape declared offsets", () => {
  const part={segment:1,header_offset:"8248",address_start:"0x0",address_end:"0x0",
    bytes:"1",status:"Unbacked",file_offset:null};
  const bitmap=page.rangeParts([{...part,bitmap_bit:"0",base_page:"0",page_count:"2"}],0);
  assert.match(bitmap,/Bitmap byte 8248/);
  assert.match(bitmap,/Start bit 0/);
  const mac=page.rangeParts([{...part,command_index:0,segment_flags:"0x00000001",
    declared_file_offset:"<img>",declared_file_bytes:"0",initprot:"0x80000007",maxprot:"0x00000007",
    maximum_rwx:"rwx",protection_warning:"<warning>"}],0);
  assert.match(mac,/Command index 0/);
  assert.match(mac,/Unresolved/);
  assert.match(mac,/SG_HIGHVM/);
  assert.match(mac,/Declared file offset &lt;img&gt;/);
  assert.match(mac,/&lt;warning&gt;/);
  assert.doesNotMatch(mac,/<img>|<warning>|undefined|null/);
  const elf=page.rangeParts([{...part,program_header_index:0,p_offset:"4096",p_align:"0",permissions:"rw-",p_paddr:"0x0"}],0);
  assert.match(elf,/Header index 0/);
  assert.match(elf,/No file offset/);
  assert.match(elf,/Recorded p_offset 4096/);
  assert.match(elf,/p_paddr 0x0/);
  assert.doesNotMatch(page.rangeParts([{...part,segment:null}],0),/rangeCitation/);
});

test("Capture inventory cites source IDs and exact hashes independently of event rows", () => {
  const record={case_index:0,source_id:4,reader:"Windows",layout:"<input>",file_bytes:"9007199254740993",
    sha256:"a".repeat(64),import_issues:1,address_role:"Virtual address",segments:2,backed_bytes:"101",
    unbacked_bytes:"0",outside_bytes:"20",map_check:"Checksum matched",map_sha256:"b".repeat(64),
    status:"Shared",peer_indexes:[2],conflict_indexes:[],same_map_indexes:[],different_map_indexes:[2],
    no_map_indexes:[],different_reader_indexes:[]};
  const render=r=>page.captureInventory({cases:[{title:"<svg>"}],records:[r]});
  const html=render(record);
  assert.match(html,/Source ID.*4/);
  assert.match(html,/9007199254740993/);
  assert.match(html,/Range coordinates differ/);
  assert.match(html,/Hash and size match.*>C</);
  assert.ok(html.includes(record.sha256) && html.includes(record.map_sha256));
  assert.doesNotMatch(html,/<input>|<svg>|undefined|Case record|R4/);
  assert.match(html,/&lt;svg&gt;/);
  assert.match(render({...record,status:"Size conflict",peer_indexes:[],conflict_indexes:[1,2]}),
    /Same hash with conflicting sizes/);
  assert.equal(page.captureInventory({records:[]}),"");
});

test("Mach-O review compares words by command index without implying thread identity", () => {
  const coverage={"Address role":"Virtual address","Mach-O command index SHA-256":"a"};
  assert.equal(page.captureCheckControls("Virtual address",coverage),"");
  page.location.pathname="/token/view/case-id/";
  try{
    assert.doesNotMatch(page.captureCheckControls(null,coverage),/machThreads/);
    assert.doesNotMatch(page.memoryMapControls({"Address role":"Virtual address"}),/machThreads/);
    const form=page.memoryMapControls(coverage);
    assert.match(form,/name="machThreads" type="checkbox"/);
    assert.doesNotMatch(form,/name="machThreads"[^>]*checked|dumpThreads|elfThreads/);
  }finally{page.location.pathname="/";}
  const row={command_index:0,command_name:"LC_THREAD",command_offset:"32",command_bytes:32,header_offset:"40",
    state_offset:null,flavor:6,flavor_name:"ARM_THREAD_STATE64",words:4,expected_words:68,
    remaining_bytes:24,review:"Count differs"};
  const report={architecture:"arm64",status:"Review required",command_index_sha256:"a".repeat(64),
    thread_commands:1,complete_commands:0,flagged_commands:1,records:[row]};
  const html=page.machThreadResult(report)+page.machThreadRows([row]);
  assert.match(html,/Command index<input/);
  assert.match(html,/4 \/ 68/);
  assert.match(html,/Stopped at offset 40/);
  assert.doesNotMatch(html,/undefined|Exact TID|State offset/);
  assert.match(page.machThreadRows([{...row,flavor_name:"<img>"}]),/&lt;img&gt;/);
  assert.doesNotMatch(page.machThreadResult({...report,status:"Withheld"}),/ARM_THREAD|Command index/);
  assert.match(page.machThreadResult({...report,status:"Block limit reached",records:null,limit:4096,
    stopped_command:0,stopped_offset:"56"}),/Stopped at command 0/);
});

test("IPS clocks and crash context stay separate from file and process relationships", () => {
  const label=d=>page.eventLabel({kind:"macOS crash reports",action:"Crash reported",path:"ExampleApp",
    details:JSON.stringify(d)},true);
  const fields={PID:7251,Exception:"EXC_CRASH",Signal:"SIGABRT","Time basis":"No known offset"};
  assert.match(label(fields),/PID 7251.*EXC_CRASH.*SIGABRT.*No known offset/);
  assert.match(label({...fields,"Time basis":"Explicit offset in report","Recorded timestamp":"10:50:00 +0545"}),/10:50:00 [+]0545/);
  assert.match(label({...fields,Signal:"<img>"}),/&lt;img&gt;/);
  assert.doesNotMatch(label({...fields,Signal:"<img>"}),/<img>|undefined/);
});

test("Windows error report labels retain event roles and escape module names", () => {
  const label=d=>page.eventLabel({kind:"Windows Error Reporting",action:"Application crash reported",
    path:"Editor.exe",details:JSON.stringify(d)},true);
  const fields={EventType:"APPCRASH","Fault Module Name":"<img>","Exception Code":"c0000005",
    "Time basis":"EventTime · UTC FILETIME"};
  assert.match(label(fields),/Editor.exe.*APPCRASH.*&lt;img&gt;.*Exception c0000005/);
  assert.doesNotMatch(label(fields),/<img>|FILETIME|undefined/);
  assert.match(label({"Time basis":"Zero EventTime"}),/Zero EventTime/);
});

test("Core reports distinguish received and reported times without assigning a signal by number", () => {
  const data={"Time status":"Missing","Crash clock":"Recorded UTC","Crash UTC":"2025-01-01T00:00:00.1234560Z",
    COREDUMP_PID:"42",COREDUMP_SIGNAL:"11",COREDUMP_COMM:"<test>",COREDUMP_TRUNCATED:"1"};
  const text=page.journalContext(data).join(" ");
  assert.match(text,/Missing reception time.*&lt;test&gt;.*PID 42.*signal 11.*Crash 2025-01-01T00:00:00.1234560Z.*Truncated dump/);
  assert.doesNotMatch(text,/SIGSEGV|<test>|undefined/);
  assert.match(page.journalContext({"Crash clock":"Repeated"}).join(" "),/Repeated crash clock/);
  assert.doesNotMatch(page.journalContext({COREDUMP_PID:"42"}).join(" "),/PID/);
});
