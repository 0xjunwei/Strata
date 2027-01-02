"use strict";
const $ = id => document.getElementById(id);
const esc = value => String(value ?? "—").replace(/[&<>"']/g, c =>
  ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"}[c]));
const num = n => typeof n==="number" && Number.isFinite(n)?n.toLocaleString("en-US"):"—";
function localCSVCell(value){
  let s=String(value??"");
  if(/^\s*[=+@-]|^[\t\r\n]/.test(s)) s="'"+s;
  return /[",\r\n]/.test(s)?'"'+s.replaceAll('"','""')+'"':s;
}

async function downloadLocal(name,format,text,controls){
  // Native navigation is restricted to the loopback app. A Blob URL would
  // be cancelled by the Mac window, so let it present its own save sheet.
  const native=window.webkit?.messageHandlers?.saveSelection;
  if(native){
    let status=controls.querySelector("[role=status]");
    if(!status){
      status=document.createElement("span");
      status.setAttribute("role","status");
      controls.append(status);
    }
    if(controls.getAttribute("aria-busy")==="true") return;
    controls.setAttribute("aria-busy","true");
    try{
      if(new Blob([text]).size>16*1024*1024){
        status.textContent="Selection exceeds 16 MiB. Choose a smaller selection.";
        return;
      }
      const saved=await native.postMessage({name,format,text});
      status.textContent=saved?"Selection saved.":"Save cancelled.";
    }catch{
      status.textContent="Could not save. Choose a new filename in a writable folder.";
    }finally{
      controls.removeAttribute("aria-busy");
    }
    return;
  }
  const csv=format==="csv";
  const url=URL.createObjectURL(new Blob([text],{type:csv?"text/csv;charset=utf-8":"application/json"}));
  const link=document.createElement("a");
  link.download="STRATA-"+name+"."+format;
  link.href=url;
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),1000);
}

// Keep wide integers as decimal text in the viewer. JSON.parse rounds them
// before an ordinary reviver can recover the digits. Match complete strings
// first so embedded numbers, escaped quotes and paths are left untouched.
function mapNumberTokens(raw,render){
  const tokens=/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  return raw.replace(tokens,token=>token[0]==='"'?token:render(token));
}
function parseEvidenceJSON(raw){
  if(!/\d{16}/.test(raw)) return JSON.parse(raw);
  return JSON.parse(mapNumberTokens(raw,token=>
    /^-?\d{16,}$/.test(token) && !Number.isSafeInteger(Number(token)) ? '"'+token+'"' : token));
}
// The locator retains all decimal digits even when a JSON integer exceeds
// JavaScript's safe range. Never cite a rounded EVTX record number.
function exactRecordId(details,locator){
  const n=details["Record ID"];
  if(typeof n==="number" && !Number.isSafeInteger(n))
    return /^EVTX record ([0-9]{1,20}) ·/.exec(locator||"")?.[1]||"See source locator";
  return n;
}
const stamp = t => t ? t.slice(0,19).replace("T"," ") : "Undated";
const ident = key => key.startsWith("usn3:") ?
  (/^usn3:\d+:[a-f0-9]{32}$/.test(key) ? "USN v3 · "+key.split(":")[2] : "USN v3 · ungrouped") :
  key.startsWith("ntfs:") ? "NTFS " + key.slice(5) :
  /^(apfs|ext4):\d+:\d+$/.test(key) ? (key.startsWith("apfs:")?"APFS":"ext4")+" inode "+key.split(":")[2] :
  key.startsWith("bin:") ? "Recycle Bin metadata · source "+key.split(":")[1] :
  key.startsWith("artifact:") ? "Source observation" :
  key.startsWith("event:") ? "Event group · "+key.split(":")[1] :
  key.startsWith("observation:") ? "Matching name in one source" :
  key.startsWith("visit:") ? "Same URL in one History view" :
  key.startsWith("zone:") ? "Exported zone stream" :
  key.startsWith("task:") ? "Task definition" :
  key.startsWith("registry:") ? "Registry snapshot" :
  key.startsWith("transcript:") ? "Transcript session" :
  key.startsWith("firewall:") ? "Firewall observation" :
  key.startsWith("transfer:") ? "Client transfer record" :
  key.startsWith("memory:") ? "Memory observation" : "Path or name only";
const fileIcon = name => {
  const ext = name.split(".").pop().toLowerCase();
  const type = ["xlsx","xls","csv"].includes(ext) ? "sheet" : ["docx","doc"].includes(ext) ? "doc" :
    ["pdf","pptx"].includes(ext) ? "pdf" : "plain";
  return '<span class="icon '+type+'"><svg width="22" height="24" viewBox="0 0 24 26" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linejoin="round"><path d="M5 2h9l6 6v14q0 2-2 2H5q-2 0-2-2V4q0-2 2-2Z M14 2v6h6"/>'+
    (type==="sheet"?'<path d="M7 12h9v8H7z M7 16h9 M11.5 12v8"/>':'<path d="M7 13h9M7 17h7"/>')+'</svg></span>';
};
const hints = {
  "Packet capture":"Check the interface, clock basis and packet hash. An undated packet stands alone. Traffic cannot prove receipt or process ownership.",
  "Linux ext4 metadata":"Allocated inode times from the selected volume. Owner and group are snapshots. No actor is established. Verify hard links and clock precision. No journal replay or deleted file recovery.",
  "macOS APFS metadata":"Current volume only. Owner and group describe the stored inode. Check the UUID, checkpoint, inode and nanosecond precision. No snapshots or sealed volumes.",
  "Task definitions":"Task files show settings at collection. Check the event log to establish activity. Commands exclude arguments.",
  "Registry TaskCache":"Tree and Tasks keys map registered names to IDs. Check the same hive and its recovery status before interpreting differences.",
  "BAM/DAM":"Activity is associated with a SID. The recorded time can reflect a start or exit. Keep device paths and package identifiers separate from verified filenames.",
  "Amcache":"File inventory can establish recorded presence. Check process and launch records separately. The key timestamp cannot date a run, and a large file’s SHA-1 may cover only a prefix.",
  "Registry startup":"A Run or RunOnce value was present at acquisition. Check execution records separately. The key timestamp applies to the whole key. Program arguments are omitted.",
  "Registry services":"Service and driver settings in the control set selected by SYSTEM. Start mode describes configuration. Look for separate evidence of installation and execution.",
  "Registry profiles":"ProfileList links a SID to a recorded directory. A folder name alone cannot identify the signed-in user. The key timestamp does not date a logon.",
  "SRUM network usage":"Traffic totals for one application and account over a reporting interval. These bytes cannot identify files, a destination or a successful transfer. ESE logs were not replayed.",
  "Prefetch":"Undated slots and counts cannot establish a run time. Offsets refer to decoded SCCA bytes. Check candidate paths against process records. The Prefetch hash is not a content hash.",
  "PCA launches":"Windows 11 compatibility activity for a path. Check the last recorded launch against Prefetch and process creation events. The path alone does not identify the user.",
  "UserAssist":"Explorer activity in this user profile. Compare with process events for execution. Counter values can include shell interactions. Check the hive view under Coverage.",
  "Windows Error Reporting":"Check the recorded EventTime, source hash and report ID. Copies can recur. Verify process lifetime, host and cause independently.",
  "macOS Unified Log":"NDJSON export metadata only. Check the export scope and clock. A PID or Mach tick cannot identify a process lifetime. Messages and full image paths are excluded.",
  "macOS crash reports":"Compare launch and crash clocks within the same report. A PID may be reused. Check the host and cause independently.",
  "Firewall records":"Recovered Windows Firewall text. The PID and endpoints describe this line. Validate ownership, duplicates and the analyst-supplied offset. A fragment alone cannot confirm a session.",
  "PowerShell transcripts":"The header and time markers are text. Verify the host, PID and original wall clock. A marker cannot prove that a command ran. Command text and output are omitted.",
  "Linux native journal":"Only entries linked by the file index are shown. Verify boot IDs, source integrity and system clocks separately. Unit labels do not establish execution. Message bodies and arguments are excluded.",
  "Linux journal export":"Journal reception orders the timeline. Verify boot IDs and system clocks independently. Messages and arguments are omitted. A unit label does not prove execution.",
  "Linux authentication":"SSH outcomes and session messages. Clocks without a year or explicit offset remain undated. Verify activity independently.",
  "Linux Audit authentication":"Authentication, login and session reports. Session IDs can recur across hosts and boots. Verify the node, account and clock. Commands, arguments and enriched fields are omitted.",
  "Linux login accounting":"Selected Linux 384-byte little-endian wtmp and btmp records. Verify the layout. Compare adjacent wtmp clock markers in Clock changes.",
  "Unix passwd entries":"Undated local account entry. Check the original file, host, namespace and account history. Shared UIDs do not identify a person or prove a login.",
  "macOS local accounts":"Undated local directory record. Only the first short name is shown. Verify account history and host before comparing UIDs.",
  "Linux lastlog":"Latest recorded slot per numeric UID, using the 292-byte little-endian layout. Verify the account and session independently.",
  "Linux lastlog2":"One editable last-login entry per account name. Check the selected database view in Evidence coverage. Check account reuse, session logs and the remote host separately.",
  "Linux systemd timers":"Individual unit files only. Resets apply within the file. Check overrides and execution separately.",
  "Linux systemd services":"Service file metadata only. Drop-ins, enabled state and execution are not inferred.",
  "Linux Trash metadata":"Local DeletionDate without a UTC offset. Verify the recorded path independently. This entry cannot establish an actor or permanent deletion.",
  "Linux cron":"System and per-user schedules. A spool filename cannot confirm ownership. Verify execution separately.",
  "Linux dpkg history":"Actions and state reports are separate records. The log clock has no offset and stays undated.",
  "Windows network profiles":"Both profile clocks lack a UTC offset. A key last write can reflect other changes. Verify host and network independently. The profile name alone cannot identify a network or a user.",
  "Windows DHCP settings":"Only lease obtained time places a row in UTC. Stored addresses can be stale. Check the host and traffic independently. Expiry is a scheduled boundary.",
  "Windows shutdown clock":"ShutdownTime is a stored SYSTEM value. Check the hive view, host and nearby events. A shared key write can reflect other changes. The value alone cannot prove a clean shutdown.",
  "Windows timezone settings":"Check the selected SYSTEM control set and hive view. A key last write cannot date a change. No timestamps were converted using this setting.",
  "Linux timezone declaration":"The text setting can differ from the active timezone. No timestamps were converted using this declaration.",
  "Windows OS version":"Windows product labels can be stale. Verify the build numbers and UBR separately. A key timestamp cannot date installation.",
  "Linux OS release":"Compare declarations in /etc and /usr/lib separately. Verify the booted OS and check for containers.",
  "Linux hostname":"Static file setting. Question marks are unexpanded template characters. Check for overrides and containers.",
  "Windows computer names":"Check Select\\Current and the SYSTEM hive view. A shared key timestamp cannot date a rename. Verify the active name independently.",
  "macOS computer names":"Compare display, host and local host names separately. Confirm the active device with independent evidence.",
  "macOS system version":"Compare the product and build versions. Check the original volume before attributing the running system.",
  "macOS FSEvents":"Flags can combine changes. No individual timestamp, actor or move pairing is recorded. Compare event and node IDs within the same volume history only.",
  "macOS Safari downloads":"Match dates by source and entry index. A finish time or matching byte counts cannot confirm a complete file. Full URLs, directory paths and bookmarks are omitted.",
  "macOS Safari history":"Verify the History.db view and any adjacent log in Evidence coverage. Titles and full URLs are excluded. Check each visit’s load and synthesis flags. A host alone cannot establish a connection or user action.",
  "macOS package receipts":"Compare PackageIdentifier with install history in Combined timeline → Packages. Confirm the volume independently. A receipt cannot establish current installation or execution.",
  "macOS install history":"Check the recorded date, installer label and package identifiers. Verify current installation and execution independently.",
  "macOS launchd":"Selected launch agent and daemon settings. A plist does not prove the job ran.",
  "Hosts file mappings":"Undated static names and addresses. Verify actual resolution and connections separately.",
  "macOS network interfaces":"Undated interface inventory. A recorded address can differ from one used on Wi-Fi. Check the source and host independently.",
  "macOS privacy settings":"TCC main database only. The UTC time marks a row change. Settings do not prove effective permission or use. Check database scope and WAL separately.",
  "macOS quarantine":"Check the Launch Services database view and sidecar pairing. Origin and data hosts come from separate URL fields. Verify network activity, file receipt and execution independently.",
  "Cloud transfers":"Client log entries for individual files. Compare starts with completion lines. Check the original clock and the year evidence. A filename alone cannot identify the exact bytes or recipient.",
  "Windows events":"Selected providers and event IDs only. Compare the computer, account, logon type, session ID and remote address before attributing activity. Process command lines require an opt-in during import. Script contents are omitted.",
  "Memory observations":"Kernel banners can be cached copies. Verify the active kernel, capture, symbols and recorded clock. Task names may change. Linux TIDs can differ from PIDs. Verify PID reuse independently.",
  "USN Journal":"One change record can accumulate several reasons. Close alone does not establish a person opened the file.",
  "MFT":"Metadata reflects the record at acquisition. Its timestamps do not date a deletion.",
  "Recycle Bin":"The timestamp records movement to the bin. It does not date permanent deletion. Verify any $R match independently. Pairing uses names in one folder.",
  "Shortcuts":"A shortcut records a reference. Its timestamps describe the target. Check independent evidence for an open, edit or execution.",
  "Jump Lists":"The timeline dates changes to DestList entries. Shell Link timestamps describe the target. Check independent evidence for an open, edit or execution.",
  "Browser visits":"History can include redirects, synced visits and imports. Check the visit source before attributing activity. Titles reflect the URL table in the indexed view.",
  "Browser downloads":"Time is the browser's recorded download start. Check status, redirects and destination. Corroborate completion and execution separately.",
  "Zone.Identifier":"This stream records an assigned security zone and may include URLs. Its contents can change. It cannot date a download or prove file origin or execution. The stream hash identifies only this metadata.",
  "RecentDocs":"The Registry key timestamp is shared across values. It does not date this reference."
};
const browserKind=kind=>kind==="Browser visits" || kind==="Browser downloads";
const historyKind=kind=>browserKind(kind) || kind==="macOS Safari history" || kind==="Linux lastlog2" || kind==="macOS quarantine";
const historyFields=["History view","History sidecar reference","Main History locator","History comparison","Changed History fields","History caution","History sidecar",
  "WAL commit frame","History sidecar SHA-256","History view SHA-256"];
const pathLabels = new Map([
  ["reconstructed", "Reconstructed"],
  ["snapshot", "MFT snapshot"],
  ["partial", "Partial path"],
  ["unresolved", "Unresolved"]
]);
// Microsoft Security audit events 4624, 4625 and 4634. Keep the numeric
// value and the event outcome separate, especially for failed attempts.
const logonTypes = new Map([
  ["0", "System"], ["2", "Interactive"], ["3", "Network"], ["4", "Batch"],
  ["5", "Service"], ["7", "Unlock"], ["8", "Network cleartext"],
  ["9", "New credentials"], ["10", "Remote interactive"],
  ["11", "Cached interactive"], ["12", "Cached remote interactive"], ["13", "Cached unlock"]
]);
function schedulerCode(data) {
  const provider="microsoft-windows-taskscheduler";
  if(data.Category!=="Task" || String(data.Provider).toLowerCase()!==provider ||
     (data.Channel!=null && String(data.Channel).toLowerCase()!==provider+"/operational")) return "";
  return String(data["Event ID"]);
}
function schedulerLabels(data) {
  const code=schedulerCode(data), labels=[];
  if(!code) return labels;
  const omitted=String(data["Task fields omitted"] || "").split(", ");
  function add(key,label) {
    if(data[key]!=null && !omitted.includes(key)) labels.push(label+" "+data[key]);
  }
  if(code==="322") add("TaskInstanceId","Running");
  if(code==="324") add("RunningTaskInstanceId","Running");
  if(code==="324" || code==="325") add("QueuedTaskInstanceId","Queued");
  if(["100","102","103","107","108","109","110","111","114","118","119"].includes(code))
    add("InstanceId","Instance");
  if(["200","201","202","203","328","329"].includes(code)) add("TaskInstanceId","Instance");
  if(code==="129") add("ProcessID","Task PID");
  if(["200","201","202"].includes(code)) add("EnginePID","Engine PID");
  if(["101","103","200","201","202","203"].includes(code)) add("ResultCode","Result");
  return labels;
}
function rdpServerCode(data) {
  if(data.Category!=="RDP") return "";
  const provider=String(data.Provider).toLowerCase(), code=String(data["Event ID"]);
  if(data.Channel!=null && String(data.Channel).toLowerCase()!==provider+"/operational") return "";
  if(provider==="microsoft-windows-terminalservices-remoteconnectionmanager" && code==="1149") return code;
  if(provider==="microsoft-windows-terminalservices-localsessionmanager" && ["21","25"].includes(code)) return code;
  return "";
}
function rdpLabels(data,path) {
  const code=rdpServerCode(data);
  if(!code) return [];
  const labels=[];
  if(data.User && data.User!==path) labels.push("User "+data.User);
  if(data.DomainName) labels.push("Domain "+data.DomainName);
  if(data.Address && data.Address!==path) labels.push("Client address "+data.Address);
  if(code!=="1149" && data.SessionID!=null) labels.push("Session "+data.SessionID);
  return labels;
}
function securityLogon(data) {
  return String(data.Provider).toLowerCase() === "microsoft-windows-security-auditing" &&
    ["4624","4625","4634"].includes(String(data["Event ID"]));
}
function logonContext(data) {
  if (!securityLogon(data)) return [];
  const labels=[];
  if (!data.TargetUserName || data.TargetUserName==="-") labels.push("Target account unavailable");
  if (data.IpAddress && data.IpAddress!=="-") labels.push("Source "+data.IpAddress);
  if (String(data["Event ID"])==="4625") {
    for (const field of ["Status","SubStatus"]) {
      const value=data[field];
      if (["number","string"].includes(typeof value) && /^(?:0x[0-9a-f]{1,16}|[0-9]{1,20})$/i.test(value)
          && Number(value)<=0xffffffff) labels.push(field+" "+value);
    }
  }
  return labels;
}
function logonLabel(data) {
  if (!securityLogon(data) || data.LogonType == null || data.LogonType === "") return "";
  const code = String(data.LogonType), name = logonTypes.get(code);
  return name ? name+" (type "+code+")" : "Logon type "+code;
}
function logonGuidance(data) {
  if (String(data["Event ID"]) === "4625") return "This attempt failed. A nonzero SubjectLogonId refers to the requesting session. Look for a separate successful logon by the target account.";
  if (String(data["Event ID"]) === "4634") return "This records the end of a session. Check the logon ID and computer against the original logon on the same boot.";
  if (String(data.LogonType) === "3") return "A network logon can come from a user or a computer. It does not establish a remote desktop session. Check the source address and the target account.";
  if (String(data.LogonType) === "8") return "Cleartext describes how the authentication package received credentials. This event alone cannot establish how they crossed the network.";
  return hints["Windows events"];
}
const shortcutKind=kind=>kind==="Shortcuts" || kind==="Jump Lists";
// Display only. Never give the browser a URL or load an artifact's icon.
function networkIcon(data){
  const value=data["Icon location"];
  if(typeof value!=="string") return false;
  const path=value.trim().replace(/^["']|["']$/g,"").replace(/\\/g,"/");
  return /^(?:\/\/\?\/UNC\/|\/\/(?![?.]\/)|(?:https?|smb):\/\/|file:\/\/[^/])/i.test(path);
}
function linkClockContext(row,data){
  const labels=[];
  if(row.action==="DestList reference")
    labels.push(data["DestList pairing"]==="Different paths"?"Separate entry · paths differ":"Separate entry");
  else if(data["DestList path match"]==="Different") return ["Paths differ · see separate entry"];
  if(row.time && data["DestList last modified"]) labels.push("DestList modified");
  else if(data["DestList FILETIME status"]==="Outside supported UTC range") labels.push("Entry time out of range");
  else if(["Zero · unavailable","All bits set · unavailable"].includes(data["DestList FILETIME status"]))
    labels.push("Entry time unavailable");
  return labels;
}
function transcriptContext(data){
  const items=[];
  if(data.Machine) items.push(esc(data.Machine));
  if(data.PID) items.push("Host PID "+esc(data.PID));
  if(data.User) items.push(esc(data.User));
  const wall=String(data["Recorded time"] || "");
  if(/^[0-9]{14}$/.test(wall)) items.push("Local "+wall.replace(/^(....)(..)(..)(..)(..)(..)$/, "$1-$2-$3 $4:$5:$6"));
  if(data["IANA zone"]) items.push(esc(data["IANA zone"]));
  if(data["UTC offset"]) items.push("Offset "+esc(data["UTC offset"]));
  if(data["Local time status"]==="Outside UTC range") items.push("Outside UTC range");
  else if(data["Local time status"]==="Ambiguous") items.push("Ambiguous · two possible instants");
  else if(data["Local time status"]==="Skipped") items.push("Skipped local time");
  else if(!data["UTC offset"]) items.push("Offset unknown");
  return items;
}
function reviewTime(value){
  return value ? esc(value).replace("T","T<wbr>") : "Undated";
}
function registryLogFields(logs){
  return logs.flatMap(log=>[
    ["Transaction log",log.name],["Sequence range",log.first+" – "+log.last+" · "+log.entries+" applied"],
    ["Log SHA-256",log.sha256]
  ]);
}
function reviewSource(row){
  return '<details class="reviewSource"><summary>Source and verification</summary>'+reviewFields(row)+'</details>';
}
function reviewFields(row){
  const label=row.kind==="MFT"?"MFT source SHA-256":["Browser downloads","macOS quarantine"].includes(row.kind)?"Main database SHA-256":
    row.kind==="Zone.Identifier"?"Zone.Identifier stream SHA-256":
    ["Registry services","Windows computer names","Windows OS version","Windows network profiles","Windows DHCP settings","Windows shutdown clock","Windows timezone settings"].includes(row.kind)?"Main hive SHA-256":
    row.history?.["History view"]?"Main database SHA-256":"Source SHA-256";
  const fields={...row.event,...(row.kind==="Registry services"?row.service:{})};
  const details=Object.entries(fields).flatMap(([key,value])=>
    row.kind==="Windows DHCP settings" && (key==="Lease" || key==="Value names")?[[key,evidenceValue(row.kind,key,value)]]:
    row.kind==="Packet capture" && key==="DNS address records" && Array.isArray(value)?
      value.map(r=>["Answer "+r.Answer,dnsRecordText(r)]):
    key==="Applied Registry logs" && Array.isArray(value)?registryLogFields(value):[[key,value]]);
  const clock=row.kind==="PowerShell transcripts"?Object.entries(row.clock || {}).map(([key,value])=>
    [key,evidenceValue(row.kind,key,value)]):[];
  const extra=row.kind==="Firewall records"?row.firewall:row.kind==="Memory observations"?row.memory:
    shortcutKind(row.kind)?row.link_clocks:row.kind==="Prefetch"?row.prefetch:row.kind==="Zone.Identifier"?row.zone:null;
  const transfer=row.kind==="Cloud transfers"?Object.entries(row.transfer || {}).flatMap(([key,value])=>
    key==="Year evidence" && Array.isArray(value)?value.map((v,i)=>[key+" "+(i+1),v]):[[key,value]]):[];
  const module=row.kind==="Memory observations" && row.action==="Memory module observed";
  const entries=[["Observed value",row.observed],["Module path or name",module?row.path:null],
    ...details,...clock,...transfer,
    ...Object.entries(extra || {}),
    ["Source",row.source],["Record locator",row.locator],
    [label,row.sha256 || "Unavailable"],...Object.entries(row.history || {})];
  return '<dl>'+
    entries.filter(([,value])=>value!=null && value!=="").map(([key,value])=>
      '<dt>'+esc(key)+'</dt><dd><bdi>'+esc(value)+'</bdi></dd>').join("")+'</dl>';
}
function wallClockSummary(row){
  if(row.kind==="Cloud transfers" && row.transfer){
    return '<small>'+transferClockContext(row.transfer).join(" · ")+'</small>';
  }
  if(row.kind==="Memory observations"){
    const data=row.memory || (typeof row.details==="string" ? JSON.parse(row.details) : row.details);
    if(!data) return "";
    const items=[data["Time basis"],data.PID!=null?"PID "+data.PID:"",data.State].filter(Boolean).map(esc);
    items.push(...memoryClockContext(data));
    return items.length?'<small>'+items.join(" · ")+'</small>':"";
  }
  const firewall=row.kind==="Firewall records";
  if(!firewall && row.kind!=="PowerShell transcripts") return "";
  const data=(firewall?row.firewall:row.clock) ||
    (typeof row.details==="string" ? JSON.parse(row.details) : row.details);
  if(!data) return "";
  const items=firewall?firewallContext(data):transcriptContext(data);
  return '<small>'+items.join(" · ")+'</small>';
}
function sysmonPair(data){
  return String(data.Provider).toLowerCase()==="microsoft-windows-sysmon" &&
    (data.Channel==null || String(data.Channel).toLowerCase()==="microsoft-windows-sysmon/operational") &&
    data.Category==="Sysmon" && [8,10].includes(data["Event ID"]);
}
function sysmonNetwork(data){
  return data.Category==="Sysmon" && data["Event ID"]===3 &&
    String(data.Provider).toLowerCase()==="microsoft-windows-sysmon";
}
function networkDirection(initiated){
  if(!["boolean","number","string"].includes(typeof initiated)) return "Direction unknown";
  switch(String(initiated).toLowerCase()){
    case "1": case "true": return "Outbound";
    case "0": case "false": return "Inbound";
    default: return "Direction unknown";
  }
}
function networkEndpoint(ip,port){
  const address=String(ip||"Unknown");
  if(port==null || port==="") return address;
  return (address.includes(":")?"["+address+"]":address)+":"+port;
}
function networkLabels(data){
  if(!sysmonNetwork(data)) return [];
  const omitted=String(data["Network fields omitted"] ?? "").split(", ").includes("Initiated");
  const duplicate=Object.keys(data).some(key=>key!=="Initiated" && /^initiated(?:_[0-9]+)?$/i.test(key));
  const labels=[networkDirection(omitted || duplicate ? null : data.Initiated)];
  if(data.Protocol) labels.push(data.Protocol);
  for(const role of ["Source","Destination"]){
    labels.push(role+" "+networkEndpoint(data[role+"Ip"],data[role+"Port"]));
  }
  if(data.ProcessId!=null) labels.push("PID "+data.ProcessId);
  return labels;
}
function defenderLabels(data){
  if(data.Category!=="Defender") return [];
  const labels=[];
  for(const side of ["Old","New","Blocked"]){
    const target=data[side+" exclusion"];
    if(target) labels.push(side+" exclusion · "+target);
  }
  if(data["Threat Name"]) labels.push(data["Threat Name"]);
  if(data["Action Name"] && data["Action Name"]!=="Not Applicable") labels.push("Reported action · "+data["Action Name"]);
  for(const [key,label] of [["Status Code","Status code"],["Error Code","Error code"],["Resource process ID","Resource PID"]]){
    if(data[key]!=null) labels.push(label+" "+data[key]);
  }
  if(data["Detection Time status"]) labels.push(data["Detection Time status"]);
  if(data["Defender fields omitted"]) labels.push("Omitted · "+data["Defender fields omitted"]);
  return labels;
}
function processRoleLabels(data,path){
  const labels=[];
  if(sysmonPair(data)){
    const omitted=String(data["Sysmon fields omitted"] || "").split(", ");
    for(const side of ["Source","Target"]){
      const image=data[side+"Image"];
      if(image && image!==path && !omitted.includes(side+"Image")) labels.push(side+" image "+image);
      const pid=data[side+"ProcessId"];
      if(pid!=null && !omitted.includes(side+"ProcessId")) labels.push(side+" PID "+pid);
      const user=data[side+"User"];
      if(user && !omitted.includes(side+"User")) labels.push(side+" user "+user);
    }
    if(data["Event ID"]===10 && data.GrantedAccess!=null && !omitted.includes("GrantedAccess"))
      labels.push("GrantedAccess "+data.GrantedAccess);
  }
  for(const key of ["Sysmon fields omitted","Logon fields omitted","RDP fields omitted","Network fields omitted","Task fields omitted"]){
    if(data[key]) labels.push("Omitted · "+data[key]);
  }
  return labels;
}
function serviceLabels(data){
  if(data.Category!=="Service") return [];
  const labels=[];
  if(data.ServiceName) labels.push("Service "+data.ServiceName);
  for(const key of ["Service display name","Reported state","Previous start type","New start type","Service fields omitted"]){
    if(data[key]) labels.push(key+" · "+data[key]);
  }
  const account=data.ServiceAccount || data.AccountName;
  if(account) labels.push("Configured account · "+account);
  if(data.SubjectUserName) labels.push("Installing subject · "+data.SubjectUserName);
  return labels;
}
function coreLabels(d){
  if(!d["Crash clock"]) return [];
  const signal=[d.COREDUMP_SIGNAL_NAME,d.COREDUMP_SIGNAL && "signal "+d.COREDUMP_SIGNAL].filter(Boolean);
  return [d.COREDUMP_COMM,d.COREDUMP_PID && "PID "+d.COREDUMP_PID,...signal,
    d["Crash UTC"]?"Crash "+d["Crash UTC"]:d["Crash clock"]+" crash clock",
    d.COREDUMP_TRUNCATED==="1" && "Truncated dump",d["Clock review"]].filter(Boolean);
}
function journalContext(data){
  const status=data["Time status"];
  const clock=status==="Recorded UTC"?"Reception UTC":
    status==="Outside UTC range"?"Reception outside UTC range":
    ["Missing","Invalid","Repeated"].includes(status)?status+" reception time":"Unresolved reception time";
  return [clock,...coreLabels(data).map(esc),data.Transport && "Transport "+esc(data.Transport),
    data["Sequence number"] && "Sequence "+esc(data["Sequence number"]),
    data["Sequence status"] && data["Sequence status"]!=="Recorded" && esc(data["Sequence status"])+" sequence metadata",
    data["Compressed fields"]?"Entry clocks only":""].filter(Boolean);
}
function apfsEntryContext(data){
  const items=[];
  if(data["Target status"]==="Inode unavailable") items.push("Inode unavailable");
  if(data["Parent inode"]!=null) items.push("Parent inode "+esc(data["Parent inode"]));
  if(data["Time status"]) items.push(esc(data["Time status"]));
  return items;
}
function firewallContext(data){
  const items=[];
  if(data.Direction) items.push(esc(data.Direction));
  if(data.PID!=null) items.push("PID "+esc(data.PID));
  if(data["Recorded time"]) items.push("Local "+esc(data["Recorded time"]));
  items.push(data["UTC offset"]?"Offset "+esc(data["UTC offset"]):"Offset unknown");
  if(data["Local time status"]==="Outside UTC range") items.push("Outside UTC range");
  return items;
}
function linkTargetLabel(value){
  if(typeof value!=="string") return "Unavailable";
  const chars=Array.from(value);
  return chars.length>100?chars.slice(0,96).join("")+"… (expand for full target)":value;
}
function reparseContext(data){
  if(!data?.["Reparse status"]) return [];
  if(data["Reparse status"]!=="Stored") return ["NTFS reparse point",esc(data["Reparse status"])];
  return [esc(data["Reparse type"]),esc(data["Target form"]==="Mount point"?"Directory":data["Target form"]),
          "Substitute · "+esc(linkTargetLabel(data["Substitute name"]))];
}
function symbolicLinkContext(data){
  const labels=[];
  if(data["Link status"]){
    if(data["Link status"]!=="Stored") labels.push("Target omitted");
    else {
      labels.push(data["Target form"]==="Absolute"?"Absolute target":"Relative target");
      if(data["Target display"]==="Percent-escaped bytes") labels.push("Escaped target");
      labels.push(esc(linkTargetLabel(data["Stored target"])));
    }
  }
  return labels;
}
function ext4ClockContext(data){
  const labels=symbolicLinkContext(data);
  if(["Duplicate name","Incomplete directory"].includes(data["Directory status"])){
    labels.push(data["Directory status"]);
    const offset=data["Directory entry offset"];
    if(Number.isSafeInteger(offset) && offset>=0) labels.push("Entry +"+offset);
  }
  if(data["Path display"]==="Percent-escaped bytes") labels.push("Escaped path");
  if(data["Time status"]) labels.push(esc(data["Time status"]));
  else if(data.Precision==="seconds") labels.push("Whole seconds");
  return labels;
}
function transferClockContext(data){
  const items=[];
  if(data["Recorded time"]) items.push("Client clock "+esc(data["Recorded time"]));
  if(data["Inferred year"]) items.push("Inferred UTC · "+esc(data["Inferred year"]));
  else if(data["Time status"]) items.push(esc(data["Time status"]));
  return items;
}
const ownerHint="Stored inode ownership only. A clock does not date ownership or identify an actor. Check the volume and namespace. Hard links and clocks repeat IDs. Older cases may lack owner fields.";
const ownerError="Enter UID or GID followed by a decimal ID from 0 to 4294967294.";
function validOwner(value){
  const match=/^(?:UID|GID) +([0-9]{1,10})$/i.exec(value);
  return !!match && Number(match[1])<4294967295;
}
function apfsInodeClock(row){
  return row.kind==="macOS APFS metadata" && /^APFS (creation|modification|metadata change|access) time$/.test(row.action);
}
function apfsOwnerContext(data){
  const labels=[];
  for(const [label,raw] of [["Owner UID","UID bytes (+72)"],["Group GID","GID bytes (+76)"]]){
    const n=data?.[label];
    if(!Number.isInteger(n) || n<0 || n>=4294967295) continue;
    const bytes=[0,8,16,24].map(shift=>((n>>>shift)&255).toString(16).padStart(2,"0")).join("");
    if(data[raw]===bytes) labels.push(label+" "+n);
  }
  return labels.length?["Stored inode",...labels]:["Ownership unavailable"];
}
function ext4OwnerContext(data){
  if(data?.["Creator OS code"]!==0) return ["Ownership unavailable"];
  const labels=[];
  for(const [name,lo,hi] of [["Owner UID","UID low (+2)","UID high (+120)"],
                             ["Group GID","GID low (+24)","GID high (+122)"]]){
    const value=data[name];
    if(Number.isInteger(value) && value>=0 && value<4294967295 &&
       data[lo]===value%65536 && data[hi]===Math.floor(value/65536)) labels.push(name+" "+value);
  }
  return labels.length?["Snapshot",...labels]:["Ownership unavailable"];
}

function memoryClockContext(data){
  const items=[];
  if(data.Process && ["pslist","psscan","pstree"].includes(data["CSV method"])){
    items.push(data["CSV method"]==="psscan"?"Pool scan · may be stale":data["CSV method"]);
    if(data["Exit evidence"]==="Recorded exit") items.push("Exit recorded");
  }
  if(data["Kernel module"]){
    items.push(esc(data.Platform),esc(data["CSV method"]));
    if(data["Module base"]) items.push("Base "+esc(data["Module base"]));
    if(data["CSV method"]==="modscan") items.push("Pool scan · may be stale");
  }
  if(data["CSV method"]==="lsof" && data.FD!=null){
    items.push(esc(data.Platform),"FD "+esc(data.FD),"Open time unknown");
  }
  if(data["Lifetime warning"]) items.push(esc(data["Lifetime warning"]));
  if(data.Direction) items.push("Direction · "+esc(data.Direction));
  for(const role of ["Creation","Load","Exit","Inode changed","Inode modified","Inode accessed"]){
    const status=data[role+" time status"];
    if(status) items.push(role+" · "+esc(status));
  }
  return items;
}
function srumContext(raw,action){
  if(action!=="Network usage interval") return ["Unrecognized SRUM activity · Check source"];
  // JSON numbers and quoted strings must remain distinct. Older viewers
  // lack the reviver's source token, so recover wide digits from the raw JSON.
  let exact;
  const data=JSON.parse(raw,(key,value,token)=>{
    if(key!=="Bytes sent" && key!=="Bytes received") return value;
    if(typeof value!=="number") return null;
    const digits=token?.source ?? (exact ??= JSON.parse(mapNumberTokens(raw,n=>'"'+n+'"')))[key];
    if(!/^[0-9]{1,20}$/.test(digits) || digits.length===20 && digits>"18446744073709551615") return null;
    return digits.replace(/\B(?=(\d{3})+(?!\d))/g,",");
  });
  if(data["SRUM metadata status"]) return [esc(data["SRUM metadata status"])];
  const parts=["sent","received"].map(direction=>{
    const value=data["Bytes "+direction];
    return value?value+" B "+direction:"Invalid byte count · "+direction;
  });
  if(typeof data.UserID==="string" && data.UserID.length<=256 && /^[Ss]-[0-9]+(?:-[0-9]+){2,18}$/.test(data.UserID))
    parts.push("User SID "+esc(data.UserID));
  return parts;
}
function recentDocsLabels(data){
  const status=data["MRU order"], pos=data["MRU position"], count=data["MRU slots"];
  if(!status) return [];
  const labels=[esc(data["RecentDocs list"] || "RecentDocs")];
  if(status==="Listed" && Number.isInteger(pos) && Number.isInteger(count) &&
     pos>=1 && pos<=count && count<=1024 && data["MRUListEx byte offset"]===4*(pos-1))
    labels.push("MRU "+pos+" of "+count);
  else labels.push(status==="Not listed"?"Outside MRU list":"Order unavailable");
  if(data["MRU missing values"]) labels.push("Missing references");
  return labels;
}
function browserExportWarning(filters){
  if(filters.activity==="kernel-modules") return " Module names and addresses may be sensitive.";
  if(filters.kind==="Linux login accounting" || filters.activity==="linux-login-conflicts")
    return " Login names, host text and address bytes may be sensitive.";
  if(filters.kind==="Linux lastlog2") return " Account names and remote hosts can be sensitive. Verify the selected database view.";
  if(filters.kind==="macOS FSEvents") return " Volume-relative paths can be sensitive. Entries have no individual timestamp.";
  if(filters.kind==="macOS Safari downloads") return " Safari hosts and destination names can be sensitive.";
  if(filters.activity==="download" || filters.kind==="Browser downloads")
    return " Download details may include sensitive URLs and local paths.";
  if(filters.kind==="Windows DHCP settings" || filters.activity==="dhcp") return " Addresses and interface identifiers can be sensitive. Verify network use separately.";
  if(filters.activity==="linux-coredumps") return " Process labels and boot IDs may be sensitive. UTC filters use reception time.";
  if(filters.kind==="Windows Error Reporting" || filters.activity==="wer") return " Application names and report identifiers can be sensitive.";
  if(["ext4-links","disk-links","ntfs-links"].includes(filters.activity)) return " Stored link targets and paths may be sensitive.";
  if(filters.activity==="apfs-quarantine") return " File paths and event UUIDs may be sensitive.";
  if(filters.kind==="macOS Unified Log" || filters.activity==="macos-unified") return " Process labels and boot UUIDs may be sensitive.";
  if(filters.kind==="macOS crash reports" || filters.activity==="macos-crashes") return " Process names and incident IDs may be sensitive.";
  if(filters.kind==="macOS launchd" || filters.activity==="launchd-schedules") return " Job labels and settings can be sensitive. Verify execution separately.";
  if(filters.kind==="Linux Trash metadata") return " Original locations and local deletion clocks may be sensitive.";
  if(filters.kind==="Linux cron") return " User fields, filenames and schedules may be sensitive.";
  if(filters.kind==="Linux systemd timers" || filters.activity==="systemd-timers") return " Unit names and schedules may be sensitive. Verify actual execution separately.";
  if(filters.kind==="Hosts file mappings" || filters.activity==="hosts-file") return " Static mappings can expose internal names and addresses. They do not establish network activity.";
  if(filters.kind==="macOS package receipts" || filters.activity==="package-receipts") return " AI review masks receipt fields. Check notes and other sources for software details.";
  if(filters.kind==="macOS network interfaces" || filters.activity==="network-interfaces") return " MAC addresses can be sensitive. Interface settings alone cannot establish identity or use.";
  if(filters.kind==="macOS privacy settings" || filters.activity==="privacy") return " Bundle IDs can be sensitive. Settings do not prove use.";
  if(filters.kind==="macOS Safari history") return " Host names can be sensitive. Verify the selected database view.";
  if(filters.kind==="macOS quarantine") return " Host names can be sensitive. Verify the selected Launch Services view.";
  if(filters.activity==="visit" || filters.kind==="Browser visits" || filters.kind==="Firefox Places")
    return " Browser records may include sensitive hosts, URLs and titles.";
  return "";
}
function loginLabels(d){
  const host=d["Remote host"], v4=d["IPv4 candidate"], v6=d["IPv6 candidate"];
  return [d.Terminal,host && "Host text · "+host,
    v4 && "IPv4 candidate · "+v4,v6 && "IPv6 candidate · "+v6,
    v6 && d["Address comparison"],d["Time status"]].filter(Boolean);
}
function loginSummary(d){
  const labels=loginLabels(d);
  if(!labels.length) return "";
  return '<span class="loginFields">'+labels.map(label=>
    label==="Different IP literals" && label===d["Address comparison"]?
      '<b class="loginConflict">Different IP literals</b>':'<bdi>'+esc(label)+'</bdi>').join("")+'</span>';
}
function lastlog2Labels(data){
  return [data["PAM service"] && "PAM · "+data["PAM service"],data.Terminal,
    data["Remote host"] && "Remote · "+data["Remote host"],data["Time status"],
    data["History view"] && data["History view"]!=="Main database"?data["History view"]:"Main database only",
    data["History comparison"]].filter(Boolean);
}

function whereFromsLabels(data){
  const labels=[];
  for(const slot of ["Item 1","Item 2"]){
    const value=data[slot+" host"] || data[slot+" status"];
    if(typeof value==="string") labels.push(slot+" · <bdi>"+esc(value)+"</bdi>");
  }
  if(data["Quarantine locator"]) labels.push("Quarantine on same inode");
  return labels;
}

function attributeLabels(data){
  return [data["Quarantine flags (hex)"] && "Flags "+data["Quarantine flags (hex)"],
    data["Time status"],data["Identifier status"] || data["Event identifier"]].filter(Boolean).map(esc);
}

function quarantineLabels(data){
  const labels=[];
  for(const role of ["Origin","Data"]){
    const host=data[role+" URL host"];
    if(host) labels.push(role+" host · "+host);
  }
  if(!data["Quarantine rowid"]) labels.push("URL roles not indexed");
  const view=data["History view"] || data["Database view"];
  if(view) labels.push(view==="Main database" || view==="Main database only · WAL excluded"?"Main database only":view);
  if(data["History comparison"]) labels.push(data["History comparison"]);
  if(data["Time status"]) labels.push(data["Time status"]);
  return labels;
}
function fsEventLabels(data){
  return ["Event "+data["FSEvent ID"],data["Node ID"] && "Node "+data["Node ID"],data["Time status"]].filter(Boolean);
}
function safariDownloadLabels(data){
  return [data["Download index"]!=null && "Entry "+data["Download index"],
    data["Host status"],data["Time status"],data["Entry clocks"]].filter(Boolean);
}
function browserLabels(kind,data){
  if(kind==="macOS Safari downloads") return safariDownloadLabels(data).map(esc);
  const labels=[];
  if(kind==="macOS Safari history"){
    if(data["Host status"]) labels.push(esc(data["Host status"]));
    if(data["Load successful flag"]===0) labels.push("Load flagged unsuccessful");
    if(data["Synthesized flag"]===1) labels.push("Marked synthesized");
    return [...labels,...[data["History view"],data["History comparison"]].filter(Boolean).map(esc)];
  }
  if(kind==="Browser downloads"){
    labels.push("Browser state · "+(data["Download state"] || "Unavailable"));
    if(data["Path field"]==="current_path") labels.push("Current path");
    labels.push(data["Download time status"],data["Redirect chain status"]);
  }
  return [...labels,data["History view"],data["History comparison"]].filter(Boolean).map(esc);
}
function dnsAnswerLabel(d){
  if(d["DNS role"]!=="Response") return "";
  const status=d["DNS answer review"];
  if(!["Direct addresses","No answers","Limited","Truncated","Error response"].includes(status))
    return "DNS answer coverage unavailable";
  const type=String(d["Question type"]), name=type==="1"?"A":type==="28"?"AAAA":type==="255"?"ANY":"Type "+type;
  if(status==="Error response") return name+" · DNS error "+d["Response code"];
  if(status==="Truncated") return name+" · Truncated response";
  if(status==="No answers") return name+" · No answers";
  if(status==="Direct addresses" && String(d["Answer count"])==="1") return name+" · 1 direct answer";
  return name+" · "+(status==="Limited"?"Limited · ":"")+d["Answers inspected"]+" of "+d["Answer count"]+
    (String(d["Answer count"])==="1"?" answer inspected":" answers inspected");
}
function dnsRecordText(r){
  return r.Type+" "+r.Address+" · TTL (raw) "+r["TTL (raw)"]+" · offset "+r["DNS offset"]+" from DNS ID";
}
function packetLabels(d){
  return [d["Capture block"],d.Interface && "Interface "+d.Interface,
    d["Time status"] || (d["Ticks per second"]==="1000000000" && "Nanosecond clock"),dnsAnswerLabel(d)].filter(Boolean);
}
function dhcpClock(value){
  return typeof value==="string"?value.replace("T"," ").replace(/\.0000000Z$/,""):"";
}
function dhcpLabels(d){
  return [d["Lease obtained (UTC)"]?"Lease obtained":"Obtained time unavailable",
    d.DhcpServer && "Server "+d.DhcpServer,
    d["Scheduled expiry (UTC)"] && "Scheduled expiry "+dhcpClock(d["Scheduled expiry (UTC)"])+" UTC",
    d.Review].filter(Boolean);
}
function werLabels(d){
  return [d.EventType,d["Fault Module Name"],d["Exception Code"] && "Exception "+d["Exception Code"],
    d["Time basis"]==="EventTime · UTC FILETIME"?"":d["Time basis"]].filter(Boolean);
}
function unifiedLabels(d){
  return [d["Event type"], d["Message type"], d.PID!=null?"PID "+d.PID:"",
    d.Subsystem, d.Category, d["Time status"]==="Exact UTC"?"":d["Time status"]].filter(Boolean);
}
function crashLabels(d){
  return [d.PID && "PID "+d.PID,d.Exception,d.Signal,
    d["Time basis"]==="Explicit offset in report"?d["Recorded timestamp"]:d["Time basis"],d["Clock review"]].filter(Boolean);
}
function launchdSetting(d){
  if(d.Review) return d.Review;
  if(d.Trigger==="StartInterval") return d.Seconds+(d.Seconds===1?" second":" seconds");
  if(!d["Omitted fields"]) return "Check source";
  return ["Month","Day","Weekday","Hour","Minute"].filter(k=>d[k]!=null)
    .map(k=>k+" "+d[k]).join(" · ") || "All fields omitted";
}
function launchdLabels(d){
  const suffix=d["Array index"]!=null?"["+d["Array index"]+"]":"";
  const labels=[d.Label,d.Trigger+suffix,launchdSetting(d)];
  if(typeof d.Disabled==="boolean") labels.push("Disabled = "+d.Disabled);
  return labels;
}
function binLabels(d){
  const status=d["Original path status"];
  return [status && status!=="Recorded" && status,
    d["Time status"]!=="Recorded UTC" && d["Time status"],
    d["Paired size matches"]===false || d["Paired size matches"]==="False"?"Paired size differs":""].filter(Boolean);
}
function trashLabels(d){
  const clock=d["Time status"]==="Local time only"?d.DeletionDate+" · Local time only":d["Time status"];
  const repeated=["Path","DeletionDate"].filter(key=>d[key+" occurrences"]>1);
  return [clock,d["Path basis"],repeated.length?"First "+repeated.join(" and ")+" used":""].filter(Boolean);
}
function cronLabels(d){
  const basis=d["Spool filename"]!=null?"Spool filename only":d.User?"User field · "+d.User:"";
  return [d.Schedule,basis,"Undated configuration"].filter(Boolean);
}
function timerLabels(d){
  const setting=d.Setting===""?"List reset":d.Setting;
  const target=d["Target unit"];
  if(d.Directive==="Unit" && target===setting) return ["Unit · "+setting];
  return [d.Directive+" · "+setting,d["Reset at"] && "Cleared at "+d["Reset at"],
    target?target+(d["Target basis"]==="Filename default"?" (default)":""):"Target unresolved"].filter(Boolean);
}
function mappingLabels(d){
  return ["Line "+d.Line+" · Name "+d["Name position"],"Undated configuration"];
}
function receiptLabels(d){
  return [d["Receipt version"] && "Receipt version "+d["Receipt version"],d["Version status"],
    d["Filename check"]==="Filename differs from identifier" && d["Filename check"],d["Time status"]].filter(Boolean);
}
function interfaceLabels(d){
  const type=d["Address type"];
  return [type==="Missing" || type==="Unsupported"?"MAC address · "+type:type,
    d["Same address in cases"]?"Same address in "+d["Same address in cases"]:"Undated configuration"].filter(Boolean);
}
function privacyLabels(d){
  return [d["Client bundle ID"] && d["TCC service"],d["Stored decision"] && "Stored · "+d["Stored decision"],
    d["Client form"]!=="Bundle identifier" && d["Client form"],
    d["Time status"]==="Row modified"?"Row modified":"Undated"].filter(Boolean);
}
function prefetchLabels(data){
  const review=data["Path review"];
  const path=review==="One candidate"?"Candidate path":
    review==="Multiple paths"?"Ambiguous paths":
    review==="Unicode mismatch"?"Unicode mismatch":
    review==="Invalid filename section"?"Invalid filename section":null;
  return [data["Run slot"]!=null && "Slot "+data["Run slot"],
    data["FILETIME status"]!=="Recorded UTC" && data["FILETIME status"],
    data["Run count"]!=null && "Recorded count "+data["Run count"],path].filter(Boolean).map(esc);
}
function profileEventLabels(data){
  if(data.Category!=="Network profile") return [];
  return [data["Profile GUID"] && "GUID "+data["Profile GUID"],
    data["Category code"]!=null && "Category code "+data["Category code"],
    data["Profile fields omitted"] && "Omitted · "+data["Profile fields omitted"]].filter(Boolean);
}
function networkProfileLabels(data){
  return [["DateCreated","Created"],["DateLastConnected","Last connected"]].map(([key,label])=>{
    const status=data[key+" status"];
    const stamp=data[key];
    if(!stamp) return label+" · "+(status || "Unavailable");
    return label+" · "+String(stamp).replace(/^(\d{4}-\d\d-\d\d)T/,"$1 ")+" local"+(status==="Local · weekday mismatch"?" · weekday mismatch":"");
  });
}
function timezoneKind(kind){
  return kind==="Windows timezone settings" || kind==="Linux timezone declaration";
}
function timezoneLabels(d){
  const labels=["Configuration only",d["Control set"] || d.Setting];
  if(Number.isInteger(d["Bias (minutes)"])) labels.push("Base bias "+d["Bias (minutes)"]+" min");
  if(d.DynamicDaylightTimeDisabled===1) labels.push("Dynamic daylight time disabled");
  return labels.filter(Boolean);
}
function versionKind(kind){
  return ["Windows OS version","Linux OS release","macOS system version"].includes(kind);
}
function versionLabels(kind,d){
  if(kind==="Windows OS version"){
    const conflict=d.CurrentBuild && d.CurrentBuildNumber && d.CurrentBuild!==d.CurrentBuildNumber;
    return [d.DisplayVersion && "Version "+d.DisplayVersion,d.EditionID,d.InstallationType,
      conflict && "Build values differ",d.CurrentBuild && "CurrentBuild "+d.CurrentBuild,
      d.CurrentBuildNumber && "CurrentBuildNumber "+d.CurrentBuildNumber,
      d.UBR!=null && "UBR "+d.UBR,d["Registry view"],d["Hive comparison"]].filter(Boolean);
  }
  const version=d["Version ID"] || d["Product version"],build=d["Build ID"] || d["Build version"];
  return [d["Distribution ID"] && "ID "+d["Distribution ID"],version && "Version "+version,
    d["Version extra"],build && "Build "+build].filter(Boolean);
}
function auditLabels(data,target){
  return [data["Record type"]!==target && data["Record type"],data["Audit serial"] && "Serial "+data["Audit serial"],
    data["Audit node"] && "Node "+data["Audit node"],data.SourceIp && "Address "+data.SourceIp,
    data["Audit session"] && "Session "+data["Audit session"],data["Operation warning"],
    data["Account ID"] && "Account ID "+data["Account ID"],data["Time status"]].filter(Boolean);
}
function validUnixUid(text){
  return typeof text==="string" && /^[0-9]{1,10}$/.test(text) && Number(text)<4294967295;
}
const taskIdsError="Use different, same, incomplete or a role and decimal ID such as EUID 0.";
const taskIdsNotice="Task creation cannot date a change in IDs. Check the capture and user namespace before interpreting differences.";
function validTaskIds(text){
  return /^(different|same|incomplete)$/i.test(text) || validUnixUid(/^E?[UG]ID +([0-9]+)$/i.exec(text)?.[1]);
}
function taskIdContext(fields){
  const labels=[];
  const usable=n=>Number.isInteger(n) && n>=0 && n<4294967295;
  const show=n=>usable(n)?n:n===4294967295?"reserved":"unavailable";
  for(const role of ["UID","GID"]){
    const pair=[fields[role],fields["E"+role]];
    if(pair.every(usable) && pair[0]===pair[1]) labels.push(role+" and E"+role+" "+pair[0]);
    else labels.push((role==="UID"?"Task ":"")+role+" "+show(pair[0]),"E"+role+" "+show(pair[1]));
  }
  return labels;
}
const pamError="Enter an exact PAM name or use UID followed by a number from 0 to 4294967294.";
const pamAccount=/^[A-Za-z0-9_.][A-Za-z0-9_.$@+-]{0,254}$/;
function validPamBy(text){
  return pamAccount.test(text) || validUnixUid(/^UID +([0-9]+)$/i.exec(text)?.[1]);
}
const uidError="Enter a decimal Unix UID from 0 to 4294967294.";
function uidNotice(uid){
  return "UID "+Number(uid)+" can be reused. Check the host, namespace and time before attributing activity. ";
}
function pidInTaskLabel(row,fields){
  const label=row.historical_path || row.path;
  return (row.action==="Linux memory task observed" && label==="Linux PID "+fields.PID+" · TID "+fields.TID) ||
    (row.action==="macOS memory process observed" && label==="macOS PID "+fields.PID);
}
function accountListing(kind){
  return kind==="Unix passwd entries" || kind==="macOS local accounts";
}
function accountLabels(data){
  const uid=data["Recorded UID"], gid=data["Recorded GID"];
  if(!validUnixUid(uid) || !validUnixUid(gid)) return [];
  return ["Listed UID "+uid,"Primary GID "+gid,"Undated setting",
          ...(Number(data["Name count"])>1?["First short name only"]:[])];
}
function uidContext(row,fields){
  if(fields===undefined){
    try{fields=JSON.parse(row.details);}catch{return [];}
  }
  if(accountListing(row.kind) && row.action==="Local account listed" && fields)
    return accountLabels(fields).map(esc);
  const value=fields?.UID;
  if(row.kind==="Linux authentication" && ["PAM session opened","PAM session closed"].includes(row.action)){
    const labels=validUnixUid(value)?["PAM session UID "+value]:[];
    if(typeof fields?.Computer==="string" && fields.Computer.length<=255) labels.push("Host "+esc(fields.Computer));
    const name=fields?.["PAM by name"], uid=fields?.["PAM by UID"], status=fields?.["PAM by status"];
    if(status==="Unresolved") labels.push("PAM by unresolved");
    if(row.action==="PAM session opened" && validUnixUid(uid)){
      if(status==="Name and UID" && typeof name==="string" && pamAccount.test(name))
        labels.push("By "+esc(name),"By UID "+uid);
      if(status==="UID only" && name===undefined) labels.push("By UID "+uid);
    }
    return labels;
  }
  if(row.kind==="Memory observations" && row.action==="Linux memory task observed" &&
      fields?.Platform==="Linux" && fields["CSV method"]==="pslist") return taskIdContext(fields);
  if(!Number.isInteger(value) || value<0 || value>=4294967295) return [];
  if(row.kind==="Linux lastlog" && row.action==="Last login slot recorded") return [esc(row.locator)];
  if(row.kind!=="Memory observations") return [];
  if(row.action==="macOS memory process observed" && fields.Platform==="macOS") return ["Process UID "+value];
  if(row.action!=="Linux memory task observed" || fields.Platform!=="Linux") return [];
  const labels=["Task UID "+value], effective=fields.EUID;
  if(Number.isInteger(effective) && effective>=0 && effective<4294967295) labels.push("EUID "+effective);
  return labels;
}

function fileHandleContext(row,d){
  if(row.action!=="Memory handle observed" || d["Object type"]!=="File") return [];
  const labels=[d.Handle?"File handle "+esc(d.Handle):"File handle"];
  if(!d["Object name"]) labels.push("Name unavailable");
  else if(d["Object name basis"]!=="Literal CSV Name field") labels.push("Name spacing unverified");
  else if(d["Name spacing"]) labels.push(esc(d["Name spacing"]));
  return labels;
}

function eventLabel(e, related) {
  const status = pathLabels.get(e.path_status);
  const badge = status ? '<span class="path-state '+e.path_status+'">'+status+'</span>' : "";
  const context = [];
  let logon = "", isLogon = false;
  if(e.kind==="macOS launchd" && e.action==="launchd schedule setting")
    context.push(...launchdLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Windows Error Reporting") context.push(...werLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="macOS Unified Log") context.push(...unifiedLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="macOS crash reports") context.push(...crashLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Recycle Bin") context.push(...binLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Linux Trash metadata") context.push(...trashLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Linux cron") context.push(...cronLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Linux systemd timers") context.push(...timerLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Hosts file mappings") context.push(...mappingLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="macOS package receipts") context.push(...receiptLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="macOS network interfaces") context.push(...interfaceLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="macOS privacy settings") context.push(...privacyLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Windows DHCP settings") context.push(...dhcpLabels(JSON.parse(e.details)).map(esc));
  const profile=e.kind==="Windows network profiles";
  if(profile) context.push(...networkProfileLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Windows shutdown clock"){
    const d=JSON.parse(e.details);
    context.push(...[d["Control set"],d["Time status"]].filter(Boolean).map(esc));
  }
  if(e.kind==="Linux Audit authentication") context.push(...auditLabels(JSON.parse(e.details),e.path).map(esc));
  if(timezoneKind(e.kind)) context.push(...timezoneLabels(JSON.parse(e.details)).map(esc));
  if(accountListing(e.kind) || e.kind==="Linux authentication" || e.kind==="Linux lastlog")
    context.push(...uidContext(e));
  if(versionKind(e.kind)) context.push(...versionLabels(e.kind,JSON.parse(e.details)).map(esc));
  if(e.kind==="Packet capture") context.push(...packetLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Linux journal export" || e.kind==="Linux native journal") context.push(...journalContext(JSON.parse(e.details)));
  if(apfsInodeClock(e)){
    try{context.push(...apfsOwnerContext(JSON.parse(e.details)));}
    catch{context.push("Ownership unavailable");}
  }
  if(e.kind==="Linux ext4 metadata"){
    try{const d=JSON.parse(e.details);context.push(...ext4ClockContext(d),...ext4OwnerContext(d));}
    catch{context.push("Ownership unavailable");}
  }
  if(e.kind==="Cloud transfers") context.push(...transferClockContext(JSON.parse(e.details)));
  if(e.kind==="MFT"){
    try{context.push(...reparseContext(JSON.parse(e.details)));}
    catch{context.push("MFT details unavailable");}
  }
  if(e.kind==="macOS APFS metadata" && e.action==="APFS symbolic link"){
    const data=JSON.parse(e.details);
    context.push(...symbolicLinkContext(data),...apfsOwnerContext(data));
  }
  if(e.kind==="macOS APFS metadata" && e.action==="APFS WhereFroms attribute")
    context.push(...whereFromsLabels(JSON.parse(e.details)));
  if(e.kind==="macOS APFS metadata" && e.action==="APFS quarantine attribute")
    context.push(...attributeLabels(JSON.parse(e.details)));
  if(e.kind==="macOS APFS metadata" && e.action==="APFS directory entry added")
    context.push(...apfsEntryContext(JSON.parse(e.details)));
  if(e.kind==="PowerShell transcripts") context.push(...transcriptContext(JSON.parse(e.details)));
  if(shortcutKind(e.kind)){
    const data=JSON.parse(e.details);
    context.push(...linkClockContext(e,data));
    if(data["Tracker machine"]) context.push("Tracker <bdi>"+esc(data["Tracker machine"])+"</bdi>");
    if(data["Volume serial"]) context.push("Volume <bdi>"+esc(data["Volume serial"])+"</bdi>");
    if(networkIcon(data)) context.push("Network icon path");
    if(data["Link arguments"]) context.push("Arguments recorded");
  }
  if(e.kind==="Zone.Identifier"){
    const data=JSON.parse(e.details);
    context.push("Zone "+esc(data.ZoneId)+" · "+esc(data.Zone));
    if(data["Stream storage"]) context.push(esc(data["Stream storage"]));
    if(data.HostUrl) context.push("HostUrl recorded");
    else if(data.ReferrerUrl) context.push("ReferrerUrl recorded");
    if(data["Attribute list SHA-256"]) context.push("Attribute list");
  }
  if(e.kind==="macOS FSEvents") context.push(...fsEventLabels(JSON.parse(e.details)).map(esc));
  if(e.kind==="macOS quarantine") context.push(...quarantineLabels(JSON.parse(e.details)).map(esc));
  if(browserKind(e.kind) || e.kind==="macOS Safari history" || e.kind==="macOS Safari downloads") context.push(...browserLabels(e.kind,JSON.parse(e.details)));
  const login=e.kind==="Linux login accounting";
  if(e.kind==="Linux lastlog2") context.push(...lastlog2Labels(JSON.parse(e.details)).map(esc));
  if(e.kind==="Windows events"){
    const a=JSON.parse(e.details);
    isLogon=securityLogon(a);
    logon=logonLabel(a);
    context.push(...networkLabels(a).map(esc),...processRoleLabels(a,e.path).map(esc),...serviceLabels(a).map(esc));
    const rdp=rdpServerCode(a);
    context.push(...logonContext(a).map(esc),...rdpLabels(a,e.path).map(esc));
    if((isLogon || rdp || a.Category==="Task" || a.Category==="Network profile" || sysmonNetwork(a) || sysmonPair(a)) && a.Computer) context.push("Host "+esc(a.Computer));
    context.push("Event "+esc(a["Event ID"])+" · Record "+esc(exactRecordId(a,e.locator)));
    const user=isLogon ? a.TargetUserName : a.TargetUserName||a.User||a.SubjectUserName||a.AccountName;
    const ip=a.IpAddress||a.SourceIp||a.Address||a.ClientAddress;
    if(user && !rdp && !sysmonPair(a) && user!==e.path && a.Category!=="Service") context.push(esc(user));
    if(ip && !rdp && !isLogon && !sysmonNetwork(a)) context.push(esc(ip));
    if(!logon && a.LogonType!=null) context.push("Logon type "+esc(a.LogonType));
    if(a.DestinationIp && !sysmonNetwork(a)) context.push("Destination "+esc(networkEndpoint(a.DestinationIp,a.DestinationPort)));
    context.push(...profileEventLabels(a).map(esc));
    if(a.Category==="Task") context.push(...schedulerLabels(a).map(esc));
    if(a.Category==="Process" && a["Event ID"]===4688 && a.NewProcessId) context.push("New PID "+esc(a.NewProcessId));
    if(a.Category==="PowerShell" && a.Execution_ProcessID) context.push("Writer PID "+esc(a.Execution_ProcessID));
    if(a.Category==="Defender"){
      if(a.Computer) context.push("Host "+esc(a.Computer));
      context.push(...defenderLabels(a).map(esc));
    }
  }
  if(e.kind==="Firewall records") context.push(...firewallContext(JSON.parse(e.details)));
  if(e.kind==="SRUM network usage") context.push(...srumContext(e.details,e.action));
  if(e.entity?.startsWith("registry:") || e.kind==="RecentDocs" || e.kind==="UserAssist"){
    const a=JSON.parse(e.details);
    if(e.kind==="RecentDocs") context.push(...recentDocsLabels(a));
    if(a["Registry view"]) context.push(esc(a["Registry view"]));
    if(a["Hive comparison"]) context.push(esc(a["Hive comparison"]));
    if(e.kind==="RecentDocs"){
      if(a["Value name"]) context.push("Value "+esc(a["Value name"]));
    }else for(const key of ["Value name","Scope","Service name","Start mode","Profile SID","Manager","User SID","Target type","Publisher"]){
      if(a[key] && a[key]!==e.path) context.push(esc(a[key]));
    }
  }
  if(e.kind==="Prefetch" || e.kind==="UserAssist"){
    const a=JSON.parse(e.details);
    if(e.kind==="Prefetch") context.push(...prefetchLabels(a));
    else context.push("Count "+esc(a["Recorded count"]??a["Run count"]));
    context.push(esc(e.source));
  }
  if(e.kind==="Memory observations"){
    const a=JSON.parse(e.details);
    if(a.PID!=null && !pidInTaskLabel(e,a)) context.push("PID "+esc(a.PID));
    if(a.PPID!=null) context.push("Parent PID "+esc(a.PPID));
    if(a["Session ID"]!=null) context.push("Session "+esc(a["Session ID"]));
    if(a["User name"]) context.push("Account context "+esc(a["User name"]));
    if(a.Owner) context.push("Owner "+esc(a.Owner));
    if(a.State) context.push(esc(a.State));
    if(a["File offset"]!=null) context.push("File offset "+esc(a["File offset"]));
    context.push(...fileHandleContext(e,a),...uidContext(e,a),...memoryClockContext(a));
    context.push(esc(e.source));
  }
  // A rename pair can also record a move. Keep the observed parent IDs visible
  // even when one of the parent paths is missing or ambiguous.
  if(e.kind==="USN Journal" && (e.entity?.startsWith("usn3:") || e.action.includes("Rename"))){
    const journal=JSON.parse(e.details);
    const parent=journal["Parent ID bytes"] || journal["Parent reference"];
    if(journal["USN version"]){
      context.push("USN v"+esc(journal["USN version"]));
      if(related) context.push(journal["ID status"]?"Ungrouped":"File "+esc(journal["File ID bytes"]));
    }
    if(parent && e.action.includes("Rename")) context.push("Parent "+esc(parent));
  }
  if (related && !login && e.kind!=="Windows Error Reporting" && e.kind!=="macOS crash reports" && e.kind!=="macOS Unified Log" && e.action!=="launchd schedule setting" && e.kind!=="Linux cron" && e.kind!=="Linux Trash metadata" && e.kind!=="Linux systemd timers" && e.kind!=="Hosts file mappings" && e.kind!=="Windows DHCP settings" && e.kind!=="macOS package receipts" && e.kind!=="macOS network interfaces" && !accountListing(e.kind) && !isLogon && e.kind!=="Packet capture" && !e.entity?.startsWith("usn3:") && e.kind!=="Linux journal export" && e.kind!=="Linux native journal" && e.kind!=="PowerShell transcripts" && e.kind!=="Memory observations" && e.kind!=="Browser visits" && e.kind!=="macOS Safari downloads" && e.kind!=="macOS FSEvents" && !shortcutKind(e.kind))
    context.push(esc(ident(e.entity)));
  const logonText = logon ? '<span class="logon-kind">'+esc(logon)+'</span>' : "";
  return '<span class="event-title"><strong>'+esc(e.action)+'</strong>'+logonText+badge+'</span>'+
    '<small><bdi class="event-path">'+esc(e.historical_path || e.path || (e.kind==="Recycle Bin"?"Original path unresolved":""))+'</bdi>'+
    (login ? loginSummary(JSON.parse(e.details)) : profile ? "<br>"+context.join("<br>") : context.length ? ' · '+context.join(" · ") : "")+'</small>';
}
let info, files=[], selected, mode="history", events=[], more=false, listRequest=0, eventRequest=0;
async function api(route, params={}) {
  const response = await fetch(route+"?"+new URLSearchParams(params));
  if (!response.ok) throw new Error("Failed to load "+route);
  return route==="findings"?parseEvidenceJSON(await response.text()):response.json();
}
window.addEventListener("unhandledrejection", () => {
  $("error").hidden=false;
  $("error").textContent="Unable to read the case. Check the local server and reload.";
});
// Show the literal path for path-based groups. File references can span
// renames, and URL or event display labels are not local file paths.
function fileGroupPath(f){
  return /^(path|observation):/.test(f.entity) && /^(?:[a-z]:[\\/]|\\)/i.test(f.path) ? f.path : "";
}
function renderList(){
  const index=Array.prototype.indexOf.call($("files").children,document.activeElement);
  $("files").innerHTML=files.map(f =>
    '<button class="file '+(selected?.id===f.id?"chosen":"")+'" title="'+esc(fileGroupPath(f)||f.name)+'" data-file="'+f.id+'">'+fileIcon(f.name)+
    '<span><strong><bdi>'+esc(f.name)+'</bdi></strong><small><bdi>'+
    esc(f.entity.startsWith("visit:")?f.path:fileGroupPath(f)||ident(f.entity))+'</bdi></small></span><b>'+num(f.n)+'</b></button>'
  ).join("") + (more?'<button class="more" id="next">More files ↓</button>':"") +
    (!files.length?'<p class="empty">No matching names or paths</p>':"");
  $("count").textContent=num(files.length)+(more?"+":"");
  // After paging, the old More button's position holds the first new file.
  if(index>=0) $("files").children[Math.min(index,files.length-1)]?.focus();
}
async function loadFiles(append=false){
  const request=++listRequest;
  const batch=await api("files",{q:$("search").value,offset:append?files.length:0});
  if(request!==listRequest) return;
  for(const f of batch) if(f.entity.startsWith("bin:")) f.name="Unresolved Recycle Bin path";
  files=append?files.concat(batch):batch;
  more=batch.length===60;
  if(!append) {
    $("files").scrollTop=0;
    select(files[0]);
  } else renderList();
}
function select(f) {
  selected=f;
  mode="history";
  renderList();
  loadEvents();
}
async function loadEvents(append=false){
  const request=++eventRequest;
  const detail=$("detail");
  const switching=detail.contains(document.activeElement) && document.activeElement.dataset.mode===mode;
  if(!append){
    // The selected file has already changed. Never leave the old records or
    // export control actionable while the next history request is in flight.
    events=[];
    detail.innerHTML='<p class="empty" role="status">Loading file history…</p>';
  }
  if(!selected) {
    $("detail").innerHTML='<p class="empty">Try a current or former filename, a folder path, or review evidence coverage.</p>';
    return;
  }
  const f=selected, related=mode==="related";
  let batch;
  try{
    batch=await api(mode,{id:f.id,offset:append?events.length:0});
  }catch{
    if(request!==eventRequest) return;
    if(!append) detail.replaceChildren();
    detail.querySelector(".historyError")?.remove();
    const error=document.createElement("p");
    error.className="warning historyError";
    error.setAttribute("role","alert");
    error.textContent=append?"Could not load more records. Try again.":
      "Could not load this history. Select the file again to retry.";
    detail.append(error);
    return;
  }
  if(request!==eventRequest) return;
  const start=append?events.length:0;
  events=append?events.concat(batch):batch;
  const ntfs=f.entity.startsWith("ntfs:"), memory=f.entity.startsWith("memory:");
  const inode=/^(apfs|ext4):\d+:\d+$/.test(f.entity);
  const journal=f.entity.startsWith("usn3:");
  const subtitle=journal?esc(ident(f.entity)):memory?"Memory observation":ntfs ? "File reference "+esc(f.entity.slice(5))+" &nbsp;·&nbsp; "+num(f.n)+" records" : esc(f.path);
  const visit=f.entity.startsWith("visit:");
  const explanation=f.entity.startsWith("transcript:") && !related?hints["PowerShell transcripts"]:visit?"Same exact URL in a single History view. "+hints["Browser visits"]:memory?(related?"These records share a name or endpoint. Verify the capture, host and creation time before linking them.":hints["Memory observations"]):
    related?"These observations share a current or former name. Verify the path, volume and file reference before linking them.":
    journal?(f.entity.includes(":row-")?"The stored file ID is unusable. This observation is separate.":
      "Same 128-bit file ID in one journal. Names may change. Verify the parent ID and source before linking records."):
    inode?esc(ident(f.entity))+" on one volume. Hard links share inode clocks. Check each name and parent separately.":
    f.entity.startsWith("bin:")?"The original path is unresolved. Check the header and source independently.":
    f.entity.startsWith("artifact:")?"One source observation. Check the original record and corroborate related activity.":
    f.entity.startsWith("task:")?hints["Task definitions"]:
    f.entity.startsWith("zone:")?hints["Zone.Identifier"]:
    f.entity.startsWith("registry:")?(hints[batch[0]?.kind] || "Check the original Registry key and corroborate activity independently."):
    ntfs?"":"Grouped by matching path or name only. Different files may have used this location.";
  let html='<div class="subject">'+fileIcon(f.name)+'<div><h2>'+esc(f.name)+'</h2><p>'+subtitle+'</p></div></div>'+
    '<div class="tabs"><button data-mode="history" aria-pressed="'+(!related)+'" class="'+(!related?"active":"")+'">Timeline</button>'+
    (visit || f.entity.startsWith("bin:")?"":'<button data-mode="related" aria-pressed="'+related+'" class="'+(related?"active":"")+'">Possible matches</button>')+
    (related?'':'<button class="toCase" id="scopeFile">Filter &amp; export</button>')+
    '<span class="utc">UTC</span></div>';
  if(explanation) html+='<p class="notice">'+explanation+'</p>';
  html+=eventHTML(events,related);
  if(!events.length) html+='<p class="empty">No other records share these names.</p>';
  if(batch.length===100) html+='<button class="more" id="older">Show more records ↓</button>';
  const paging=append && document.activeElement===$("older");
  detail.innerHTML=html;
  if(paging){
    const next=detail.querySelector('[data-record="'+Math.min(start,events.length-1)+'"]');
    next?.focus({preventScroll:true});
    next?.scrollIntoView({block:"center"});
  }else if(switching && document.activeElement===document.body && !$("explorer").hidden){
    detail.querySelector(".tabs .active")?.focus();
  }
}
// Timeline filters include the whole boundary second. Accept only an explicit
// UTC clock and keep datetime-local fields within the Windows timestamp range.
function contextBounds(value){
  if(typeof value!=="string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7}0{0,2})?(?:Z|\+00:00)$/.test(value)) return null;
  const second=value.slice(0,19);
  const instant=Date.parse(second+"Z"), first=Date.UTC(1601,0,1), last=Date.UTC(9999,11,31,23,59,59);
  if(!Number.isFinite(instant) || instant<first || instant>last) return null;
  const format=ms=>new Date(ms).toISOString().slice(0,19);
  if(format(instant)!==second) return null;
  return [format(Math.max(first,instant-300000)),format(Math.min(last,instant+300000))];
}

// The day header supplies the date. Keep the full indexed instant on
// each row and show every fractional digit, including the 100 ns tick.
function eventTime(value){
  if(!value) return '<time aria-label="Undated">—</time>';
  const clock=String(value).slice(11).replace(/(?:Z|\+00:00)$/,"");
  return '<time datetime="'+esc(value)+'" title="'+esc(value)+'" aria-label="'+esc(value)+'">'+
    esc(clock.slice(0,8))+(clock.length>8?'<small>'+esc(clock.slice(8))+'</small>':"")+'</time>';
}
function validHostLabel(text){
  if(typeof text!=="string" || !/^[A-Za-z0-9._-]{1,254}$/.test(text) || !/[A-Za-z]/.test(text)) return false;
  const name=text.replace(/\.$/,""), parts=name.split(".");
  return name.length<=253 && !["unknown","localhost","localhost6","ip6-localhost","none","null","unspecified"].includes(parts[0].toLowerCase()) &&
    parts.every(part=>/^[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?$/.test(part));
}
function hostLabelCaption(row){
  const data=JSON.parse(row.details);
  if(row.kind==="Windows events") return "Event computer · "+esc(data.Computer);
  if(row.kind==="PowerShell transcripts") return "Transcript machine · "+esc(data.Machine);
  if(row.kind==="Linux authentication") return "Authentication log · "+esc(data.Computer);
  return "Configuration · "+esc(data["Name role"])+(data["Source layout"]?" · "+esc(data["Source layout"]):"");
}
function eventHTML(records,related,hostLabel=false){
  let html="";
  let previous="";
  for (const [i,e] of records.entries()) {
    const day=e.time?e.time.slice(0,10):"Undated records";
    if(day!==previous) {
      const title=e.time?new Date(day+"T00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"long",year:"numeric",timeZone:"UTC"}):day;
      html+='<div class="label day"><span>'+esc(title)+(e.time?' · UTC':'')+'</span><span>Activity &amp; path</span><span>Artifact</span></div>';
      previous=day;
    }
    const tone=e.action.includes("deleted")||e.kind==="Recycle Bin"?"red":
      e.action.includes("Rename")?"blue":!e.time?"grey":"";
    html+='<button class="event '+tone+'" data-record="'+i+'">'+eventTime(e.time)+
      '<span class="track"></span><span class="action">'+eventLabel(e,related)+
      (hostLabel?'<small>'+hostLabelCaption(e)+'</small>':"")+
      '</span><span class="tag">'+esc(e.kind)+
      '</span><span class="arrow">›</span></button>';
  }
  return html;
}
// Render trusted case metadata separately from fields named by an artifact.
// Use the same clock references in record dialogs and the combined timeline.
function evidenceValue(kind,key,value) {
  if(kind==="Windows DHCP settings"){
    if(key==="Lease") return String(value)+" seconds";
    if(key==="Value names" && Array.isArray(value)) return value.join(", ");
  }
  if(kind==="PowerShell transcripts" && key==="UTC candidates" && Array.isArray(value)){
    return value.map(item=>String(item?.UTC)+"  (offset "+String(item?.["UTC offset"])+")").join("\n");
  }
  if(kind==="Packet capture" && key==="DNS address records" && Array.isArray(value) &&
     value.length<=32 && value.every(r=>r && typeof r.Address==="string" && Number.isInteger(r.Answer))){
    return value.map(r=>"Answer "+r.Answer+" · "+dnsRecordText(r)).join("\n");
  }
  if(kind==="Cloud transfers" && key==="Year evidence" && Array.isArray(value) && value.every(x=>typeof x==="string")){
    return value.join("\n");
  }
  return typeof value==="object"?JSON.stringify(value):value;
}
function evidenceText(kind,key,value){
  // Give narrow dialogs a wrap point without adding characters to copied timestamps.
  return esc(evidenceValue(kind,key,value)).replace(/^(\d{4}-\d\d-\d\d)(?=T\d\d:\d\d:\d\d)/,"$1<wbr>");
}
// Keep both values even when an event also contains a field named "Source".
function evidenceDetails(container, row, data, caseLabel) {
  const taskTriggers=row.kind==="Task definitions" ? window.taskTriggerGroups?.(data) || [] : [];
  const logon = row.kind === "Windows events" && securityLogon(data);
  const iconOnly = row.action==="Shortcut icon reference";
  let hint = iconOnly ?
    "Only the icon reference is available. The link target remains unresolved." :
    row.action==="DestList reference" ?
    "Review this DestList entry independently from any Shell Link. Its modification time describes the entry and cannot establish an open or execution." :
    row.kind==="Jump Lists" && data["DestList path match"]==="Different" ?
    "The Shell Link and DestList paths differ. Check the separate DestList entry for its modification time. Target timestamps cannot establish execution." :
    row.kind==="Memory observations" && row.action==="macOS memory process observed" ?
    "Check the capture, symbols and recorded start. Task labels can change and PIDs can recur. Compare with an IPS launch in Combined timeline." :
    logon ? logonGuidance(data) : hints[row.kind];
  const transcript=row.kind==="PowerShell transcripts";
  const defender=row.kind==="Windows events" && data.Category==="Defender";
  const special=[];
  if(row.kind==="macOS package receipts"){
    special.push(["Installer receipt",["Package identifier","Receipt version","Version status","Filename check","Encoding","Version location"]],
      ["InstallDate",["Recorded timestamp","Time status","Precision","Time basis","Date bits","Date location"]]);
  }
  if(row.kind==="Recycle Bin"){
    if(!row.path) hint="Original path unresolved. The header and any same-folder $R pairing are independent of the path. Verify both before attributing a file.";
    special.push(["Recycle Bin header",["$I version","Original size","FILETIME","Time basis","Time status","Precision"]],
      ["Original path field",["Original path status","Path field offset","Declared UTF-16 units","Path field bytes","Terminator offset","Trailing bytes"]],
      ["Same-folder companion",["Paired $R in folder","Paired $R NTFS reference","Paired $R bytes","Paired size matches","Paired $R SHA-256"]]);
  }
  if(row.kind==="RecentDocs" && data["MRU order"]){
    hint="Position 1 is most recent within this key. The shared key time cannot date a reference or prove a file was opened.";
    special.push(["RecentDocs order",["RecentDocs list","Value name","MRU order","MRU position","MRU slots",
      "MRU missing values","MRUListEx value","MRUListEx byte offset","Key last write (shared)",
      "Key last write FILETIME","Key last write FILETIME status"]]);
  }
  if(accountListing(row.kind)){
    special.push(["Local account declaration",["User","Recorded UID","UID","Recorded GID","Primary GID",
                  "Name count","Encoding","Line number","Byte offset","Line bytes","Context"]]);
  }
  if(row.kind==="Linux authentication" && ["PAM session opened","PAM session closed"].includes(row.action)){
    hint="User and UID describe the session target. The name and UID after “by” may have different origins. Verify operator identity and execution separately.";
    special.push(["Session target",["User","UID","PAM service","Computer","Program","Log PID"]],
                 ["Reported by field",["PAM by status","PAM by name","PAM by UID"]],
                 ["Log clock",["Recorded timestamp","UTC offset","Time basis","Time status"]]);
  }
  if(row.kind==="Linux journal export"){
    special.push(["Export sequence",["Sequence ID","Sequence number","Sequence status","Sequence ID fields",
                  "Sequence number fields","Sequence ID offset","Sequence number offset"]]);
  }
  if(row.kind==="Linux native journal"){
    special.push(["Entry clocks",["Recorded timestamp","Time basis","Precision","Time status","Monotonic microseconds",
                  "Boot ID","Source Unix microseconds","Source timestamp status","Source timestamp fields"]],
                 ["Journal index",["Journal state","Layout","File ID","Sequence ID","Sequence number",
                  "Record number","Index slot offset","Byte offset","Entry bytes"]],
                 ["Referenced fields",["Data references","Compressed fields","System unit","Unit data offset",
                  "Transport","Transport data offset","Source data offset","Context"]]);
  }
  if(row.kind==="macOS FSEvents"){
    special.push(["Volume activity",["FSEvent ID","Node ID","Flags","Recorded flags","Uninterpreted flags",
                  "Time status","Context","Path status","Path bytes (hex)"]],
                 ["Decoded page",["Layout","Page offset","Page bytes","Page header word","Entry bytes",
                  "3SLD extra word","Hash scope","Gzip members","Decoded bytes","Decoded SHA-256"]]);
  }
  if(row.kind==="macOS Safari downloads"){
    special.push(["Download entry",["Download index","Web host","Scheme","Host status","Destination name",
                  "Progress bytes","Expected bytes"]],
                 ["Entry clock",["Clock key","Recorded timestamp","Precision","Time basis","Date bits",
                  "Time status","Entry clocks","Encoding","Context"]]);
  }
  if(row.kind==="Linux Audit authentication"){
    special.push(["Audit result",["Record type","Audit result","Audit operation","Operation warning","Audit node","SourceIp","User","Account encoding","Account ID"]],
                 ["Record clock",["Recorded timestamp","Recorded precision","Time basis","Time status","Audit serial"]],
                 ["Reported identifiers",["Log PID","Audit UID","Login UID","Audit session","Context"]],
                 ["Compressed source",["Compression","Hash scope","Decoded bytes","Decoded SHA-256"]]);
  }
  if(row.kind==="MFT" && data["Reparse status"]){
    hint="Undated MFT snapshot. STRATA never opens the target. The print name can differ from the substitute name. Verify the parent and volume.";
    if(data["Reparse status"]==="Stored")
      hint+=" Value and path buffer offsets use MFT stream bytes after FILE sector fixups. Name offsets start at the path buffer.";
    else hint+=" Target withheld. Check the reparse status and source coverage.";
    special.push(["NTFS reparse point",["Reparse status","Reparse type","Reparse tag","Target form","Symlink flags"]],
                 ["Substitute name",["Substitute name","Target display","Target SHA-256","Substitute offset","Target length (bytes)","Target bytes (hex)"]],
                 ["Display text",["Print name","Print display","Print offset","Print length (bytes)","Print bytes (hex)"]],
                 ["Resident attribute",["FILE reference","FILE bytes","Name instance","Name attribute offset","Attribute instance","Attribute offset","Reparse value offset",
                                         "Reparse bytes","Reparse SHA-256","Path buffer offset"]]);
  }
  if(row.kind==="macOS APFS metadata" && row.action==="APFS symbolic link"){
    hint="Undated symbolic link. STRATA never follows the target. Verify the volume and checkpoint. The attribute hash includes any final NUL. The target hash excludes it.";
    if(data["Target display"]==="Percent-escaped bytes") hint+=" Each %HH represents one byte.";
    special.push(["Symbolic link",["Link status","Stored target","Target display","Target form","Target SHA-256"]],
                 ["Target bytes",["Target container byte","Target length (bytes)","Target bytes (hex)","Target terminator"]],
                 ["APFS attribute",["Link storage","Attribute flags","Attribute value offset","Attribute bytes","Attribute SHA-256"]],
                 ["Volume and entry",["Container UUID","Filesystem UUID","Checkpoint XID","Volume XID","Inode",
                                      "Inode byte offset","Parent inode","Directory entry offset","Directory type"]]);
  }
  if(row.kind==="Linux ext4 metadata"){
    hint="Inode clocks can be shared by hard links. Verify the generation and volume. Field offsets start at the inode byte offset. Precision cannot establish clock accuracy.";
    const uncertain=["Duplicate name","Incomplete directory"].includes(data["Directory status"]);
    const escaped=data["Path display"]==="Percent-escaped bytes";
    if(uncertain || escaped){
      hint="Offsets for the entry and name start at the beginning of the parent directory data. "+hint;
      if(escaped) hint="The bytes prefix marks an escaped path. Each %HH represents one byte. "+hint;
      if(uncertain) hint="This path may refer to multiple entries. Compare the entry offsets and inodes. STRATA kept only metadata. "+hint;
      special.push(["Directory name",["Directory status","Observed name entries","Parent inode","Directory entry offset",
                                      "Path display","Name encoding","Name bytes (hex)","Name length (bytes)","Name offset in directory"]]);
    }
    if(row.action==="ext4 symbolic link"){
      hint="Undated symbolic link. STRATA did not follow it. Relative targets start at the containing directory. Verify the mount and source separately.";
      if(data["Target display"]==="Percent-escaped bytes") hint+=" Each %HH represents one byte.";
      special.push(["Symbolic link",["Link status","Stored target","Target display","Target form","Target SHA-256"]],
                   ["Target bytes",["Link storage","Target volume byte","Target length (bytes)","Target bytes (hex)",
                                    "Filesystem block size","Inode byte offset"]]);
    }else special.push(["Inode clock",["Time status","Recorded timestamp","Precision","Time basis","Unix seconds","Nanoseconds"]],
                 ["On-disk clock words",["Inode byte offset","i_extra_isize","Seconds offset in inode","Seconds word",
                                         "Extra offset in inode","Extra word","Epoch bits"]]);
  }
  if(row.kind==="Windows DHCP settings"){
    hint="Stored settings can be stale. Verify the host and traffic separately. Expiry is scheduled. A key write can reflect other changes.";
    special.push(["DHCP configuration",["EnableDHCP","Interface GUID"]],
                 ["Lease clocks",["Time status","Precision","LeaseObtainedTime",
                                  "LeaseTerminatesTime","Lease","Time basis"]],
                 ["SYSTEM selection",["Select Current","Control set","Registry key","Value names","Key last write (UTC)","Key last write FILETIME"]]);
  }
  if(row.kind==="Windows network profiles"){
    special.push(["Recorded profile clocks",["Time basis","DateCreated","DateCreated status","DateCreated SYSTEMTIME",
                                            "DateLastConnected","DateLastConnected status","DateLastConnected SYSTEMTIME"]],
                 ["SOFTWARE key",["Registry key","Value names","Key last write FILETIME","Key last write (UTC)",
                                  "Key last write FILETIME status"]]);
  }
  const scheduler=row.kind==="Windows events" && schedulerCode(data);
  if(scheduler){
    if(["107","108","109","110","118","119","153","322","324","325"].includes(scheduler))
      hint="A request cannot establish a new start. Check Scheduler event 100 for the same task, host and instance. An ignored request refers to the instance already running.";
    else if(scheduler==="129")
      hint="ProcessID belongs to the reported child. A writer or engine PID cannot supply its identity. Check the host, time and process lifetime separately.";
    else if(["200","201","202","203"].includes(scheduler))
      hint="EnginePID identifies the Scheduler engine. Check action starts, completions and result codes separately before inferring success.";
    special.push(["Scheduler record",["TaskName","InstanceId","TaskInstanceId","QueuedTaskInstanceId",
                  "RunningTaskInstanceId","ResultCode","Task fields omitted"]]);
  }
  const rdp=row.kind==="Windows events" && rdpServerCode(data);
  if(rdp){
    hint=rdp==="1149" ?
      "Authentication alone cannot establish a session logon or reconnect. Compare the user, domain, client address and activity ID with a separate session record." :
      rdp==="25" ? "A reconnection cannot establish when the session began. Check the earlier logon and any intervening disconnects." :
      "A session number can be reused. Compare the user, domain, client address and activity ID before linking an authentication record.";
    special.push([rdp==="1149"?"Remote authentication":"Reported session",
      ["User","DomainName","Address",...(rdp==="1149"?[]:["SessionID"]),"Correlation_ActivityID","RDP fields omitted"]]);
    if(rdp==="1149") special.push(["Unsupported session fields",["SessionID"]]);
  }
  if(logon && String(data["Event ID"])==="4625"){
    special.push(["Failure details",["Status","SubStatus","AuthenticationPackageName","Logon fields omitted"]],
                 ["Requesting subject",["SubjectUserName","SubjectDomainName","SubjectUserSid","SubjectLogonId"]],
                 ["Unsupported session fields",["TargetLogonId","TargetLinkedLogonId","LogonId"]]);
  }
  if(row.kind==="Windows events" && data.Category==="Network profile"){
    hint="UTC comes from the event log. Compare the GUID with local Registry snapshots. This event alone cannot establish Internet access, a user or a session duration.";
    special.push(["Recorded network profile",["Network name","Profile GUID","Category code","Type code",
                  "State code","Profile fields omitted"]]);
  }
  if(row.kind==="Windows events" && data.Category==="Service"){
    hint="Compare the reported service name and display label separately. Configuration, state or a failed request alone cannot identify a process or prove persistence.";
    special.push(["Service record",["ServiceName","Service display name","Service executable","ServiceType",
                  "StartType","ServiceStartType","Previous start type","New start type","Reported state",
                  "ServiceErrorCode","ServiceTimeoutMs","Service fields omitted"]],
                 ["Configured service account",["AccountName","ServiceAccount"]],
                 ["Installing subject",["SubjectDomainName","SubjectUserName","SubjectUserSid","SubjectLogonId"]]);
  }
  if(row.kind==="Windows events" && sysmonNetwork(data)){
    hint="Direction uses the reported Initiated field. A connection alone cannot establish a completed transfer or the identity of a process.";
    special.push(["Network observation",["Protocol","Initiated","Network fields omitted"]],
                 ["Recorded source",["SourceIp","SourcePort","SourceHostname"]],
                 ["Recorded destination",["DestinationIp","DestinationPort","DestinationHostname"]],
                 ["Reported process",["Image","ProcessId","ProcessGuid"]]);
  }
  if(row.kind==="Windows events" && sysmonPair(data)){
    hint="Compare the source and target roles independently. A PID can be reused. An image name or recorded access mask alone cannot prove identity, intent or a read of process memory.";
    special.push(["Source process",["SourceImage","SourceProcessId","SourceProcessGuid","SourceUser"]],
                 ["Target process",["TargetImage","TargetProcessId","TargetProcessGuid","TargetUser"]],
                 ["Reported operation",["GrantedAccess","Sysmon fields omitted"]]);
  }
  if(row.kind==="macOS APFS metadata" && row.action==="APFS WhereFroms attribute"){
    hint="The array records order only. Verify URL roles and network contact independently. Hard links share this undated attribute.";
    special.push(["WhereFroms · recorded order",["Item 1 host","Item 1 scheme","Item 1 status",
                  "Item 2 host","Item 2 scheme","Item 2 status"]],
                 ["Binary plist · container bytes",["Attribute value offset","Payload offset","Array marker offset",
                  "Item 1 marker offset","Item 2 marker offset","Item count","Attribute flags","Attribute bytes","Attribute SHA-256"]],
                 ["Separate quarantine attribute on this inode",["Quarantine locator","Quarantine attribute SHA-256"]],
                 ["APFS source",["Inode","Inode byte offset","Directory entry offset","Filesystem UUID",
                  "Container UUID","Checkpoint XID","Volume XID"]]);
  }
  if(row.kind==="macOS APFS metadata" && row.action==="APFS quarantine attribute"){
    hint="The attribute can be copied or edited. Hard links share its inode. A matching UUID is a lead only. Verify receipt and execution independently.";
    special.push(["Quarantine metadata",["Event identifier","Identifier status","Quarantine flags (hex)",
                  "Time status","Recorded timestamp","Time basis","Precision"]],
                 ["Embedded attribute",["Inode","Inode byte offset","Attribute value offset","Payload offset",
                  "Clock byte offset","Event UUID offset","Attribute flags","Attribute bytes","Attribute SHA-256","Directory entry offset",
                  "Filesystem UUID","Container UUID","Checkpoint XID","Volume XID"]]);
  }
  if(row.kind==="macOS APFS metadata" && row.action==="APFS directory entry added"){
    hint="This clock belongs to one name in its parent directory. It cannot prove file creation, a move or execution. Offsets and the source hash refer to the shared APFS container.";
    if(data["Target status"]==="Inode unavailable")
      hint="STRATA could not resolve the file ID in this volume. The record alone cannot establish that the target was present or deleted. "+hint;
    special.push(["Directory entry clock",["Time status","Recorded timestamp","Time basis","Precision","Clock field",
                  "Directory time (raw)","Unix seconds","Nanoseconds"]],
                 ["Directory record",["Target status","Referenced file ID","Parent inode","Inode","Directory entry offset","Clock byte offset",
                  "Filesystem UUID","Container UUID","Checkpoint XID","Volume XID"]]);
  }
  if(row.kind==="Cloud transfers"){
    special.push(["Client clock and year evidence",["Recorded time","Time precision","Time status",
                                                   "Time basis","Inferred year","Year evidence"]]);
  }
  if(row.kind==="Memory observations"){
    if(row.action==="Linux memory task observed" && data.Platform==="Linux" && data["CSV method"]==="pslist"){
      hint=taskIdsNotice+" A missing ID or 4294967295 leaves that pair incomplete.";
      special.push(["Task snapshot",["Task name","PID","TID","PPID","Offset (V)","CSV method"]],
                   ["User and effective user",["UID","EUID"]],["Group and effective group",["GID","EGID"]]);
    }
    if(row.action==="Memory process observed" && ["pslist","psscan","pstree"].includes(data["CSV method"])){
      hint="PIDs can recur. Scan hits may be stale. Verify the capture, symbols and creation and exit clocks before comparing rows.";
      special.push(["Process observation",["Process","CSV method","PID","PPID","Session ID","Exit evidence",
                   "Offset (V)","Offset (P)","Offset","Capture SHA-256","Plugin","Plugin version","Volatility version"]]);
    }
    if(row.action==="Memory handle observed" && data["Object type"]==="File"){
      hint="The handle offset and CSV byte offset refer to different sources. Granted rights cannot establish a read or write.";
      if(data["Object name"] && !data["Object name basis"]) hint+=" Older index. Verify name spacing in the original CSV.";
      special.push(["Windows File handle",["Process","PID","Handle","Object name","Object name basis",
        "Name length","Name spacing","Offset","Granted access","Context"]]);
    }
    if(row.action==="Kernel module observed"){
      hint="Method comes from the CSV filename. Verify the capture and symbols. A pool scan can return stale entries. Neither method establishes execution or load time.";
      special.push(["Kernel module",["Platform","CSV method","Kernel module","Module name basis",
        "Offset","Module base","Module size","Code size","Size (bytes)"]]);
    }
    if(row.action==="Memory descriptor observed"){
      special.push(["Descriptor snapshot",["Platform","Task name","PID","TID","FD","Device","Inode","Inode type",
        "File mode","Size (bytes)","Context"]]);
      special.push(["Inode times",["changed","modified","accessed"].flatMap(k=>[
        "Recorded inode "+k,"Inode "+k+" (UTC)","Inode "+k+" time status"])]);
    }
    special.push(["CSV location",["CSV first line","CSV last line","CSV byte offset","CSV row bytes"]]);
    special.push(["CSV timestamps",["Time basis","Recorded creation","Created (UTC)","Creation time status",
                                   "Recorded load","Loaded (UTC)","Load time status",
                                   "Recorded exit","Exited (UTC)","Exit time status","Lifetime warning"]]);
  }
  if(transcript){
    special.push(["Transcript header",["Machine","User","RunAs user","Host executable","PID","PSVersion","PSEdition"]],
                 ["Local clock and frame",["Recorded time","Recorded precision","Time basis","IANA zone","Timezone database",
                   "Local time status","UTC offset","UTC candidates","Session offset","Byte offset","Line","Encoding","Transcript header","Interpretation"]]);
  }
  if(defender && [5007,5013].includes(data["Event ID"])){
    const blocked=data["Event ID"]===5013;
    hint=blocked?"Defender reports a blocked attempt. Check later records for the actual setting.":
      "These are the sides of a recorded configuration change. An empty or unavailable side cannot establish who made the change, how long it lasted or whether an item ran.";
    for(const side of blocked?["Blocked"]:["Old","New"]){
      special.push([side+" setting",["field","setting","value","exclusion type","exclusion"].map(s=>side+" "+s)]);
    }
  }else if(defender && data["Event ID"]<5000){
    const code=data["Event ID"];
    if([1009,1010,1011,1012].includes(code)){
      hint=code===1009?"Defender recorded a restore. Verify the resource path against its quarantine record and look for separate process evidence of any later execution.":
        code===1011?"Defender recorded a quarantine deletion. Check for other copies and later activity.":
        "Defender recorded a failed quarantine operation. Check the error and subsequent records before concluding that the item changed state.";
      special.push(["Quarantine operation",["User","Domain","SID","Error Code"]]);
    }else{
      hint="Compare Detection Time with the logged UTC timestamp. A detection or action alone cannot prove execution or successful remediation. A resource PID may be reused.";
      special.push(["Detection context",["Detection ID","Detection Time","Detection Time (raw)",
                    "Detection Time status","Detection User","Source Name"]],
                   ["Reported response",["Action Name","Action ID","Remediation User","Status Code","Error Code"]]);
    }
    special.push(["Threat and resource",["Threat Name","Threat ID","Severity Name","Category Name","Resource type","Path",
                  "Resource process ID","Resource process start (raw)","Process Name","Defender fields omitted"]]);
  }
  if(row.kind==="macOS quarantine"){
    special.push(["Quarantine URL fields",["Origin URL host","Origin URL scheme","Origin URL status",
      "Data URL host","Data URL scheme","Data URL status"]]);
    special.push(["Quarantine clock",["Time basis","Recorded timestamp","Clock storage","Date bits","Time status"]]);
  }
  if(row.kind==="Linux login accounting" && data["Address comparison"]){
    hint="Compare the recorded host text with the 16 address bytes. IPv4 uses the first four bytes. "+
      "Twelve trailing zeros also allow an IPv6 reading. Neither field verifies a connection or identity.";
    special.push(["Remote address comparison",["Address comparison","Remote host","IPv4 candidate","IPv6 candidate"]],
                 ["Login record",["User","Terminal","Log PID","Record type","Layout","Unix seconds","Microseconds","Time basis","Time status"]],
                 ["Field offsets in the "+(data.Compression==="gzip"?"decoded log":"log"),["Host byte offset","Address byte offset","Address bytes"]]);
  }
  const shown=new Set(special.flatMap(([,keys])=>keys));
  if(row.kind==="Windows DHCP settings") shown.add("Lease obtained (UTC)");
  const registry = row.entity?.startsWith("registry:");
  const browser = historyKind(row.kind);
  const accounts = row.kind==="Linux lastlog2";
  const zone = row.kind==="Zone.Identifier";
  const shortcut=shortcutKind(row.kind);
  if(shortcut && networkIcon(data))
    hint+=" STRATA displays the network icon path as text. Check network evidence before inferring contact.";
  const linkSections=shortcut?[
    ["Clock interpretation",["FILETIME basis"]],
    [data["DestList path match"]==="Different"?"Entry clock · different destination":"Entry clock · DestList stream",[
      "DestList last modified","DestList FILETIME","DestList FILETIME status","DestList FILETIME offset"]],
    ["Target clocks · Shell Link header",["Target FILETIME offsets",
      ...["Target creation","Target access","Target modification"].flatMap(key=>[key,key+" FILETIME",key+" FILETIME status"])]],
    ["Icon resource",["Icon location","Icon index","Icon location offset"]],
    [data["DestList path match"]==="Different"?"DestList entry · different destination":"DestList entry",[
      "DestList pairing","DestList path match","DestList path","DestList host","DestList interaction count",
      "DestList pin status","DestList pin index","DestList score (raw float)","DestList entry","DestList version",
      "DestList offset","DestList volume droid","DestList file droid","DestList birth volume droid","DestList birth file droid"]],
    ["Shell Link tracker",["Tracker machine","Tracker volume ID","Tracker file ID","Birth volume ID","Birth file ID","Tracker offset"]],
    ["Volume and network",["Drive type","Drive type code","Volume label","Volume serial","Network share","Mapped drive","Network path","Network provider type"]],
    ["Shell Link fields",["Link description","Link arguments","Working directory","Relative path","Environment target",
      "Local base path","Common suffix","Link flags","LinkInfo flags","StringData encoding"]],
    ["Shell items",["IDList path","IDList NTFS reference","IDList reference note","IDList reference offset","IDList items",
      "IDList offset","IDList target offset","IDList target type","IDList primary name","IDList extension version"]],
    ["Target metadata",["Target size (low 32 bits)","Target attributes"]]
  ]:[];
  const linkFields=new Set(linkSections.flatMap(([,keys])=>keys));
  if(shortcut) for(const key of ["Path type","Target source","Time source","AppID (filename)"]) linkFields.add(key);
  const zoneFields=["ZoneId","Zone","HostUrl","ReferrerUrl","Target path","Stream storage","NTFS reference"];
  const ntfsListFields=["Attribute list base","Stream FILE reference","Stream attribute instance",
    "Attribute list FILEs","Attribute list names","Attribute list entries","Attribute list entry offset",
    "Attribute list instance","Attribute list offset","Attribute list storage",
    "Attribute list bytes","Attribute list SHA-256"];
  const listEvidence=zone?ntfsListFields.map(key=>[key,key==="Attribute list FILEs" && Array.isArray(data[key])
    && data[key].every(ref=>typeof ref==="string")?data[key].join(" · "):data[key]]):[];
  const changes=Array.isArray(data["Changed History fields"])?data["Changed History fields"].join(", "):data["Changed History fields"];
  const launchServices = row.kind==="macOS quarantine";
  const history = accounts || launchServices ? [
    ["Selected view",data["History view"]],["View locator",row.locator],
    ["Main file locator",data["Main History locator"]],[accounts?"Account comparison":"Row comparison",data["History comparison"]],
    ["Changed fields",changes],["Caution",data["History caution"]],["Sidecar",data["History sidecar"]],
    ["Sidecar reference",data["History sidecar reference"]],["WAL commit frame",data["WAL commit frame"]],
    ["Sidecar SHA-256",data["History sidecar SHA-256"]],["View SHA-256",data["History view SHA-256"]]
  ] : browser ? historyFields.map(key=>[key,key==="Changed History fields"?changes:data[key]]) : [];
  if((accounts || launchServices) && data["Database view"]===data["History view"]) shown.add("Database view");
  if(browser && !data["History view"] && !data["Database view"]) history.push(["History view","No view information in this index. Check Evidence coverage."]);
  if(browser && data["History comparison"]==="View only"){
    history.push(["Interpretation",accounts?"No exact account name match in the main file. Row IDs can be reused.":
      "The main database lacks this locator. The comparison cannot date the change."]);
  }else if(browser && data["History comparison"]==="Changed from main"){
    history.push(["Interpretation",accounts?"The same account spelling has different fields. Verify account reuse and the prior row in a separate main-only import.":
      "The same row ID has different indexed fields. Import a new case with Main file only to compare values."]);
  }
  const recovered=(registry || row.kind==="RecentDocs" || row.kind==="UserAssist") &&
    Array.isArray(data["Applied Registry logs"]) && data["Applied Registry logs"].every(log=>log && typeof log==="object");
  const provenance=new Set(["Registry view","Registry recovery note","Applied Registry logs","Recovered hive SHA-256"]);
  const differences=[];
  if(recovered && data["Hive comparison"]){
    provenance.add("Hive comparison");
    differences.push(["Comparison",data["Hive comparison"]]);
    if(data["Hive comparison"]==="Replay only"){
      differences.push(["Interpretation","This locator appears only in the replayed view. Its creation time is unknown."]);
    }
    const left=data["Main hive fields"], right=data["Replayed fields"];
    if(left && right && typeof left==="object" && typeof right==="object"){
      provenance.add("Main hive fields");
      provenance.add("Replayed fields");
      for(const field of new Set([...Object.keys(left),...Object.keys(right)])){
        differences.push([field+" · main",Object.hasOwn(left,field)?left[field]??"No value":"Not recorded"],
                         [field+" · replay",Object.hasOwn(right,field)?right[field]??"No value":"Not recorded"]);
      }
    }
  }
  const core=row.action==="Core dump reported" && ["Linux journal export","Linux native journal"].includes(row.kind);
  const subject = core ?
    ["COREDUMP_COMM","COREDUMP_PID","COREDUMP_SIGNAL_NAME","COREDUMP_SIGNAL","COREDUMP_CODE","COREDUMP_TRUNCATED",
      "Crash UTC","COREDUMP_TIMESTAMP","Crash clock","Clock review","Boot ID","Core report context"].map(key=>[key,data[key]]) :
    row.kind==="Windows Error Reporting" ?
    ["Application","EventType","EventTime","Time basis","Fault Module Name","Exception Code","ReportIdentifier"]
      .map(key=>[key,data[key]]) : row.kind==="macOS Unified Log" ?
    ["Process","PID","Subsystem","Category","Event type","Message type","Boot UUID","Mach timestamp",
      "Recorded timestamp","Time status","Time basis"].map(key=>[key,data[key]]) : row.kind==="macOS crash reports" ?
    ["Process","PID","Incident","Exception","Signal","Clock field","Recorded timestamp","Time basis","Clock review"]
      .map(key=>[key,data[key]]) : transcript || row.kind==="macOS Safari downloads" || row.kind==="Linux Audit authentication" ? [] : row.kind==="Windows network profiles" ?
    ["ProfileName","Profile GUID","Category code"].map(key=>[key,data[key]]) : row.kind==="Windows DHCP settings" ?
    ["DhcpIPAddress","DhcpServer","Scheduled expiry (UTC)","Review"].map(key=>[key,data[key]]) : row.kind==="Windows shutdown clock" ?
    ["Time status","FILETIME","Value bytes (hex)","Time basis","Data offset in hive view","Registry key",
      "Value name","Select Current","Control set","Key last write (UTC)","Key last write FILETIME"].map(key=>[key,data[key]]) :
    timezoneKind(row.kind) ?
    ["Declared timezone","Setting","Control set","Registry key","Key last write (UTC)","Byte offset",
      "Bias (minutes)","StandardBias (minutes)","DaylightBias (minutes)","ActiveTimeBias (minutes)",
      "Bias convention","DynamicDaylightTimeDisabled"].map(key=>[key,data[key]]) : row.kind==="Windows OS version" ?
    ["ProductName","DisplayVersion","EditionID","InstallationType","CurrentBuild","CurrentBuildNumber","UBR",
      "Registry key","Value names"].map(key=>[key,data[key]]) : row.kind==="Windows computer names" ? [
    ["Configured name",row.path],["Name role",data["Name role"]],["Source layout",data["Source layout"]],["Control set",data["Control set"]],
    ["Registry key",data["Registry key"]],["Value name",data.Setting]
  ] : registry ? [
    ["Recorded target",["BAM/DAM","Amcache"].includes(row.kind)?row.path:null],
    ["Manager",data.Manager],["User SID",data["User SID"]],["Target type",data["Target type"]],
    ["Amcache SHA-1",data["Amcache SHA-1"]],["Hash scope",data["Hash scope"]],
    ["Registry key",data["Registry key"]], ["Key last write (UTC)",data["Key last write (UTC)"]],
    ["Value name",data["Value name"]], ["Scope",data.Scope],
    ["Service name",data["Service name"]], ["Start mode",data["Start mode"]], ["Account",data.Account],
    ["Image path",data["Image path"]], ["Service DLL",data["Service DLL"]],
    ["Profile SID",data["Profile SID"]], ["Profile path",data["Profile path"]]
  ] : zone ? [
    ["Name",row.name], ["Security zone",data.ZoneId+" · "+data.Zone],
    ["HostUrl",data.HostUrl], ["ReferrerUrl",data.ReferrerUrl],
    ["Target path",data["Target path"]], ["NTFS reference",data["NTFS reference"]],
    ["Stream storage",data["Stream storage"]]
  ] : shortcut ? [
    [iconOnly?"Recorded icon":row.action==="DestList reference"?"Recorded destination":"Recorded target",row.path],
    [iconOnly?"Reference type":"Target source",data["Target source"]],["Path type",data["Path type"]],
    ["Time source",data["Time source"]],["AppID (filename)",data["AppID (filename)"]]
  ] : row.kind==="Browser visits" ? [
    ["Site",row.name], ["Visit ID",data["Visit ID"]], ["Visit source",data["Visit source"]],
    ["Transition",data.Transition], ["Transition qualifiers",data["Transition qualifiers"]]
  ] : logon ? [
    ["Logon type",logonLabel(data)], ["Target account",data.TargetUserName || "Unavailable"],
    ["Target domain",data.TargetDomainName], ["Source address",data.IpAddress],
    ["Host",data.Computer], ["Event ID",data["Event ID"]]
  ] : [
    ["Name",row.kind==="Recycle Bin" && !row.path?null:row.name], ["File or target",row.path === row.name ? null : row.path],
    ["Grouping",row.entity && ident(row.entity)]
  ];
  if(core || timezoneKind(row.kind) || ["Windows Error Reporting","macOS crash reports","macOS Unified Log","Windows OS version","Windows network profiles","Windows DHCP settings","Windows shutdown clock"].includes(row.kind)) subject.forEach(([key])=>shown.add(key));
  const combined=row.case_index!=null;
  const groups=[
    ["Main hive and replay",differences],
    ["Observation",[
      ["Activity",row.action], [core?"Reception (UTC)":row.kind==="Windows DHCP settings"?"Lease obtained (UTC)":shortcut && row.time && data["DestList last modified"]?"Entry modified (UTC)":"Time (UTC)",
        row.time || (registry?"Undated snapshot":"Undated")],
      ...(recovered?[["Registry view",data["Registry view"]],["Caution",data["Registry recovery note"]]]:[]),
      ...subject,
      ["Artifact",row.kind], ["Case",caseLabel], ["Case row ID",row.id]
    ]],
    ["Finding",[
      ["Analyst note",row.note], ["Saved UTC",row.saved_utc]
    ]],
    ["Path evidence",[
      ["Observed path",combined && row.kind!=="Windows DHCP settings" && !subject.some(([,v])=>v===row.path)?row.path:null],
      ["Path status",combined?row.path_status:pathLabels.get(row.path_status)],
      ["Volume path",row.historical_path],
      ["Explanation",row.path_explanation]
    ]],
    [accounts?"Lastlog2 database":launchServices?"Launch Services database":"Browser database",history],
    ["NTFS attribute list",listEvidence],
    ...linkSections.map(([title,keys])=>[title,keys.map(key=>[key,data[key]])]),
    ...special.map(([title,keys])=>[title,keys.map(key=>[key,data[key]])]),
    ...taskTriggers,
    ["Recorded fields",Object.entries(data).filter(([key])=>
      (key!=="Trigger schedules" || !taskTriggers.length) &&
      !shown.has(key) && !linkFields.has(key) && (!recovered || !provenance.has(key)) && (!browser || !historyFields.includes(key)) &&
      (!zone || !zoneFields.includes(key) && !ntfsListFields.includes(key)))],
    ["Registry reconstruction",recovered?[
      ["Recovered hive SHA-256",data["Recovered hive SHA-256"]],
      ...registryLogFields(data["Applied Registry logs"])
    ]:[]],
    ["Source and verification",[
      ["Case source ID",typeof row.source_id==="string" || Number.isSafeInteger(row.source_id)?row.source_id:null],
      ["Source",row.source], ["Record locator",row.locator],
      [browser?"Main database SHA-256":zone?"Stream SHA-256":
        ["Registry services","Windows computer names","Windows OS version","Windows network profiles","Windows DHCP settings","Windows shutdown clock","Windows timezone settings"].includes(row.kind)?"Main hive SHA-256":"Source SHA-256",row.sha256 || "Unavailable"]
    ]]
  ];
  container.innerHTML='<p class="notice">'+esc(hint || "Check this observation against the original source.")+'</p>'+
    '<div class="fieldFilter"><input type="search" aria-label="Filter record fields" placeholder="Find a field or value…" autocomplete="off" spellcheck="false">'+
    '<span role="status"></span></div>'+
    groups.map(([title,pairs])=>{
      const entries=pairs.filter(([,value])=>value!=null).map(([k,v])=>{
        const digest=(browser || zone || shortcut) && k.endsWith("SHA-256") && /^[0-9a-f]{64}$/i.test(v);
        return '<div><dt><bdi>'+esc(k)+'</bdi></dt><dd><bdi'+(digest?' class="historyDigest"':"")+'>'+
          evidenceText(row.kind,k,v)+'</bdi></dd></div>';
      });
      return entries.length?'<section class="recordGroup"><h3>'+esc(title)+'</h3><dl>'+entries.join("")+'</dl></section>':"";
    }).join("");
  const input=container.querySelector("input"), status=container.querySelector('[role="status"]');
  function filter(){
    const q=input.value.toLowerCase().trim();
    let found=0, total=0;
    for(const group of container.querySelectorAll(".recordGroup")){
      const before=found;
      for(const pair of group.querySelectorAll("dl>div")){
        const hit=[...pair.children].some(field=>field.textContent.toLowerCase().includes(q));
        pair.hidden=!hit;
        total++;
        if(hit) found++;
      }
      group.hidden=found===before;
    }
    status.textContent=(q?found+" of ":"")+total+" fields";
  }
  input.oninput=filter;
  filter();
}

function show(e,fromTask=null,browserOrigin=null,originContext={}){
  findingTools(e);
  window.relationshipTools?.(e.id);
  const details=parseEvidenceJSON(e.details);
  if(e.kind==="Windows events" && "Record ID" in details) details["Record ID"]=exactRecordId(details,e.locator);
  const taskName=e.kind==="Windows events" && details.Category==="Task"?details.TaskName:
    (e.kind==="Task definitions" || e.kind==="Registry TaskCache")?details["Task name"]:null;
  const taskKey=taskName || (e.kind==="Registry TaskCache" && details["Task GUID"]?"guid:"+details["Task GUID"]:null);
  $("taskPivot").hidden=typeof taskKey!=="string" || !$("taskView").hidden || !window.openTasks;
  $("taskPivot").onclick=()=>window.openTasks(taskKey);
  const nonFile=e.kind==="Recycle Bin" && !e.path || e.action==="Kernel module observed" || e.kind==="Windows Error Reporting" || e.kind==="macOS crash reports" || e.kind==="macOS Unified Log" || e.action==="launchd schedule setting" || e.kind==="Linux cron" || e.kind==="Linux Trash metadata" || e.kind==="Linux systemd timers" || e.kind==="Hosts file mappings" || e.kind==="Windows DHCP settings" || e.kind==="macOS package receipts" || e.kind==="macOS network interfaces" || accountListing(e.kind) || timezoneKind(e.kind) || e.kind==="macOS privacy settings" || versionKind(e.kind) || e.kind==="Windows shutdown clock" || ["Windows computer names","Linux hostname","macOS computer names",
    "Linux lastlog2","Linux lastlog","Linux login accounting","Linux authentication","Linux Audit authentication"].includes(e.kind);
  let program=e.action==="Shortcut icon reference" || nonFile?null:e.path;
  if(e.kind==="Windows events" && e.action==="Process created")
    program=details.NewProcessName || details.Image;
  else if(e.kind==="Windows events" && e.action==="Task process created" && details["Event ID"]===129 &&
          String(details.Provider).toLowerCase()==="microsoft-windows-taskscheduler")
    program=details.Path;
  else if(e.kind==="Task definitions")
    program=Array.isArray(details.Executables) && details.Executables.length===1?details.Executables[0]:null;
  else if(e.kind==="Linux native journal" || e.kind==="macOS FSEvents" || e.kind==="Registry TaskCache" || e.kind==="Browser visits" || e.kind==="macOS Safari history" || e.kind==="macOS Safari downloads" || e.kind==="macOS quarantine" ||
          details.Category==="Task" || details.Category==="Network profile") program=null;
  else if(e.kind==="Registry services" || e.kind==="Registry startup")
    program=details["Image path"] || details["Service DLL"];
  else if(!["Prefetch","PCA launches","UserAssist","BAM/DAM","Amcache"].includes(e.kind) &&
          !["Memory process observed","Memory session context"].includes(e.action) &&
          !/\.(exe|com|scr|dll|sys)$/i.test(e.name || "")) program=null;
  const name=typeof program==="string"?program.split(/[\\/]/).pop():"";
  $("programPivot").hidden=!name || name.length>512 || !$("programView").hidden || !window.openPrograms;
  $("programPivot").onclick=()=>window.openPrograms(name);
  const canShowProcess=e.kind==="Windows events" && String(details.Provider).toLowerCase()==="microsoft-windows-sysmon"
    && Number(details["Event ID"])===1 && details.Computer;
  $("processPivot").hidden=!canShowProcess;
  $("processPivot").onclick=()=>openProcess(e.id,details);
  $("reviewRecord").onclick=()=>reviewSelection("record",e);
  const provider=typeof details.Provider==="string" && details.Provider.toLowerCase();
  const channel=typeof details.Channel==="string" && details.Channel.toLowerCase();
  const eventID=details["Event ID"];
  let pid;
  if(provider==="microsoft-windows-security-auditing" && channel==="security"){
    if(eventID===4688) pid=details.NewProcessId;
    if(eventID===4689) pid=details.ProcessId;
  }else if(channel===provider+"/operational"){
    if(provider==="microsoft-windows-sysmon" && [1,3,5].includes(eventID)) pid=details.ProcessId;
    if(provider==="microsoft-windows-taskscheduler" && eventID===129) pid=details.ProcessID;
    if(provider==="microsoft-windows-winrm" && eventID===91) pid=details.Execution_ProcessID;
  }
  $("pidPivot").hidden=e.kind!=="Windows events" || !window.openPidHistory ||
    typeof details.Computer!=="string" || !validComputer(details.Computer) ||
    !(typeof pid==="string" || typeof pid==="number") ||
    !/^(?:[0-9]{1,10}|0[xX][0-9a-fA-F]{1,16})$/.test(pid) || !(Number(pid)>0 && Number(pid)<=4294967295);
  let number;
  if(["PowerShell transcripts","Memory observations","Firewall records","macOS crash reports","macOS Unified Log"].includes(e.kind)) number=details.PID;
  if(e.action==="Core dump reported" && ["Linux journal export","Linux native journal"].includes(e.kind))
    number=details.COREDUMP_PID;
  if(e.kind==="Windows events" && channel===provider+"/operational"){
    if(["powershellcore","microsoft-windows-powershell"].includes(provider) && [4103,4104].includes(eventID))
      number=details.Execution_ProcessID;
    if(provider==="microsoft-windows-windows defender") number=details["Resource process ID"];
    if(provider==="microsoft-windows-sysmon" && [2,7,11,12,13,14,15,17,18,22,23,25,26].includes(eventID))
      number=details.ProcessId;
  }
  function pidSearch(id,value,role){
    const button=$(id);
    button.hidden=true;
    button.onclick=null;
    if(!["string","number"].includes(typeof value) || !/^(?:[0-9]{1,10}|0[xX][0-9a-fA-F]{1,8})$/.test(value)
       || Number(value)<1 || Number(value)>4294967295) return;
    button.textContent="Find "+role+"PID "+Number(value)+" in case";
    button.onclick=()=>{$("record").close();focusTimelinePid(Number(value));};
    button.hidden=false;
  }
  const pair=e.kind==="Windows events" && channel===provider+"/operational" && sysmonPair(details);
  pidSearch("timelinePid",number,"");
  pidSearch("sourceProcessPid",pair?details.SourceProcessId:null,"source ");
  pidSearch("targetProcessPid",pair?details.TargetProcessId:null,"target ");
  $("pidPivot").onclick=()=>{$("record").close();window.openPidHistory(e.id);};
  $("sessionPivot").hidden=e.kind!=="Windows events" || !window.focusSession ||
    !((provider==="microsoft-windows-security-auditing" && channel==="security" &&
       [4624,4634,4647,4672,4688,4778,4779].includes(eventID)) ||
      (provider==="microsoft-windows-sysmon" && channel==="microsoft-windows-sysmon/operational" && eventID===1));
  $("sessionPivot").onclick=()=>{$("record").close();window.focusSession(e.id);};
  $("bootPivot").hidden=e.kind!=="Windows events" || !e.time || !window.focusBoot ||
    typeof details.Computer!=="string" || !validComputer(details.Computer) || !details["Record ID"];
  $("bootPivot").onclick=()=>{$("record").close();window.focusBoot(e.id);};
  const bounds=contextBounds(e.time);
  $("context").hidden=!bounds;
  $("context").onclick=bounds?()=>{
    $("record").close();
    openWindow(...bounds);
  }:null;
  $("pivot").hidden=nonFile || e.kind==="macOS FSEvents" || e.kind==="Linux native journal" || e.kind==="Linux journal export" || e.kind==="macOS Safari history" || e.kind==="macOS Safari downloads" || e.kind==="macOS quarantine" || (!$("explorer").hidden && mode==="history");
  $("pivot").textContent=e.kind==="PowerShell transcripts" ? "View transcript markers" : e.entity?.startsWith("registry:") ? "See possible matches" :
    e.action==="Shortcut icon reference" ? "Open reference history" :
    e.kind==="Browser visits" ? "Visits to this URL" : e.kind==="Windows events" ? "Open event group" : "Open file history";
  $("pivot").onclick=()=>pivotFile(e);
  evidenceDetails($("content"),e,details,info?.title);
  window.compareTaskProcess?.(e,details,fromTask);
  if(browserKind(e.kind)) browserContext(e,browserOrigin,details,originContext);
  if(e.kind==="Zone.Identifier" || e.kind==="Browser downloads") downloadOrigin(e,details,originContext);
  if(shortcutKind(e.kind) && ["Shortcut reference","Jump List reference"].includes(e.action)) shortcutContext(e,originContext);
  $("record").showModal();
  $("record").scrollTop=0;
}
function imageDetails(image) {
  const panel = $("provenance");
  panel.hidden = !image;
  if (!image) return;
  const parts = image.parts ?? [];
  const verify=(part,label)=>$("cases").hidden?"":'<button type="button" class="diskVerify" data-disk-input="'+
    part+'">'+label+'</button>';
  const warnings = image.warnings ?? [];
  const bytes = n => n == null ? "Unknown" : esc(num(n))+" bytes";
  const range=image.range_hash;
  const rangeBytes=n=>BigInt(n).toLocaleString("en-US")+" bytes";
  const facts = {
    "Disk size":bytes(image.disk_size),
    "Volume offset":range?rangeBytes(range.offset):bytes(image.offset),
    "Volume size":range?rangeBytes(range.bytes):bytes(image.size),
    [image.filesystem?"Filesystem UUID":"NTFS serial"]:esc(image.serial)
  };
  if(typeof image.scheme==="string" && image.scheme)
    facts[image.filesystem==="APFS"?"Container and slot":"Partition scheme"]=esc(image.scheme);
  if (image.shadow) {
    facts["Shadow store"]=esc(image.shadow.id);
    facts["Shadow creation · UTC"]=reviewTime(image.shadow.created);
    facts["Shadow FILETIME"]=esc(image.shadow.filetime);
    facts["Historical volume size"]=bytes(image.shadow.size);
    facts["Shadow reader"]=esc(image.shadow.reader);
  }
  if (image.member) {
    facts["ZIP disk member"]=esc(image.member.name);
    facts["Member CRC-32"]=esc(image.member.crc32);
    facts["Member SHA-256"]=esc(image.member.sha256);
  }
  if(range){
    facts["Selected range"]=esc(range.basis);
    facts["Range SHA-256"]=esc(range.sha256);
  }else if(image.range_hash===null) facts["Selected range"]="Invalid range metadata";
  if(image.file_hashes){
    const h=image.file_hashes;
    facts["Selected file hashes"]=esc(num(h.hashed)+" hashed · "+num(h.skipped)+" skipped · "+num(h.errors)+" errors");
    facts["Hash scope"]="Selected allocated programs, scripts and archives up to 64 MiB under Users, ProgramData, Tools, Shares and Windows/Temp. Look for File SHA-256 in MFT snapshots.";
  }
  panel.innerHTML = '<details><summary><span><strong>'+esc(image.format)+' disk image</strong>'+
    '<small>'+esc(image.filesystem||"NTFS")+' volume '+esc(image.volume)+' · '+facts["Volume size"]+'</small></span>'+
    '<span class="parts-count">'+num(parts.length)+(parts.length===1?" input file":" input files")+'</span></summary>'+
    '<div class="sources"><dl>'+Object.entries(facts).map(([k,v])=>'<dt>'+k+'</dt><dd>'+v+'</dd>').join("")+'</dl>'+
    (image.range_hash?verify("range","Verify range copy…"):"")+
    (image.member?verify("member","Verify extracted member…"):"")+
    parts.map((p,i)=>'<div><strong><bdi>'+esc(p.name)+'</bdi></strong> · '+bytes(p.bytes)+
      '<code>SHA-256 &nbsp;'+esc(p.sha256)+'</code>'+verify(i+1,"Verify input "+(i+1)+"…")+'</div>').join("")+'</div></details>'+
    warnings.map(w=>'<p class="notice">'+esc(w)+'</p>').join("");
  if(image.gpt) panel.querySelector("details").after(gptDetails(image.gpt));
}
function pathReport(counts) {
  const panel = $("path-report");
  panel.hidden = !counts || !Object.keys(counts).length;
  if (panel.hidden) return;
  panel.innerHTML = '<div><h2>NTFS paths</h2><p>Counts include file records and journal events. Select a timeline row to inspect its path evidence.</p></div>'+
    '<div class="path-counts">'+Array.from(pathLabels, ([key,label])=>
      '<div><strong>'+esc(num(counts[key] ?? 0))+'</strong><span class="path-state '+key+'">'+label+'</span></div>'
    ).join("")+'</div>';
}
function historyComparison(c,button){
  if(!c) return "";
  if(c.state!=="complete") return '<p>Comparison unavailable. '+esc(c.reason||"")+'</p>';
  const values=[["View only",c.added],["Changed from main",c.changed],["Same as main",c.unchanged],["Main only",c.main_only]];
  const locators=Array.isArray(c.main_only_locators)?c.main_only_locators.slice(0,12):[];
  return '<dl class="historyCounts">'+values.map(([label,n])=>'<div><dt>'+label+'</dt><dd>'+num(n)+'</dd></div>').join("")+'</dl>'+
    (c.added || c.changed?'<p>Open <strong>'+button+'</strong> and choose <strong>View only</strong> or <strong>Changed from main</strong> to inspect the differences.</p>':"")+
    (c.main_only?'<p>Main-only records are outside this timeline. Import a new case with <strong>Main file only</strong> to review them.</p>':"")+
    (locators.length?'<details><summary>Main-only locators · '+num(locators.length)+' of '+num(c.main_only)+'</summary>'+
      '<code>'+locators.map(esc).join(" · ")+'</code></details>':"");
}
function historyView(r){
  if(r?.state==="wal") return "Committed WAL";
  if(r?.state==="rollback") return "Rollback candidate";
  if(r?.state==="skipped") return "Main database · Recovery skipped";
  if(r?.state==="main") return "Main database";
  return "No view information in this index";
}
function browserInventory(s,issues){
  const r=s.history;
  const applied=r?.state==="wal" || r?.state==="rollback";
  const request=r?.mode==="wal"?"Committed WAL":r?.mode==="both"?"WAL or rollback journal":
    r?.mode==="main"?"Main file only":null;
  const bytes=n=>typeof n==="number"?num(n)+" bytes":"Size unavailable";
  const inputs=[{name:"Main database",bytes:s.bytes,sha256:s.sha256}];
  if(Array.isArray(r?.sidecars)) inputs.push(...r.sidecars.filter(file=>file && typeof file==="object"));
  if(applied) inputs.push({name:"Reconstructed view",bytes:r.view_bytes,sha256:r.view_sha256});
  const documents=inputs.map(file=>'<dt><bdi>'+esc(file.name)+'</bdi></dt><dd>'+bytes(file.bytes)+
    (file.reference?' · <bdi>'+esc(file.reference)+'</bdi>':"")+
    '<code>'+esc(file.sha256||"SHA-256 unavailable")+'</code>'+
    (file.error?'<p class="warning">'+esc(file.error)+'</p>':"")+'</dd>').join("");
  const facts=Object.entries(r?.facts||{}).map(([k,v])=>'<dt>'+esc(k)+'</dt><dd>'+esc(v)+'</dd>').join("");
  const canOpen=Number.isSafeInteger(s.id) && s.id>0 && /^[0-9a-f]{64}$/i.test(s.sha256);
  const button=s.kind==="Linux lastlog2"?"Account timeline":s.kind==="macOS quarantine"?"Quarantine timeline":"Profile timeline";
  const profile=canOpen && s.n?'<button type="button" data-history-source="'+s.id+'" aria-label="'+button+' for '+esc(s.path)+'">'+button+' ›</button>':"";
  const path=esc(s.path).replace(/[\\/]/g,"$&<wbr>");
  return '<article class="historyInventory"><div class="historyHeading"><strong><bdi>'+path+'</bdi></strong>'+profile+'</div>'+
    '<div class="historyState">'+historyView(r)+' · '+num(s.n)+(s.n===1?" record":" records")+'</div>'+
    (r?.reason && !issues.includes(esc(r.reason))?'<p>'+esc(r.reason)+'</p>':"")+issues+
    historyComparison(r?.comparison,button)+sourceReview(s)+
    '<details><summary>Source files and SHA-256</summary><dl class="historyFacts">'+
    (request?'<dt>Import setting</dt><dd>'+request+'</dd>':"")+documents+facts+'</dl></details></article>';
}
function dnsCoverage(clock,n){
  const counts=clock.dns_responses;
  if(!counts) return "";
  const keys=["Direct addresses","No answers","Limited","Truncated","Error response"];
  const valid=Object.keys(counts).every(k=>keys.includes(k) && Number.isSafeInteger(counts[k]) && counts[k]>0);
  const total=valid && keys.reduce((sum,key)=>sum+(counts[key]??0),0);
  if(!Number.isSafeInteger(total) || total<1 || total>n)
    return '<p class="warning">Check DNS response counts against individual packets.</p>';
  return '<p class="clockBasis">DNS responses · '+num(total)+'</p>'+
    '<ul class="clockCounts" aria-label="DNS responses by answer review">'+keys.filter(k=>counts[k]).map(k=>
      '<li>'+k+' <strong>'+num(counts[k])+'</strong></li>').join("")+'</ul>';
}
function sourceClockCoverage(s){
  const clock=s.packet_clock || s.transcript_clock || s.transfer_clock || s.firewall_clock || s.journal_clock || s.unified_clock;
  if(!clock?.basis || !clock.counts) return "";
  const {basis,counts}=clock;
  const policy=[basis["Time basis"],basis["IANA zone"],basis["Timezone database"],basis["UTC offset"]]
    .filter(Boolean).map(esc).join(" · ");
  const statuses=["Unique","Fixed offset","Undated","Ambiguous","Skipped","Outside UTC range",
    "Recorded UTC","Missing","Repeated","Invalid",
    "Exact UTC","No timestamp in simple packet block","Invalid or ambiguous interface options",
    "Fraction outside recorded second","Not an exact nanosecond",
    "Inferred UTC","No same-day reference","Insufficient independent references","Conflicting years"]
    .filter(key=>Number.isSafeInteger(counts[key]) && counts[key]>0);
  if(statuses.reduce((n,key)=>n+counts[key],0)!==s.n)
    return '<p class="warning">Clock totals do not match this source. Check the individual records.</p>';
  return '<p class="clockBasis">'+policy+'</p><ul class="clockCounts" aria-label="Records by clock status">'+statuses.map(key=>
    '<li>'+key+' <strong>'+num(counts[key])+'</strong></li>').join("")+'</ul>'+
    (s.kind==="Packet capture"?dnsCoverage(clock,s.n):"");
}
function memoryCSVReport(s){
  const r=s.memory_csv;
  if(!r || s.kind!=="Memory observations") return "";
  const counters=[["Indexed",r.indexed],["Oversized",r.oversized],["Invalid",r.invalid],["Excluded",r.excluded]];
  const complete=r.status==="End of file";
  const unresolved=r.unresolved===undefined?0:r.unresolved;
  if(!counters.every(([,n])=>Number.isSafeInteger(n) && n>=0) || r.indexed!==s.n ||
     !Number.isSafeInteger(unresolved) || unresolved<0 || unresolved>r.indexed ||
     !Number.isSafeInteger(s.bytes) || s.bytes<0 || !Number.isSafeInteger(r.next_line) || r.next_line<1 || typeof r.status!=="string" ||
     typeof r.next_byte!=="string" || !/^\d{1,19}$/.test(r.next_byte) || BigInt(r.next_byte)>BigInt(s.bytes) ||
     (complete && r.next_byte!==String(s.bytes)))
    return '<p class="warning">CSV coverage is inconsistent. Check the original export.</p>';
  const label=complete?"Reached end of CSV":esc(r.status)+" · stopped at line "+num(r.next_line)+" · byte "+r.next_byte;
  let actions="";
  if(s.n && Number.isSafeInteger(s.id) && s.id>0){
    const button=(title,attr="")=>'<button type="button" data-memory-source="'+s.id+'" '+attr+
      ' aria-label="'+title+' for '+esc(s.path)+'">'+title+' ›</button>';
    actions='<div class="csvReview">'+(unresolved?button("Review unresolved clocks","data-unresolved"):"")+
      button("Review indexed rows")+'</div>';
  }
  const clocks=unresolved?'<p><strong>'+num(unresolved)+'</strong> indexed '+
    (unresolved===1?"row has":"rows have")+' unresolved clocks. Check each timestamp separately.</p>':"";
  return '<div class="memoryCSV"><strong>'+label+'</strong>'+
    '<ul class="clockCounts" aria-label="CSV data rows">'+counters.map(([k,n])=>
      '<li>'+k+' <strong>'+num(n)+'</strong></li>').join("")+'</ul>'+clocks+actions+
    '<p>Lines start at 1. Byte offsets start at 0 in the CSV, separate from memory addresses.</p></div>';
}
function dumpHeader(report){
  if(report?.["Dump signature"]!=="PAGEDU64") return "";
  const data=report["Windows dump header"];
  if(!data) return '<p class="dumpSystem">Header fields were not indexed. Reimport separately to compare stop codes.</p>';
  return '<p class="dumpSystem"><strong>Stop code '+esc(data["Stop code"])+' · '+esc(data["Code status"])+'</strong>'+
    '<code>BugCheckCode '+esc(data.BugCheckCode)+' · byte '+esc(data["Code offset"])+' · 4 bytes</code>'+
    '<code>SystemTime '+esc(data.SystemTime)+' · byte '+esc(data["Clock offset"])+' · 8 bytes</code>'+
    '<code><span>Header UTC</span><span>'+esc(data["Header UTC"] || data["Clock status"])+'</span></code>'+
    esc(data.Scope)+'</p>';
}
function minidumpSystem(report){
  if(typeof report?.Layout!=="string" || !report.Layout.startsWith("Minidump · ")) return "";
  const info=report.SystemInfoStream;
  const note=text=>'<p class="dumpSystem">'+text+'</p>';
  if(!info) return note("System information was not indexed in this case.");
  if(info.status==="Absent") return note("No SystemInfoStream in the directory.");
  if(info.status==="Multiple streams") return note('<strong class="warning">'+esc(String(info.count))+
    ' system streams. No system selected.</strong>');
  const field=value=>esc(String(value));
  const line=(...items)=>'<code>'+items.map(text=>'<span>'+text+'</span>').join("")+'</code>';
  const locator=line("Directory entry offset "+field(info.directory_offset),
    "Stream offset "+field(info.stream_offset),field(info.stream_bytes)+" bytes");
  if(info.status==="Short stream") return note('<strong class="warning">Short SystemInfoStream. System unknown.</strong>'+locator);
  if(info.status!=="Recorded") return note("Unrecognized system information. Verify the source.");
  return note('<strong>Reported system · '+field(info.architecture)+' · OS '+field(info.major)+'.'+
    field(info.minor)+' build '+field(info.build)+'</strong>'+
    line("Architecture code "+field(info.architecture_code),"Processors "+field(info.processors),
      "Product type "+field(info.product_type),"Platform ID "+field(info.platform_id))+locator);
}
function minidumpProcess(report){
  const info=report?.MiscInfoStream;
  if(!info || !report.Layout?.startsWith("Minidump · ")) return "";
  const field=(name,value)=>'<div><dt>'+name+'</dt><dd>'+esc(String(value))+'</dd></div>';
  const line=(...items)=>'<code>'+items.filter(Boolean).map(text=>'<span>'+esc(text)+'</span>').join("")+'</code>';
  const loc=info.count===1?line("Entry "+info.directory_index+" at offset "+info.directory_offset,
    "Stream offset "+info.stream_offset,info.stream_bytes+" bytes",info.size!=null && "SizeOfInfo "+info.size):"";
  if(info.status!=="Recorded"){
    const reason=info.status==="Multiple streams"?info.count+" streams. No process selected":info.status;
    return '<p class="dumpExceptionNote"><strong class="warning">MiscInfoStream · '+esc(reason)+'</strong>'+loc+'</p>';
  }
  const usable=Number.isInteger(info.pid) && info.pid>0 && info.pid<2**32;
  const start=info.creation_utc?.replace("T"," ").replace("Z","") || (info.creation_seconds===0?"Zero clock":"Flag clear");
  return '<section class="dumpException dumpProcess" aria-label="Minidump process">'+
    '<h4>Minidump process</h4><dl>'+field("PID",usable?info.pid:info.pid===0?"0 · Unresolved":"Flag clear")+
    field("Creation (UTC)",start)+'</dl>'+
    '<details><summary>Process clock and source</summary>'+loc+
    line("Flags1 "+info.flags,info.pid!=null && "PID offset "+info.pid_offset)+
    (info.creation_seconds!=null?line("Unix seconds "+info.creation_seconds,"Creation offset "+info.creation_offset)+
      line("User CPU "+info.user_seconds+" s","Kernel CPU "+info.kernel_seconds+" s"):"")+
    '<p>The clock has whole-second precision. CPU counters are durations. PIDs can recur across boots and hosts.</p></details>'+
    (usable?'<button type="button" data-dump-pid="'+info.pid+'">Prepare process comparison</button>'+
      '<p role="status">Add cases with Windows process CSVs in Combined timeline.</p>':"")+'</section>';
}

$("families").addEventListener("click",event=>{
  const button=event.target.closest("button[data-dump-pid]");
  if(!button) return;
  if($("traceRun").disabled){
    button.nextElementSibling.textContent="Finish the current investigation before preparing a comparison.";
    return;
  }
  $("combined").click();
  $("combinedControls").open=true;
  $("investigation").querySelector("details").open=true;
  const mode=$("traceMode"), value=$("traceValue");
  mode.value="windows-dump-process";
  mode.dispatchEvent(new Event("change",{bubbles:true}));
  value.value=button.dataset.dumpPid;
  value.focus();
  value.scrollIntoView({block:"center"});
});

function minidumpException(report){
  if(!report?.Layout?.startsWith("Minidump · ")) return "";
  const info=report.ExceptionStream;
  const note=text=>'<p class="dumpExceptionNote">'+text+'</p>';
  if(!info) return note("Exception details were not indexed in this case.");
  if(info.status==="Absent") return note("No exception stream in the directory.");
  if(info.status==="Multiple streams")
    return note('<strong class="warning">'+esc(info.count)+' exception streams. No record selected.</strong>');
  const line=(...items)=>'<code>'+items.filter(Boolean).map(text=>'<span>'+text+'</span>').join("")+'</code>';
  const source=line("Entry "+esc(info.directory_index)+" at offset "+esc(info.directory_offset),
    "Stream offset "+esc(info.stream_offset),esc(info.stream_bytes)+" bytes");
  if(info.status!=="Recorded"){
    const reason=info.status==="Short stream"?"Short exception stream":
      info.status==="Invalid parameter count"?"Invalid parameter count ("+esc(info.parameter_count)+")":"Unknown exception format";
    return note('<strong class="warning">'+reason+'.</strong> '+source);
  }
  const field=(name,value)=>'<div><dt>'+name+'</dt><dd>'+esc(value)+'</dd></div>';
  const mapped=info.mapping==="File-backed";
  const mapping=mapped?field("File offset",info.file_offset)+field("Segment",info.segment):
    field("Coverage","Outside declared ranges");
  return '<section class="dumpException" aria-label="Recorded exception">'+
    '<h4>Recorded exception <code>'+esc(info.code)+'</code></h4>'+
    (info.status_name?'<code>'+esc(info.status_name)+'</code>':"")+
    '<dl>'+field("Exception address",info.address)+mapping+field("Thread ID",info.thread_id)+'</dl>'+
    '<details><summary>Exception source and fields</summary>'+source+
    line("Code offset "+esc(info.code_offset),"Address offset "+esc(info.address_offset),
      mapped && "Descriptor offset "+esc(info.descriptor_offset))+
    line("Flags "+esc(info.flags),"Parameter count "+esc(info.parameter_count))+
    '<p>The address marks the reported exception location. Parameters, nested records and thread context are excluded. '+
    'Verify the cause separately.</p></details></section>';
}
function coverageValue(value){
  if(typeof value==="string" && /^[0-9a-f]{64}$/i.test(value))
    return '<bdi class="coverageHash">'+value.match(/.{16}/g).join("<wbr>")+'</bdi>';
  return esc(String(value));
}
function gzipSource(s){
  return typeof s.path==="string" && s.path.endsWith(".gz") &&
    ["Linux authentication","Linux Audit authentication","Linux login accounting","Linux dpkg history"].includes(s.kind);
}
function canReviewSource(s){
  if(!s.n) return false;
  if(Number.isSafeInteger(s.id)) return s.id>0;
  return typeof s.id==="string" && /^[1-9][0-9]{15,18}$/.test(s.id) &&
    BigInt(s.id)>=2n**53n && BigInt(s.id)<2n**63n;
}
function sourceReview(s){
  if(!canReviewSource(s)) return "";
  return '<button type="button" class="sourceReview" data-review-source="'+s.id+
    '" aria-label="Review source '+s.id+' in Case timeline · '+esc(s.path)+'">Review source '+s.id+' ›</button>';
}
function coverageSource(s){
  const gzip=gzipSource(s);
  if(gzip || s.memory_csv || s.memory_map_error || s.memory_run || ["Packet capture","Prefetch","macOS privacy settings","Linux native journal","Linux journal export","macOS Unified Log","PowerShell transcripts","Cloud transfers","Firewall records"].includes(s.kind)){
    const warnings=s.issues?JSON.parse(s.warnings):[];
    const counts=s.memory_run?.Segments && !s.n?"Map only · no timeline records":Number.isInteger(s.undated)?
      num(s.n-s.undated)+" dated · "+num(s.undated)+" undated":num(s.n)+" records";
    const sourceClass=gzip?"clockSource gzipSource":s.memory_csv || s.memory_map_error || s.memory_run?"clockSource memorySource":
      (s.kind==="Linux journal export" || s.kind==="Linux native journal")?"clockSource journalSource":
      s.kind==="PowerShell transcripts"?"clockSource transcriptSource":"clockSource";
    const map=s.memory_run?.Segments;
    const report=gzip?'<p class="clockBasis">Size and SHA-256 cover the gzip file. Byte offsets refer to the decoded log.</p>':
      s.memory_run?Object.entries(s.memory_run).filter(([k])=>k!=="SystemInfoStream" && k!=="ExceptionStream" && k!=="MiscInfoStream" && k!=="Windows dump header").map(([label,value])=>
      '<code>'+esc(label)+' · '+coverageValue(value)+'</code>').join(""):sourceClockCoverage(s);
    return '<div class="'+sourceClass+'"><span><strong><bdi>'+esc(s.path)+'</bdi></strong> · '+counts+' · '+num(s.bytes||0)+
      ' bytes</span><code>SHA-256 '+coverageValue(s.sha256 || "Unavailable")+'</code>'+
      (s.flat_input?captureCheckControls(null):"")+
      (s.memory_map_error?'<p class="warning mapError" role="alert">Memory map unavailable. The saved index or report '+
        'failed validation. Check the original capture and case before relying on addresses. '+
        'Reimport into a separate case to rebuild the map.</p>':"")+
      memoryCSVReport(s)+(map?dumpHeader(s.memory_run)+minidumpSystem(s.memory_run)+minidumpProcess(s.memory_run)+minidumpException(s.memory_run)+
        memoryMapControls(s.memory_run)+
        '<div class="mapMetrics">'+report+'</div>':report)+
      (s.memory_csv?"":sourceReview(s))+
      (s.issues?'<p class="warning">'+num(s.issues)+(s.issues===1?' issue':' issues')+
        (s.issues>warnings.length?' · first '+num(warnings.length)+' shown':'')+'</p>'+
        '<ul class="warning">'+warnings.map(w=>'<li>'+esc(w)+'</li>').join("")+'</ul>':"")+'</div>';
  }
  const issues=s.issues?'<p class="warning">'+num(s.issues)+(s.issues===1?' issue · ':' issues · ')+
    JSON.parse(s.warnings).map(esc).join(" · ")+'</p>':"";
  if(historyKind(s.kind)) return browserInventory(s,issues);
  if(s.kind==="Zone.Identifier"){
    return '<div><bdi>'+esc(s.path)+'</bdi> · '+(s.n?"Parsed":"No record")+
      (s.bytes==null?"":" · "+num(s.bytes)+" bytes")+
      '<code>Stream SHA-256 &nbsp;'+esc(s.sha256 || "Unavailable")+'</code>'+sourceReview(s)+issues+'</div>';
  }
  if(s.registry && window.registryHiveDetails){
    return '<section class="hiveInventory">'+window.registryHiveDetails(s)+sourceReview(s)+issues+'</section>';
  }
  return '<div><strong>'+esc(s.path)+'</strong> · '+num(s.n)+(s.n===1?' record · ':' records · ')+num(s.bytes||0)+
    ' bytes<code>SHA-256 &nbsp;'+esc(s.sha256)+'</code>'+sourceReview(s)+issues+'</div>';
}
// Each mark is a separate source. Paginate the digests even when an image
// has thousands of streams so the case summary stays inexpensive to render.
function zoneInventory(all,n,start=0,issuesOnly=false){
  const issues=all.filter(s=>s.issues || !s.n || !s.sha256 || s.bytes==null);
  const sources=issuesOnly?issues:all;
  const size=25, end=Math.min(start+size,sources.length);
  const review=n && !issuesOnly?'<button type="button" data-zone-review>Review in timeline ›</button>':"";
  const toggle=issues.length?'<button type="button" data-zone-page="0" data-step="issues">'+
    (issuesOnly?"Show all ("+num(all.length):"Issues only ("+num(issues.length))+')</button>':"";
  const pager=sources.length>size?'<button type="button" data-zone-page="'+(start-size)+'" data-step="prev"'+
    (start===0?" disabled":"")+'>← Previous</button><button type="button" data-zone-page="'+end+'" data-step="next"'+
    (end===sources.length?" disabled":"")+'>Next →</button>':"";
  const count=pager?num(start+1)+"–"+num(end)+" of ":"";
  return '<section class="zoneInventory" data-issues-only="'+issuesOnly+'"><div class="zoneControls">'+review+toggle+
    '<span role="status">'+count+num(sources.length)+(sources.length===1?" stream":" streams")+
    (issuesOnly?" with issues":"")+'</span>'+pager+'</div>'+
    sources.slice(start,end).map(coverageSource).join("")+'</section>';
}
$("families").addEventListener("click",event=>{
  const button=event.target.closest("button[data-zone-page]");
  if(!button || button.disabled) return;
  const sources=info.sources.filter(s=>s.kind==="Zone.Identifier");
  const list=button.closest(".zoneInventory"), holder=list.parentElement;
  const start=Number(button.dataset.zonePage);
  const issuesOnly=list.dataset.issuesOnly==="true";
  list.outerHTML=zoneInventory(sources,sources.some(s=>s.n),start,
    button.dataset.step==="issues"?!issuesOnly:issuesOnly);
  const control=holder.querySelector('button[data-step="'+button.dataset.step+'"]:enabled') ||
    holder.querySelector('button[data-zone-page]:not([data-step="issues"]):enabled');
  control?.focus({preventScroll:true});
  holder.scrollTop=0;
});
function coverageReferences(span,sources){
  if(!span?.first) return "";
  const cite=(point,label)=>{
    const source=point.source_id && sources.find(s=>s.id===point.source_id);
    const reference=source?"Source "+esc(point.source_id)+" · <bdi>"+esc(source.path)+"</bdi>":"Source ID unavailable";
    const tie=point.inputs>1?" · "+num(point.inputs)+" inputs tied":"";
    return "<dt>"+label+" · UTC</dt><dd>"+reviewTime(point.time)+"<br>"+reference+tie+"</dd>";
  };
  return '<dl class="coverageRefs">'+cite(span.first,"First")+cite(span.last,"Last")+"</dl>";
}
function folderScan(notes,counts,sources){
  $("folderScan").hidden=!notes;
  if(!notes) return;
  $("scanDownloads").hidden=!counts?.primary;
  $("scanNotes").replaceChildren(...notes.map((line,i)=>{
    const p=document.createElement("p");
    p.textContent=line;
    if(!counts?.primary || (i && (counts.unrecognized || counts.skipped || counts.pruned_dirs))){
      p.className="scanWarning";
    }
    return p;
  }));
  $("scanResults").textContent="Indexed sources · "+num(sources.length)+" total · "+
    num(sources.filter(s=>s.issues).length)+" with issues · "+num(sources.filter(s=>!s.n).length)+
    " without records. One file can produce several sources. Check companion use and hashes below.";
}
function coverage(){
  const loaded=info.sources, kinds=info.kinds;
  folderScan(info.folder_notes,info.folder_coverage,loaded);
  imageDetails(info.image);
  pathReport(info.path_counts);
  const hasMap=loaded.some(s=>s.memory_run?.Segments);
  $("source-stats").textContent=kinds.filter(k=>loaded.some(s=>s.kind===k&&(s.n || s.memory_run?.Segments))).length+
    " of "+kinds.length+" source types with records"+(hasMap?" or a map":"");
  $("families").innerHTML=kinds.map(k=>{
    const sources=loaded.filter(s=>s.kind===k);
    const n=sources.reduce((a,s)=>a+s.n,0), errors=sources.reduce((a,s)=>a+s.issues,0);
    const mapped=sources.find(s=>s.memory_run?.Segments)?.memory_run;
    const failedMap=sources.some(s=>s.memory_map_error);
    const label=failedMap?"Check map":!sources.length?"Missing":errors?(n?"Partial":"Check input"):n?"Parsed":mapped?"Mapped":"No records";
    const hint=failedMap?"Map lookup and export are unavailable. Review other observations independently.":mapped && !n?"Review the declared ranges below. Gaps may contain memory omitted from the file.":hints[k];
    const span=info.coverage_ranges?.[k];
    const warning=span?.unverified_inputs?'<span class="warning">Unverified time ranges excluded · '+
      num(span.unverified_inputs)+'</span>':"";
    const range=span?.first?"<time>"+reviewTime(span.first.time)+"</time> → <time>"+
      reviewTime(span.last.time)+"</time>"+warning:
      warning || (n?"Snapshot or undated reference":mapped?esc(mapped.Layout):"No dated records");
    const total=mapped && !n?num(mapped.Segments)+(mapped.Segments===1?" segment":" segments"):
      num(n)+(n===1?" record":" records");
    const rotations=sources.some(gzipSource);
    const scroll=rotations && sources.length>3?' tabindex="0" role="region" aria-label="'+esc(k)+' sources"':'';
    return '<details'+(mapped || failedMap?' class="mappedFamily"':'')+'><summary><span><strong>'+esc(k)+'</strong><small>'+range+'</small></span>'+
      '<span class="total">'+total+'</span><span class="badge '+(["Parsed","Mapped"].includes(label)?"ok":"")+'">'+label+
      '</span></summary><div class="sources'+(rotations?' gzipSources':historyKind(k)?' historySources':'')+'"'+scroll+'><p>'+esc(hint)+'</p>'+
      (n && shortcutKind(k)?'<div class="originTop"><button type="button" data-link-review="'+esc(k)+'" aria-label="Review in timeline · '+esc(k)+'">Review in timeline ›</button></div>':"")+
      coverageReferences(span,sources)+
      (sources.length?(k==="Zone.Identifier"?zoneInventory(sources,n):sources.map(coverageSource).join("")):
        '<p>No matching artifact collected. Absence of activity cannot be inferred.</p>')+'</div></details>';
  }).join("");
  setupCaptureCheck();
  assess();
}
function assess(){
  const a=$("from").value, b=$("to").value;
  const journals=info.sources.filter(s=>s.kind==="USN Journal");
  const s=journals.length===1?journals[0]:null;
  const boundary=(value,fraction)=>(value.length===16?value+":00":value)+"."+fraction+"Z";
  const start=boundary(a,"0000000"), end=boundary(b,"9999999");
  let message="";
  const reversed=!!(a && b && start>end);
  $("viewWindow").disabled=reversed;
  if(reversed) message="The end of the window must follow its start.";
  else if(journals.length>1 && (a||b)) message="Count records to check each USN journal separately.";
  else if(s && (!s.first || !s.last)) message="No dated USN records. The NTFS journal range is unavailable.";
  else if(s && (a||b)) {
    if(a && start<s.first) message+="The journal starts after the requested start. ";
    if(b && end>s.last) message+="The journal ends before the requested end. ";
    if(!message) message=a&&b?"Both endpoints fall within the observed USN range. Gaps may still exist.":"Enter both times to compare the window.";
  }
  if(s?.issues) message+=" Journal parsing issues found. Expand USN Journal below.";
  $("assessment").textContent=message;
  const logs=info.sources.filter(s=>s.kind==="Windows events");
  const area=$("logWindows");
  area.hidden=!logs.length || !$("logExplorer").hidden;
  if(!logs.length) return;
  area.innerHTML='<div class="clockLogHeading"><h2>Windows log coverage</h2><button id="clockFromLogs" class="logOpen" type="button">Review clock changes ›</button></div>'+
    '<p>Open a log to compare event IDs. Counts cover the entire log. The window check compares time boundaries and can conceal gaps.</p>'+
    '<div><table><thead><tr><th>Source</th><th>Observed UTC range</th><th>Decoded / indexed</th><th>Window check</th></tr></thead><tbody>'+
    logs.map(s=>{
      const bounds=s.log_range;
      const first=bounds?.earliest, last=bounds?.latest;
      let note="Set a window";
      if(!bounds) note="Reimport to check";
      else if(!first || !last) note="No dated records";
      else if(a&&b&&start>end) note="Invalid window";
      else if((a&&start>last)||(b&&end<first)) note="Outside range";
      else if((a&&start<first)||(b&&end>last)) note="Partial overlap";
      else if(a&&b) note="Within range";
      else if(a||b) note="Set both times";
      const difference=bounds?bounds.decoded-s.n:0;
      return '<tr><td title="'+esc(s.path)+'"><button class="logOpen" data-log="'+esc(s.id)+'" aria-label="Inspect event IDs for source '+esc(s.id)+' · '+esc(s.path)+'">'+
        esc(s.path.split(/[\\/]/).pop().replace(/^Microsoft-Windows-/i,"").replace(/%4Operational\.evtx$/i,""))+' ›</button>'+
        '<small class="logId">Source '+esc(s.id)+'</small>'+
        (s.issues?' <b>Check warnings</b>':'')+'</td><td>'+(first?reviewTime(first)+'<br>'+reviewTime(last):"—")+'</td><td>'+
        (bounds?num(bounds.decoded):"—")+' / '+num(s.n)+(difference>0?'<small class="logGap">'+num(difference)+' outside timeline</small>':'')+'</td><td>'+note+'</td></tr>';
    }).join("")+'</tbody></table></div>';
}
function eventCitation(row,caption,readings){
  const fields=[["Source",row.source],["Case row",row.id],["Record ID",row.record_id],["Record locator",row.locator||"Unavailable"],
    ["Computer",row.computer||"Unavailable"],["Provider",row.provider],["Channel",row.channel],
    ["Logged UTC",row.time||"Unavailable"],["Indexed time",row.indexed_time!==row.time?row.indexed_time:null],
    ["Recorded SystemTime",row.system_time_raw],["Creation FILETIME",row.creation_filetime],
    ["Event creation status",row.creation_status],...readings,
    ["SHA-256",row.sha256||"Unavailable"]];
  return '<details class="eventCitation"><summary>Source '+esc(row.source_id)+' · <bdi>'+esc(caption)+'</bdi></summary>'+
    '<div>'+fields.filter(([,v])=>v!=null).map(([label,value])=>
      '<b>'+esc(label)+'</b><code><bdi>'+esc(value)+'</bdi></code>').join("")+'</div></details>';
}

// Paging replaces the controls and briefly collapses the result list.
// Keep focus through the request, then scroll only if the user stayed here.
async function focusReviewPage(status,loading){
  status.focus({preventScroll:true});
  await loading;
  if(document.activeElement===status) status.scrollIntoView({block:"start"});
}

function page(name){
  const currentTab=name==="pids"?"processes":name;
  $("pidView").hidden=name!=="pids";
  for(const [tab,section] of [["history","explorer"],["coverage","inventory"],["timeline","chronology"],["combined","combinedView"],["sessions","sessionView"],["boots","bootView"],["clock","clockView"],["hosts","hostView"],["relationships","relationshipReview"],["programs","programView"],["processes","ancestry"],["tasks","taskView"],["registry","registryView"],["connections","comparison"],["indicators","indicatorReview"],["leads","leadReview"],["findings","notebook"],["assistant","review"]]){
    $(tab).classList.toggle("active",currentTab===tab);
    if(currentTab===tab) $(tab).setAttribute("aria-current","page");
    else $(tab).removeAttribute("aria-current");
    $(section).hidden=name!==tab;
  }
  document.title="STRATA · "+(name==="pids"?"PID history":$(name).textContent);
  window.scrollTo(0,0);
}
$("history").onclick=()=>page("history");
$("coverage").onclick=()=>page("coverage");
$("close").onclick=()=>$("record").close();
$("from").oninput=$("to").oninput=assess;
$("clear").onclick=()=>{$("from").value=$("to").value=""; assess();};
$("files").onclick=e=>{
  const btn=e.target.closest("button");
  if(btn?.id==="next") loadFiles(true);
  else if(btn) select(files.find(f=>f.id===Number(btn.dataset.file)));
};
$("detail").onclick=e=>{
  const btn=e.target.closest("button");
  if(btn?.id==="scopeFile") focusFile(selected);
  else if(btn?.dataset.mode){mode=btn.dataset.mode; loadEvents();}
  else if(btn?.dataset.record!=null) show(events[Number(btn.dataset.record)]);
  else if(btn?.id==="older") loadEvents(true);
};
let delay;
$("search").oninput=()=>{clearTimeout(delay);delay=setTimeout(()=>loadFiles(),140);};
async function init(){
  if(/\/view\/[\w-]+\/$/.test(location.pathname)){
    $("cases").hidden=false;
    $("reviewGroup").hidden=false;
    $("cases").onclick=()=>location.assign("../../");
  }
  info=await api("summary");
  $("caseDemo").hidden=!info.demo;
  $("caseTitle").querySelector("strong").textContent=info.title;
  $("caseTitle").hidden=false;
  $("fullCaseName").textContent=info.title;
  $("caseTitle").onclick=()=>$("caseName").showModal();
  $("stats").textContent=num(info.files)+" groups · "+num(info.sources.reduce((a,s)=>a+s.n,0))+" records";
  coverage();
  if(!info.files && !location.hash && $("history").classList.contains("active")){
    const map=$("families").querySelector(".memoryMap, .mapError");
    if(map){
      page("coverage");
      const family=map.closest("details");
      family.open=true;
      family.scrollIntoView({block:"start"});
    }
  }
  await loadFiles();
  const linked=/^#record=(\d+)$/.exec(location.hash);
  if(linked && !$("cases").hidden){
    const row=await api("record",{id:linked[1]});
    if(!$("record").open) show(row);
  }
}
// A direct record link can open before later deferred scripts have registered
// their timeline controls. Start only once all of them are ready.
window.addEventListener("DOMContentLoaded",init,{once:true});
