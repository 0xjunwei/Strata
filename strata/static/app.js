"use strict";
const $ = id => document.getElementById(id);
const esc = value => String(value ?? "—").replace(/[&<>"']/g, c =>
  ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"}[c]));
const num = n => typeof n==="number" && Number.isFinite(n)?n.toLocaleString("en-US"):"—";
// Keep wide integers as decimal text in the viewer. JSON.parse rounds them
// before an ordinary reviver can recover the digits. Match complete strings
// first so embedded numbers, escaped quotes and paths are left untouched.
function parseEvidenceJSON(raw){
  if(!/\d{16}/.test(raw)) return JSON.parse(raw);
  const tokens=/"(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?/g;
  return JSON.parse(raw.replace(tokens, token=>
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
const ident = key => key.startsWith("ntfs:") ? "NTFS " + key.slice(5) :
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
  "Task definitions":"Task files show settings at collection. Check the event log to establish activity. Commands exclude arguments.",
  "Registry TaskCache":"Tree and Tasks keys map registered names to IDs. Check the same hive and its recovery status before interpreting differences.",
  "BAM/DAM":"Activity is associated with a SID. The recorded time can reflect a start or exit. Keep device paths and package identifiers separate from verified filenames.",
  "Amcache":"File inventory can establish recorded presence. Check process and launch records separately. The key timestamp cannot date a run, and a large file’s SHA-1 may cover only a prefix.",
  "Registry startup":"A Run or RunOnce value was present at acquisition. Check execution records separately. The key timestamp applies to the whole key. Program arguments are omitted.",
  "Registry services":"Service and driver settings in the control set selected by SYSTEM. Start mode describes configuration. Look for separate evidence of installation and execution.",
  "Registry profiles":"ProfileList links a SID to a recorded directory. A folder name alone cannot identify the signed-in user. The key timestamp does not date a logon.",
  "SRUM network usage":"Traffic totals for one application and account over a reporting interval. These bytes cannot identify files, a destination or a successful transfer. ESE logs were not replayed.",
  "Prefetch":"Each dated slot supports a run. The run count can exceed the retained timestamps. Check the candidate executable path against process records. The Prefetch hash is not a content hash.",
  "PCA launches":"Windows 11 compatibility activity for a path. Check the last recorded launch against Prefetch and process creation events. The path alone does not identify the user.",
  "UserAssist":"Explorer activity in this user profile. Compare with process events for execution. Counter values can include shell interactions. Check the hive view under Coverage.",
  "Firewall records":"Recovered Windows Firewall text. The PID and endpoints describe this line. Validate ownership, duplicates and the analyst-supplied offset. A fragment alone cannot confirm a session.",
  "PowerShell transcripts":"The header and time markers are text. Verify the host, PID and original wall clock. A marker cannot prove that a command ran. Command text and output are omitted.",
  "Cloud transfers":"Client log entries for individual files. Compare starts with completion lines. Check the original clock and the year evidence. A filename alone cannot identify the exact bytes or recipient.",
  "Windows events":"Selected providers and event IDs only. Compare the computer, account, logon type, session ID and remote address before attributing activity. Process command lines require an opt-in during import. Script contents are omitted.",
  "Memory observations":"Volatility CSVs from an artifact folder. Times describe process creation, module load or endpoint creation. Check the recorded CSV clock and UTC conversion. Session accounts reflect process context. Verify host, capture and PID reuse independently.",
  "USN Journal":"One change record can accumulate several reasons. Close alone does not establish a person opened the file.",
  "MFT":"Metadata reflects the record at acquisition. Its timestamps do not date a deletion.",
  "Recycle Bin":"The timestamp records movement to the bin. It does not date permanent deletion.",
  "Shortcuts":"A shortcut records a reference. Its timestamps describe the target. Check independent evidence for an open, edit or execution.",
  "Jump Lists":"The timeline dates changes to DestList entries. Shell Link timestamps describe the target. Check independent evidence for an open, edit or execution.",
  "Browser visits":"History can include redirects, synced visits and imports. Check the visit source before attributing activity. Titles reflect the URL table in the indexed view.",
  "Browser downloads":"Time is the browser's recorded download start. Check status, redirects and destination. Corroborate completion and execution separately.",
  "Zone.Identifier":"This stream records an assigned security zone and may include URLs. Its contents can change. It cannot date a download or prove file origin or execution. The stream hash identifies only this metadata.",
  "RecentDocs":"The Registry key timestamp is shared across values. It does not date this reference."
};
const browserKind=kind=>kind==="Browser visits" || kind==="Browser downloads";
const historyFields=["History view","History comparison","Changed History fields","History caution","History sidecar",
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
function logonLabel(data) {
  if (String(data.Provider).toLowerCase() !== "microsoft-windows-security-auditing" ||
      !["4624","4625","4634"].includes(String(data["Event ID"])) ||
      data.LogonType == null || data.LogonType === "") return "";
  const code = String(data.LogonType), name = logonTypes.get(code);
  return name ? name+" (type "+code+")" : "Logon type "+code;
}
function logonGuidance(data) {
  if (String(data["Event ID"]) === "4625") return "This attempt failed. Look for a separate successful logon before attributing any activity to this account.";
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
function transcriptContext(data){
  const items=[];
  if(data.Machine) items.push(esc(data.Machine));
  if(data.PID) items.push("Host PID "+esc(data.PID));
  if(data.User) items.push(esc(data.User));
  const wall=String(data["Recorded time"] || "");
  if(/^[0-9]{14}$/.test(wall)) items.push("Local "+wall.replace(/^(....)(..)(..)(..)(..)(..)$/, "$1-$2-$3 $4:$5:$6"));
  if(data["IANA zone"]) items.push(esc(data["IANA zone"]));
  if(data["Local time status"]==="Outside UTC range") items.push("Outside UTC range");
  else if(data["UTC offset"]) items.push("Offset "+esc(data["UTC offset"]));
  else if(data["Local time status"]==="Ambiguous") items.push("Ambiguous · two possible instants");
  else if(data["Local time status"]==="Skipped") items.push("Skipped local time");
  else items.push("Offset unknown");
  return items;
}
function memoryClockContext(data){
  const items=[];
  for(const role of ["Creation","Load","Exit"]){
    const status=data[role+" time status"];
    if(status) items.push(role+" · "+esc(status));
  }
  return items;
}
function eventLabel(e, related) {
  const status = pathLabels.get(e.path_status);
  const badge = status ? '<span class="path-state '+e.path_status+'">'+status+'</span>' : "";
  const context = [];
  let logon = "";
  if(e.kind==="PowerShell transcripts") context.push(...transcriptContext(JSON.parse(e.details)));
  if(shortcutKind(e.kind)){
    const data=JSON.parse(e.details);
    if(e.time && data["DestList last modified"]) context.push("DestList modified");
    if(e.action==="DestList reference") context.push(data["DestList pairing"]==="Different paths"?"Separate entry · paths differ":"Separate entry");
    if(e.action!=="DestList reference" && data["DestList path match"]==="Different") context.push("Paths differ");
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
  if(browserKind(e.kind)){
    const data=JSON.parse(e.details);
    for(const key of ["History view","History comparison"]){
      if(data[key]) context.push(esc(data[key]));
    }
  }
  if(e.kind==="Windows events"){
    const a=JSON.parse(e.details);
    logon=logonLabel(a);
    if(logon && a.IpAddress && a.IpAddress!=="-") context.push("Source "+esc(a.IpAddress));
    if(logon && a.Computer) context.push("Host "+esc(a.Computer));
    context.push("Event "+esc(a["Event ID"])+" · Record "+esc(exactRecordId(a,e.locator)));
    const user=a.TargetUserName||a.User||a.SubjectUserName||a.AccountName;
    const ip=a.IpAddress||a.SourceIp||a.Address||a.ClientAddress;
    if(user && user!==e.path) context.push(esc(user));
    if(ip && !logon) context.push(esc(ip));
    if(!logon && a.LogonType!=null) context.push("Logon type "+esc(a.LogonType));
    if(a.DestinationIp) context.push("→ "+esc(a.DestinationIp)+(a.DestinationPort?":"+esc(a.DestinationPort):""));
    if(a.Category==="Task" && a["Event ID"]===129 && a.ProcessID) context.push("Task PID "+esc(a.ProcessID));
    if(a.Category==="Process" && a["Event ID"]===4688 && a.NewProcessId) context.push("New PID "+esc(a.NewProcessId));
    if(a.Category==="PowerShell" && a.Execution_ProcessID) context.push("Writer PID "+esc(a.Execution_ProcessID));
    if(a.Category==="Defender"){
      for(const side of ["Old","New","Blocked"]){
        const target=a[side+" exclusion"];
        if(target) context.push(side+" exclusion · "+esc(target));
      }
      if(a["Resource process ID"]) context.push("Resource PID "+esc(a["Resource process ID"]));
    }
    if(a["Threat Name"]) context.push(esc(a["Threat Name"]));
    if(a["Action Name"] && a["Action Name"]!=="Not Applicable") context.push(esc(a["Action Name"]));
  }
  if(e.kind==="Firewall records"){
    const a=JSON.parse(e.details);
    if(a.PID) context.push("PID "+esc(a.PID));
    if(a["Recorded time"]) context.push("Local "+esc(a["Recorded time"]));
    context.push(a["UTC offset"]?"Offset "+esc(a["UTC offset"]):"Offset unknown");
  }
  if(e.kind==="SRUM network usage"){
    const a=JSON.parse(e.details);
    context.push(esc(num(a["Bytes sent"]))+" B sent",esc(num(a["Bytes received"]))+" B received");
  }
  if(e.entity?.startsWith("registry:") || e.kind==="RecentDocs" || e.kind==="UserAssist"){
    const a=JSON.parse(e.details);
    if(a["Registry view"]) context.push(esc(a["Registry view"]));
    if(a["Hive comparison"]) context.push(esc(a["Hive comparison"]));
    for(const key of ["Value name","Scope","Service name","Start mode","Profile SID","Manager","User SID","Target type","Publisher"]){
      if(a[key] && a[key]!==e.path) context.push(esc(a[key]));
    }
  }
  if(e.kind==="Prefetch" || e.kind==="UserAssist"){
    const a=JSON.parse(e.details);
    context.push("Count "+esc(a["Run count"]??a["Recorded count"]),esc(e.source));
  }
  if(e.kind==="Memory observations"){
    const a=JSON.parse(e.details);
    if(a.PID!=null) context.push("PID "+esc(a.PID));
    if(a.PPID!=null) context.push("Parent PID "+esc(a.PPID));
    if(a["Session ID"]!=null) context.push("Session "+esc(a["Session ID"]));
    if(a["User name"]) context.push("Account context "+esc(a["User name"]));
    if(a.Owner) context.push(esc(a.Owner));
    if(a.State) context.push(esc(a.State));
    context.push(...memoryClockContext(a));
    context.push(esc(e.source));
  }
  // A rename pair can also record a move. Keep the observed parent IDs visible
  // even when one of the parent paths is missing or ambiguous.
  if (e.kind === "USN Journal" && e.action.includes("Rename")) {
    const parent = JSON.parse(e.details)["Parent reference"];
    if (parent) context.push("Parent "+esc(parent));
  }
  if (related && !logon && e.kind!=="PowerShell transcripts" && e.kind!=="Memory observations" && e.kind!=="Browser visits" && !shortcutKind(e.kind))
    context.push(esc(ident(e.entity)));
  const logonText = logon ? '<span class="logon-kind">'+esc(logon)+'</span>' : "";
  return '<span class="event-title"><strong>'+esc(e.action)+'</strong>'+logonText+badge+'</span>'+
    '<small><bdi class="event-path">'+esc(e.historical_path || e.path)+'</bdi>'+
    (context.length ? ' · '+context.join(" · ") : "")+'</small>';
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
function renderList(){
  $("files").innerHTML=files.map(f =>
    '<button class="file '+(selected?.id===f.id?"chosen":"")+'" title="'+esc(f.name)+'" data-file="'+f.id+'">'+fileIcon(f.name)+
    '<span><strong>'+esc(f.name)+'</strong><small>'+esc(f.entity.startsWith("visit:")?f.path:ident(f.entity))+'</small></span><b>'+num(f.n)+'</b></button>'
  ).join("") + (more?'<button class="more" id="next">More files ↓</button>':"") +
    (!files.length?'<p class="empty">No matching names or paths</p>':"");
  $("count").textContent=num(files.length)+(more?"+":"");
}
async function loadFiles(append=false){
  const request=++listRequest;
  const batch=await api("files",{q:$("search").value,offset:append?files.length:0});
  if(request!==listRequest) return;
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
  if(!selected) {
    $("detail").innerHTML='<p class="empty">Try a current or former filename, a folder path, or review evidence coverage.</p>';
    return;
  }
  const f=selected, related=mode==="related";
  const batch=await api(mode,{id:f.id,offset:append?events.length:0});
  if(request!==eventRequest) return;
  events=append?events.concat(batch):batch;
  const ntfs=f.entity.startsWith("ntfs:"), memory=f.entity.startsWith("memory:");
  const subtitle=memory?"Memory observation":ntfs ? "File reference "+esc(f.entity.slice(5))+" &nbsp;·&nbsp; "+num(f.n)+" records" : esc(f.path);
  const visit=f.entity.startsWith("visit:");
  const explanation=f.entity.startsWith("transcript:") && !related?hints["PowerShell transcripts"]:visit?"Same exact URL in a single History view. "+hints["Browser visits"]:memory?(related?"These records share a name or endpoint. Verify the capture, host and creation time before linking them.":hints["Memory observations"]):
    related?"Same filename as this record or a former name. Verify the path, volume and file reference before linking these observations.":
    f.entity.startsWith("task:")?hints["Task definitions"]:
    f.entity.startsWith("zone:")?hints["Zone.Identifier"]:
    f.entity.startsWith("registry:")?(hints[batch[0]?.kind] || "Check the original Registry key and corroborate activity independently."):
    ntfs?"":"Grouped by matching path or name only. Different files may have used this location.";
  let html='<div class="subject">'+fileIcon(f.name)+'<div><h2>'+esc(f.name)+'</h2><p>'+subtitle+'</p></div></div>'+
    '<div class="tabs"><button data-mode="history" class="'+(!related?"active":"")+'">Timeline</button>'+
    (visit?"":'<button data-mode="related" class="'+(related?"active":"")+'">Possible matches</button>')+
    (related?'':'<button class="toCase" id="scopeFile">Filter &amp; export</button>')+
    '<span class="utc">UTC</span></div>';
  if(explanation) html+='<p class="notice">'+explanation+'</p>';
  html+=eventHTML(events,related);
  if(!events.length) html+='<p class="empty">No other records share these names.</p>';
  if(batch.length===100) html+='<button class="more" id="older">Show more records ↓</button>';
  $("detail").innerHTML=html;
}
function eventHTML(records,related){
  let html="";
  let previous="";
  for (const [i,e] of records.entries()) {
    const day=e.time?e.time.slice(0,10):"Undated records";
    if(day!==previous) {
      const title=e.time?new Date(day+"T00:00Z").toLocaleDateString("en-GB",{day:"numeric",month:"long",year:"numeric",timeZone:"UTC"}):day;
      html+='<div class="label day"><span>'+title+'</span><span>Activity &amp; path</span><span>Artifact</span></div>';
      previous=day;
    }
    const tone=e.action.includes("deleted")||e.kind==="Recycle Bin"?"red":
      e.action.includes("Rename")?"blue":!e.time?"grey":"";
    html+='<button class="event '+tone+'" data-record="'+i+'"><time title="'+esc(e.time || 'Undated')+'">'+(e.time?esc(e.time.slice(11,19)):"—")+
      '</time><span class="track"></span><span class="action">'+eventLabel(e,related)+
      '</span><span class="tag">'+esc(e.kind)+
      '</span><span class="arrow">›</span></button>';
  }
  return html;
}
// Render trusted case metadata separately from fields named by an artifact.
// Keep both values even when an event also contains a field named "Source".
function evidenceDetails(container, row, data, caseLabel) {
  const taskTriggers=row.kind==="Task definitions" ? window.taskTriggerGroups?.(data) || [] : [];
  const logon = row.kind === "Windows events" && logonLabel(data);
  const iconOnly = row.action==="Shortcut icon reference";
  let hint = iconOnly ?
    "Only the icon reference is available. The link target remains unresolved." :
    row.action==="DestList reference" ?
    "Review this DestList entry independently from any Shell Link. Its modification time describes the entry and cannot establish an open or execution." :
    row.kind==="Jump Lists" && data["DestList path match"]==="Different" ?
    "The Shell Link and DestList paths differ. Check the separate DestList entry for its modification time. Target timestamps cannot establish execution." :
    logon ? logonGuidance(data) : hints[row.kind];
  const transcript=row.kind==="PowerShell transcripts";
  const defender=row.kind==="Windows events" && data.Category==="Defender";
  const special=[];
  if(row.kind==="Memory observations"){
    special.push(["CSV timestamps",["Time basis","Recorded creation","Created (UTC)","Creation time status",
                                   "Recorded load","Loaded (UTC)","Load time status",
                                   "Recorded exit","Exited (UTC)","Exit time status"]]);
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
  }else if(defender && data["Event ID"]===1009){
    hint="Defender recorded a restore. Verify the resource path against its quarantine record and look for separate process evidence of any later execution.";
  }
  const shown=new Set(special.flatMap(([,keys])=>keys));
  const registry = row.entity?.startsWith("registry:");
  const browser = browserKind(row.kind);
  const zone = row.kind==="Zone.Identifier";
  const shortcut=shortcutKind(row.kind);
  if(shortcut && networkIcon(data))
    hint+=" STRATA displays the network icon path as text. Check network evidence before inferring contact.";
  const linkSections=shortcut?[
    ["Icon resource",["Icon location","Icon index","Icon location offset"]],
    [data["DestList path match"]==="Different"?"DestList entry · different destination":"DestList entry",[
      "DestList pairing","DestList path match","DestList path","DestList last modified","DestList host","DestList interaction count",
      "DestList pin status","DestList pin index","DestList score (raw float)","DestList entry","DestList version",
      "DestList offset","DestList volume droid","DestList file droid","DestList birth volume droid","DestList birth file droid"]],
    ["Shell Link tracker",["Tracker machine","Tracker volume ID","Tracker file ID","Birth volume ID","Birth file ID","Tracker offset"]],
    ["Volume and network",["Drive type","Drive type code","Volume label","Volume serial","Network share","Mapped drive","Network path","Network provider type"]],
    ["Shell Link fields",["Link description","Link arguments","Working directory","Relative path","Environment target",
      "Local base path","Common suffix","Link flags","LinkInfo flags","StringData encoding"]],
    ["Shell items",["IDList path","IDList NTFS reference","IDList reference note","IDList reference offset","IDList items",
      "IDList offset","IDList target offset","IDList target type","IDList primary name","IDList extension version"]],
    ["Target metadata · UTC",["Target creation","Target modification","Target access","Target size (low 32 bits)","Target attributes"]]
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
  const history = browser ? historyFields.map(key=>[key,
    key==="Changed History fields" && Array.isArray(data[key])?data[key].join(", "):data[key]]) : [];
  if(browser && !data["History view"]) history.push(["History view","No view information in this index. Check Evidence coverage."]);
  if(browser && data["History comparison"]==="View only"){
    history.push(["Interpretation","The main database lacks this locator. The comparison cannot date the change."]);
  }else if(browser && data["History comparison"]==="Changed from main"){
    history.push(["Interpretation","The same locator has different indexed fields. Import a new case with Main file only to compare values."]);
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
  const subject = transcript ? [] : registry ? [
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
    ["Logon type",logon], ["Target account",data.TargetUserName],
    ["Target domain",data.TargetDomainName], ["Source address",data.IpAddress],
    ["Host",data.Computer], ["Event ID",data["Event ID"]]
  ] : [
    ["Name",row.name], ["File or target",row.path === row.name ? null : row.path],
    ["Grouping",row.entity && ident(row.entity)]
  ];
  const groups=[
    ["Main hive and replay",differences],
    ["Observation",[
      ["Activity",row.action], [shortcut && row.time && data["DestList last modified"]?"Entry modified (UTC)":"Time (UTC)",
        row.time || (registry?"Undated snapshot":"Undated")],
      ...(recovered?[["Registry view",data["Registry view"]],["Caution",data["Registry recovery note"]]]:[]),
      ...subject,
      ["Artifact",row.kind], ["Case",caseLabel], ["Case row ID",row.id]
    ]],
    ["Path evidence",[
      ["Status",pathLabels.get(row.path_status)], ["Volume path",row.historical_path],
      ["Explanation",row.path_explanation]
    ]],
    ["Browser database",history],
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
      ...data["Applied Registry logs"].flatMap(log=>[
        ["Transaction log",log.name],["Sequence range",log.first+" – "+log.last+" · "+log.entries+" applied"],
        ["Log SHA-256",log.sha256]
      ])
    ]:[]],
    ["Source and verification",[
      ["Source",row.source], ["Record locator",row.locator],
      [browser?"Main database SHA-256":zone?"Stream SHA-256":"Source SHA-256",row.sha256 || "Unavailable"]
    ]]
  ];
  container.innerHTML='<p class="notice">'+esc(hint || "Check this observation against the original source.")+'</p>'+
    '<div class="fieldFilter"><input type="search" aria-label="Filter record fields" placeholder="Find a field or value…" autocomplete="off" spellcheck="false">'+
    '<span role="status"></span></div>'+
    groups.map(([title,pairs])=>{
      const entries=pairs.filter(([,value])=>value!=null).map(([k,v])=>{
        if(transcript && k==="UTC candidates" && Array.isArray(v)){
          v=v.map(item=>String(item?.UTC)+"  (offset "+String(item?.["UTC offset"])+")").join("\n");
        }
        const digest=(browser || zone || shortcut) && k.endsWith("SHA-256") && /^[0-9a-f]{64}$/i.test(v);
        return '<div><dt><bdi>'+esc(k)+'</bdi></dt><dd><bdi'+(digest?' class="historyDigest"':"")+'>'+
          esc(typeof v==="object"?JSON.stringify(v):v)+'</bdi></dd></div>';
      });
      return entries.length?'<section class="recordGroup"><h3>'+title+'</h3><dl>'+entries.join("")+'</dl></section>':"";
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
  let program=e.action==="Shortcut icon reference"?null:e.path;
  if(e.kind==="Windows events" && e.action==="Process created")
    program=details.NewProcessName || details.Image;
  else if(e.kind==="Windows events" && e.action==="Task process created" && details["Event ID"]===129 &&
          String(details.Provider).toLowerCase()==="microsoft-windows-taskscheduler")
    program=details.Path;
  else if(e.kind==="Task definitions")
    program=Array.isArray(details.Executables) && details.Executables.length===1?details.Executables[0]:null;
  else if(e.kind==="Registry TaskCache" || e.kind==="Browser visits" || details.Category==="Task") program=null;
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
  if(["PowerShell transcripts","Memory observations","Firewall records"].includes(e.kind)) number=details.PID;
  if(e.kind==="Windows events" && channel===provider+"/operational"){
    if(["powershellcore","microsoft-windows-powershell"].includes(provider) && [4103,4104].includes(eventID))
      number=details.Execution_ProcessID;
    if(provider==="microsoft-windows-windows defender") number=details["Resource process ID"];
    if(provider==="microsoft-windows-sysmon" && [2,7,11,12,13,14,15,17,18,22,23,25,26].includes(eventID))
      number=details.ProcessId;
  }
  const positive=["string","number"].includes(typeof number) && /^[0-9]{1,10}$/.test(number) && Number(number)>0 && Number(number)<=4294967295;
  $("timelinePid").hidden=!positive;
  if(positive) $("timelinePid").textContent="Find PID "+Number(number)+" in case";
  $("timelinePid").onclick=()=>{$("record").close();focusTimelinePid(Number(number));};
  $("pidPivot").onclick=()=>{$("record").close();window.openPidHistory(e.id);};
  $("sessionPivot").hidden=e.kind!=="Windows events" || !window.focusSession ||
    !((provider==="microsoft-windows-security-auditing" && channel==="security" &&
       [4624,4634,4647,4672,4688,4778,4779].includes(eventID)) ||
      (provider==="microsoft-windows-sysmon" && channel==="microsoft-windows-sysmon/operational" && eventID===1));
  $("sessionPivot").onclick=()=>{$("record").close();window.focusSession(e.id);};
  $("bootPivot").hidden=e.kind!=="Windows events" || !e.time || !window.focusBoot ||
    typeof details.Computer!=="string" || !validComputer(details.Computer) || !details["Record ID"];
  $("bootPivot").onclick=()=>{$("record").close();window.focusBoot(e.id);};
  $("context").hidden=!e.time;
  $("context").onclick=()=>eventContext(e);
  $("pivot").hidden=!$("explorer").hidden && mode==="history";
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
  const warnings = image.warnings ?? [];
  const bytes = n => n == null ? "Unknown" : esc(num(n))+" bytes";
  const facts = {
    "Disk size":bytes(image.disk_size),
    "Volume offset":bytes(image.offset),
    "Volume size":bytes(image.size),
    "NTFS serial":esc(image.serial)
  };
  if (image.member) {
    facts["ZIP disk member"]=esc(image.member.name);
    facts["Member CRC-32"]=esc(image.member.crc32);
    facts["Member SHA-256"]=esc(image.member.sha256);
  }
  if(image.file_hashes){
    const h=image.file_hashes;
    facts["Selected file hashes"]=esc(num(h.hashed)+" hashed · "+num(h.skipped)+" skipped · "+num(h.errors)+" errors");
    facts["Hash scope"]="Selected allocated programs, scripts and archives up to 64 MiB under Users, ProgramData, Tools, Shares and Windows/Temp. Look for File SHA-256 in MFT snapshots.";
  }
  panel.innerHTML = '<details><summary><span><strong>'+esc(image.format)+' disk image</strong>'+
    '<small>NTFS volume '+esc(image.volume)+' · '+bytes(image.size)+'</small></span>'+
    '<span class="parts-count">'+num(parts.length)+(parts.length===1?" input file":" input files")+'</span></summary>'+
    '<div class="sources"><dl>'+Object.entries(facts).map(([k,v])=>'<dt>'+k+'</dt><dd>'+v+'</dd>').join("")+'</dl>'+
    parts.map(p=>'<div><strong>'+esc(p.name)+'</strong> · '+bytes(p.bytes)+
      '<code>SHA-256 &nbsp;'+esc(p.sha256)+'</code></div>').join("")+'</div></details>'+
    warnings.map(w=>'<p class="notice">'+esc(w)+'</p>').join("");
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
function historyComparison(c){
  if(!c) return "";
  if(c.state!=="complete") return '<p>Comparison unavailable. '+esc(c.reason||"")+'</p>';
  const values=[["View only",c.added],["Changed from main",c.changed],["Same as main",c.unchanged],["Main only",c.main_only]];
  const locators=Array.isArray(c.main_only_locators)?c.main_only_locators.slice(0,12):[];
  return '<dl class="historyCounts">'+values.map(([label,n])=>'<div><dt>'+label+'</dt><dd>'+num(n)+'</dd></div>').join("")+'</dl>'+
    (c.added || c.changed?'<p>Open <strong>Profile timeline</strong> and choose <strong>View only</strong> or <strong>Changed from main</strong> to inspect the differences.</p>':"")+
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
  const profile=canOpen && s.n?'<button type="button" data-history-source="'+s.id+'" aria-label="Profile timeline for '+esc(s.path)+'">Profile timeline ›</button>':"";
  const path=esc(s.path).replace(/[\\/]/g,"$&<wbr>");
  return '<article class="historyInventory"><div class="historyHeading"><strong><bdi>'+path+'</bdi></strong>'+profile+'</div>'+
    '<div class="historyState">'+historyView(r)+' · '+num(s.n)+(s.n===1?" record":" records")+'</div>'+
    (r?.reason && !issues.includes(esc(r.reason))?'<p>'+esc(r.reason)+'</p>':"")+issues+
    historyComparison(r?.comparison)+
    '<details><summary>Source files and SHA-256</summary><dl class="historyFacts">'+
    (request?'<dt>Import setting</dt><dd>'+request+'</dd>':"")+documents+facts+'</dl></details></article>';
}
function coverageSource(s){
  if(s.kind==="PowerShell transcripts"){
    const warnings=s.issues?JSON.parse(s.warnings):[];
    const counts=Number.isInteger(s.undated)?
      num(s.n-s.undated)+" dated · "+num(s.undated)+" undated":num(s.n)+" records";
    return '<div class="transcriptSource"><strong>'+esc(s.path)+'</strong> · '+counts+' · '+num(s.bytes||0)+
      ' bytes<code>SHA-256 &nbsp;'+esc(s.sha256 || "Unavailable")+'</code>'+
      (s.issues?'<p class="warning">'+num(s.issues)+(s.issues===1?' issue':' issues')+
        (s.issues>warnings.length?' · first '+num(warnings.length)+' shown':'')+'</p>'+
        '<ul class="warning">'+warnings.map(w=>'<li>'+esc(w)+'</li>').join("")+'</ul>':"")+'</div>';
  }
  const issues=s.issues?'<p class="warning">'+num(s.issues)+(s.issues===1?' issue · ':' issues · ')+
    JSON.parse(s.warnings).map(esc).join(" · ")+'</p>':"";
  if(browserKind(s.kind)) return browserInventory(s,issues);
  if(s.kind==="Zone.Identifier"){
    return '<div><bdi>'+esc(s.path)+'</bdi> · '+(s.n?"Parsed":"No record")+
      (s.bytes==null?"":" · "+num(s.bytes)+" bytes")+
      '<code>Stream SHA-256 &nbsp;'+esc(s.sha256 || "Unavailable")+'</code>'+issues+'</div>';
  }
  if(s.registry && window.registryHiveDetails){
    return '<section class="hiveInventory">'+window.registryHiveDetails(s)+issues+'</section>';
  }
  return '<div><strong>'+esc(s.path)+'</strong> · '+num(s.n)+' records · '+num(s.bytes||0)+
    ' bytes<code>SHA-256 &nbsp;'+esc(s.sha256)+'</code>'+issues+'</div>';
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
function coverage(){
  const loaded=info.sources, kinds=info.kinds;
  imageDetails(info.image);
  pathReport(info.path_counts);
  $("source-stats").textContent=kinds.filter(k=>loaded.some(s=>s.kind===k&&s.n)).length+
    " of "+kinds.length+" sources with records";
  $("families").innerHTML=kinds.map(k=>{
    const sources=loaded.filter(s=>s.kind===k);
    const n=sources.reduce((a,s)=>a+s.n,0), errors=sources.reduce((a,s)=>a+s.issues,0);
    const label=!sources.length?"Missing":errors?(n?"Partial":"Check input"):n?"Parsed":"No records";
    const dates=sources.filter(s=>s.first);
    const range=dates.length?"<time>"+esc(stamp(dates.map(s=>s.first).sort()[0]))+"</time> → <time>"+
      esc(stamp(dates.map(s=>s.last).sort().pop()))+" UTC</time>":
      n?"Snapshot or undated reference":"No dated records";
    return '<details><summary><span><strong>'+esc(k)+'</strong><small>'+range+'</small></span>'+
      '<span class="total">'+num(n)+(n===1?' record':' records')+'</span><span class="badge '+(label==="Parsed"?"ok":"")+'">'+label+
      '</span></summary><div class="sources'+(browserKind(k)?' historySources':'')+'"><p>'+esc(hints[k])+'</p>'+
      (n && shortcutKind(k)?'<div class="originTop"><button type="button" data-link-review="'+esc(k)+'" aria-label="Review in timeline · '+esc(k)+'">Review in timeline ›</button></div>':"")+
      (sources.length?(k==="Zone.Identifier"?zoneInventory(sources,n):sources.map(coverageSource).join("")):
        '<p>No matching artifact collected. Absence of activity cannot be inferred.</p>')+'</div></details>';
  }).join("");
  assess();
}
function assess(){
  const a=$("from").value, b=$("to").value;
  const s=info.sources.find(s=>s.kind==="USN Journal");
  const boundary=(value,fraction)=>(value.length===16?value+":00":value)+"."+fraction+"Z";
  const start=boundary(a,"0000000"), end=boundary(b,"9999999");
  let message="";
  if(!s?.first) message="No dated journal records. The investigation window cannot be assessed.";
  else if(a&&b&&start>end) message="The end of the window must follow its start.";
  else if(a||b) {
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
        (s.issues?' <b>Check warnings</b>':'')+'</td><td>'+(first?esc(stamp(first))+'<br>'+esc(stamp(last)):"—")+'</td><td>'+
        (bounds?num(bounds.decoded):"—")+' / '+num(s.n)+(difference>0?'<small class="logGap">'+num(difference)+' outside timeline</small>':'')+'</td><td>'+note+'</td></tr>';
    }).join("")+'</tbody></table></div>';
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
