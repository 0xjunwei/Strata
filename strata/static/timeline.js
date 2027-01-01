"use strict";
let timelineResult=null, scopeId=null, logScope=null, timelineRequest=0, timelineDirty=false;
const zoneGroupFields=new Map([["host","HostUrl"],["referrer","ReferrerUrl"],["digest","Stream SHA-256"]]);
const linkGroupFields=new Map([["tracker","Tracker IDs"],["birth","Birth IDs"],["machine","Tracker machine"],
  ["serial","Volume serial"],["share","Network share"]]);
for(const [status,label] of pathLabels) $("status").add(new Option(label,status));

function initTimeline(){
  if($("kind").options.length===1 && info){
    for(const kind of info.kinds) $("kind").add(new Option(kind,kind));
  }
  $("taskIdsHint").hidden=$("taskIdsFilter").hidden=!info?.kinds.includes("Memory observations");
  $("pamFilter").hidden=!info?.kinds.includes("Linux authentication");
  $("inodeFilter").hidden=!info?.kinds.some(kind=>kind==="Linux ext4 metadata" || kind==="macOS APFS metadata");
  page("timeline");
}

function syncArtifactHints(){
  $("linkHint").hidden=!(shortcutKind($("kind").value) || $("filters").elements.activity.value==="shortcut");
  const zone=$("kind").value==="Zone.Identifier" || $("filters").elements.activity.value==="zone";
  $("zoneFilter").hidden=!zone;
  $("zoneId").disabled=!zone;
  if(!zone) $("zoneId").value="";
  const exact=zone && $("zoneId").value==="other";
  $("zoneExact").hidden=!exact;
  $("zoneNumber").disabled=!exact;
  if(!exact) $("zoneNumber").value="";
}

function reviewTimelineSource(source,button,bounds=null){
  initTimeline();
  clearFilters();
  if(bounds){
    $("start").value=bounds.start;
    $("end").value=bounds.end;
    $("eventFilters").open=true;
  }
  logScope={source_id:String(source.id),kind:source.kind};
  $("kind").value=source.kind;
  $("kind").disabled=true;
  $("sourceScopeName").textContent="Source "+source.id+" · "+source.path;
  $("sourceScopeProvider").textContent=source.kind+" · Indexed records from this source only. "+
    "The source ID is local to this case. JSON includes the case inventory.";
  $("sourceScope").hidden=false;
  $("backToCoverage").hidden=true;
  $("backToInput").hidden=false;
  $("backToInput").onclick=()=>{
    page("coverage");
    if(button.isConnected){
      if(!bounds) button.closest("details").open=true;
      button.focus({preventScroll:true});
      button.scrollIntoView({block:"center"});
    }else $("countWindow").focus();
  };
  $("removeLogScope").textContent="Remove source ×";
  timelinePage();
  $("match").focus({preventScroll:true});
  window.scrollTo(0,0);
}

$("families").addEventListener("click",event=>{
  const button=event.target.closest("button[data-review-source]");
  if(button){
    const source=info.sources.find(s=>canReviewSource(s) && String(s.id)===button.dataset.reviewSource);
    if(!source) return;
    reviewTimelineSource(source,button);
    return;
  }
  const link=event.target.closest("button[data-link-review]")?.dataset.linkReview;
  if(!shortcutKind(link) && !event.target.closest("button[data-zone-review]")) return;
  initTimeline();
  clearFilters();
  $("kind").value=link || "Zone.Identifier";
  timelinePage();
  $("match").focus({preventScroll:true});
  window.scrollTo(0,0);
});

// Show only conditions that produced the current rows. File, log and group
// restrictions keep their own source controls above the form.
const timelineFieldLabels={
  q:"Search",kind:"Artifact",activity:"Activity",status:"Path evidence",start:"From UTC",end:"To UTC",
  reference:"NTFS reference",time_scope:"Time coverage",memory_clock:"Memory CSV clocks",zone_id:"Zone ID",host_label:"Host label",
  pid:"Process ID",uid:"Unix UID",task_ids:"Linux task IDs",pam_by:"PAM “by”",principal:"Account or SID",ip:"IP address",detail:"Details",
  usn_file_id:"USN v3 file ID",inode_owner:"Inode ownership",family:"Event family",event_id:"Event IDs",
  record_id:"EVTX record ID",computer:"Computer"
};
function timelineFieldValue(key,value,control){
  if(key==="start" || key==="end") return value.replace("T"," ")+(value.length===16?":00":"");
  if(key==="zone_id" && value!=="other") return value;
  return control.selectedOptions?.[0]?.textContent || value;
}
function showTimelineSelection(filters){
  const list=$("selectedFilters"), form=$("filters");
  list.replaceChildren();
  for(const [key,label] of Object.entries(timelineFieldLabels)){
    const field=form.elements.namedItem(key), value=filters[key];
    if(!value || !field || field.disabled) continue;
    const row=document.createElement("li"), button=document.createElement("button");
    const name=document.createElement("span"), content=document.createElement("bdi");
    const display=timelineFieldValue(key,value,field);
    const clearsZone=filters.zone_id && ((key==="kind" && filters.activity!=="zone") ||
      (key==="activity" && filters.kind!=="Zone.Identifier"));
    name.textContent=label;
    content.textContent=display;
    button.type="button";
    button.dataset.removeFilter=key;
    button.title="Remove "+label+(clearsZone?" and Zone ID":"")+" · "+display;
    button.setAttribute("aria-label",button.title);
    button.append(name,content);
    button.onclick=()=>{
      // Don't silently submit a stale control after another edit or query.
      if(!timelineResult || !button.isConnected) return;
      field.value="";
      if(key==="family") familyHint();
      filterChanged();
      $("eventFilters").querySelector("summary").focus({preventScroll:true});
      form.requestSubmit();
    };
    row.append(button);
    list.append(row);
  }
  $("timelineSelection").hidden=!list.childElementCount;
}
function hideTimelineSelection(){
  $("timelineSelection").hidden=true;
  $("selectedFilters").replaceChildren();
  $("exports").hidden=true;
  for(const id of ["csv","json"]) $(id).removeAttribute("href");
}
function filterChanged(){
  timelineDirty=true;
  syncArtifactHints();
  activity.clear();
  ++timelineRequest;
  hideTimelineSelection();
  $("pager").hidden=true;
  $("results").replaceChildren();
  const pending=$("eventFilters").querySelectorAll("input[name],select[name]");
  const count=Array.from(pending).filter(field=>field.value && !field.disabled).length;
  $("matches").textContent="Apply filters to update results."+
    (count?" "+num(count)+(count===1?" advanced condition set.":" advanced conditions set."):"");
  $("filterWarning").hidden=true;
  $("exportNote").textContent="";
  timelineResult=null;
}

function warnTimeline(message){
  $("filterWarning").hidden=!message;
  $("filterWarning").textContent=message;
}

function validComputer(name){
  return !!name && name!=="-" && Array.from(name).length<=255 && !/[\s\p{C}\p{Z}]/u.test(name);
}

async function timelinePage(offset=0){
  syncArtifactHints();
  const request=++timelineRequest;
  $("activityScale").hidden=true;
  timelineResult=null;
  $("pager").hidden=true;
  hideTimelineSelection();
  $("matches").textContent="Searching…";
  $("results").replaceChildren();
  const filters=Object.fromEntries([...new FormData($("filters"))].filter(([,value])=>value));
  if(filters.inode_owner && !validOwner(filters.inode_owner)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline(ownerError);
    $("filters").elements.inode_owner.focus();
    return;
  }
  if(filters.zone_id==="other" && $("zoneNumber").value){
    const id=$("zoneNumber").value;
    if(!/^[0-9]{1,10}$/.test(id) || Number(id)<5 || Number(id)>4294967295){
      filterChanged();
      warnTimeline("Enter an ID between 5 and 4294967295 or leave Exact ID empty for all other IDs.");
      return;
    }
    filters.zone_id=String(Number(id));
  }
  if(filters.task_ids && !validTaskIds(filters.task_ids)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline(taskIdsError);
    $("filters").elements.task_ids.focus();
    return;
  }
  if(filters.pam_by && !validPamBy(filters.pam_by)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline(pamError);
    $("filters").elements.pam_by.focus();
    return;
  }
  if(filters.uid && !validUnixUid(filters.uid)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline(uidError);
    $("filters").elements.uid.focus();
    return;
  }
  if(filters.pid && (!/^(?:[0-9]{1,10}|0x[0-9a-f]{1,8})$/i.test(filters.pid) ||
      Number(filters.pid)<1 || Number(filters.pid)>4294967295)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline("Enter a positive process ID such as 3280 or 0xcd0.");
    $("filters").elements.pid.focus();
    return;
  }
  if(filters.host_label && !validHostLabel(filters.host_label)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline("Enter a complete ASCII host name with a letter. Omit placeholders, IP addresses and spaces.");
    $("filters").elements.host_label.focus();
    return;
  }
  if(filters.computer && !validComputer(filters.computer)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline("Enter the recorded Computer name in up to 255 characters without spaces or control characters. A dash alone is a missing name.");
    $("filters").elements.computer.focus();
    return;
  }
  if(filters.event_id){
    const ids=filters.event_id.split(",").map(code=>code.trim());
    if(ids.length>16 || ids.some(code=>!/^\d{1,5}$/.test(code)||Number(code)>65535)){
      filterChanged();
      $("eventFilters").open=true;
      warnTimeline("Use up to 16 comma-separated Windows event IDs, each from 0 to 65535.");
      $("filters").elements.event_id.focus();
      return;
    }
  }
  if(scopeId!==null) filters.file=String(scopeId);
  if(logScope) Object.assign(filters,logScope);
  if(filters.reference){
    const [record,sequence]=filters.reference.split(":").map(Number);
    if(!Number.isInteger(record) || !Number.isInteger(sequence) || record>=2**48 || sequence>=2**16){
      filterChanged();
      $("eventFilters").open=true;
      warnTimeline("Use a valid NTFS record and sequence number, such as 8:3.");
      $("reference").focus();
      return;
    }
  }
  if(filters.time_scope==="undated" && (filters.start || filters.end)){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline("Clear both UTC bounds to review undated records.");
    $("filters").elements.start.focus();
    return;
  }
  if(filters.start && filters.end && Date.parse(filters.start+"Z")>Date.parse(filters.end+"Z")){
    filterChanged();
    $("eventFilters").open=true;
    warnTimeline("Choose an end time at or after the start.");
    $("end").focus();
    return;
  }
  const dated=filters.start || filters.end || filters.time_scope==="dated";
  $("exportNote").textContent="";
  warnTimeline("");
  try {
    const result=await api("timeline",{...filters,offset});
    if(request!==timelineRequest) return;
    timelineDirty=false;
    showTimelineSelection(filters);
    timelineResult={...result,filters:{...filters,offset}};
    const {records,total,page_size:size}=result;
    activity.draw(filters,total,request);
    if(filters.uid || filters.pid) warnTimeline((filters.uid?uidNotice(filters.uid):"")+
      (filters.pid?"PID "+Number(filters.pid)+" can be reused. Compare the case, host, boot and process GUID. Sysmon 8 and 10 can match either source or target PID. PowerShell and WinRM logs identify event writers. Transcript markers, firewall lines and memory rows have separate sources.":""));
    if(filters.task_ids) warnTimeline(($("filterWarning").textContent+" "+taskIdsNotice).trim());
    if(filters.inode_owner) warnTimeline(($("filterWarning").textContent+" "+ownerHint).trim());
    const range=num(offset+1)+"–"+num(offset+records.length);
    $("matches").textContent=num(total)+" matching record"+(total===1?"":"s")+
      (total>size?" · Showing "+range:"")+
      (filters.time_scope==="undated"?" · Undated only":filters.time_scope==="dated"?" · Dated only":"");
    $("results").innerHTML=records.length?eventHTML(records,true,!!filters.host_label):
      '<p class="empty">No matching records. Try a different window or remove a filter.</p>';
    $("pager").hidden=total<=size;
    $("pageCount").textContent=range+" of "+num(total);
    $("prev").disabled=offset<=0;
    $("more").disabled=offset+size>=total;
    $("exports").hidden=!total;
    $("exportNote").textContent=(dated?"UTC filters exclude undated records. ":"")+
      (total?"Exports include all matches across pages.":"")+
      (total && !$("zoneFilter").hidden?" Exports may include sensitive URLs.":"")+
      (total && !$("linkHint").hidden?" Link details may include private paths and arguments.":"")+
      (filters.host_label?" Confirm host identity separately.":"")+
      (total?browserExportWarning(filters):"");
    const params=new URLSearchParams(filters);
    for(const fmt of ["csv","json"]) $(fmt).href="timeline."+fmt+"?"+params;
  } catch {
    if(request!==timelineRequest) return;
    timelineResult=null;
    hideTimelineSelection();
    $("matches").textContent="";
    warnTimeline(filters.source_id?"Check this case source and the selected filters. Return to coverage to review the input.":
      filters.zone_anchor?"Check the source record and filters, or clear the stream match.":
      filters.link_anchor?"Check the source record and filters, or clear the link match.":
      "Check the UTC range, event IDs, IP address and local case connection.");
  }
}
function clearFilters(){
  timelineDirty=false;
  $("eventFilters").open=false;
  activity.clear();
  $("filters").reset();
  syncArtifactHints();
  familyHint();
  $("reference").disabled=false;
  scopeId=null;
  clearLogScope();
  $("scope").hidden=true;
}
function clearLogScope(){
  if(logScope?.link_anchor){
    $("filters").elements.activity.disabled=false;
    for(const option of $("kind").options) option.disabled=false;
  }
  if(logScope?.source_id) $("kind").value="";
  logScope=null;
  $("backToInput").hidden=true;
  $("backToInput").onclick=null;
  $("zoneSource").hidden=true;
  $("zoneSource").onclick=null;
  $("historyCompare").hidden=true;
  $("kind").disabled=false;
  $("sourceScope").hidden=true;
  $("backToCoverage").hidden=false;
  $("removeLogScope").textContent="All logs ×";
}
function groupScopeTitle(filters){
  if(filters.link_anchor) return "Same "+linkGroupFields.get(filters.link_key)+" as case row "+filters.link_anchor;
  return "Same "+zoneGroupFields.get(filters.zone_key)+" as case row "+filters.zone_anchor;
}
function focusRecordGroup(anchor,key,context){
  const link=shortcutKind(anchor.kind);
  if(!(link?linkGroupFields:zoneGroupFields).has(key)) return;
  $("record").close();
  initTimeline();
  clearFilters();
  if(link){
    logScope={link_anchor:String(anchor.id),link_key:key,activity:"shortcut"};
    $("filters").elements.activity.value=logScope.activity;
    $("filters").elements.activity.disabled=true;
    for(const option of $("kind").options) option.disabled=!!option.value && !shortcutKind(option.value);
    $("sourceScopeProvider").textContent=({
      tracker:"Both tracker volume and file IDs match.",
      birth:"Both birth volume and file IDs match.",
      machine:"Tracker machine names match without regard to case. Names can recur.",
      serial:"Volume serials can repeat across devices.",
      share:"Server and share names match without regard to case. Paths on the share may differ."
    })[key]+" A match cannot identify the user.";
  }else{
    logScope={zone_anchor:String(anchor.id),zone_key:key,kind:"Zone.Identifier"};
    $("kind").value=logScope.kind;
    $("kind").disabled=true;
    $("sourceScopeProvider").textContent=key==="digest"?
      "Same stream metadata hash. Check file contents separately.":
      "Exact, case-sensitive match on this field only. Additional filters may exclude the source record.";
  }
  $("sourceScopeName").textContent=groupScopeTitle(logScope);
  $("zoneSource").hidden=false;
  $("zoneSource").onclick=()=>show(anchor,null,null,context);
  $("backToCoverage").hidden=true;
  $("removeLogScope").textContent="Clear match ×";
  $("sourceScope").hidden=false;
  $("zoneSource").setAttribute("aria-describedby","sourceScopeName");
  $("zoneSource").focus({preventScroll:true});
  timelinePage();
  window.scrollTo(0,0);
}
function selectHistoryChange(change){
  for(const button of $("historyCompare").querySelectorAll("button")){
    button.setAttribute("aria-pressed",String(button.dataset.compare===change));
  }
  if(change) logScope.history_change=change;
  else delete logScope.history_change;
}
$("historyCompare").onclick=event=>{
  const button=event.target.closest("button[data-compare]");
  if(!button || !logScope?.history_source || !$("filters").reportValidity()) return;
  selectHistoryChange(button.dataset.compare);
  timelinePage();
};
function focusHistory(data){
  $("record").close();
  initTimeline();
  clearFilters();
  logScope={history_source:String(data.source_id)};
  $("sourceScopeName").textContent=data.source;
  const source=info.sources.find(s=>s.id===Number(data.source_id));
  const current=source?.history;
  const accounts=source?.kind==="Linux lastlog2";
  const quarantine=source?.kind==="macOS quarantine";
  $("historyCompare").querySelector("p").textContent=quarantine?
    "Compare indexed fields at the same Launch Services row ID. IDs can be reused. Check the event UUID and clock separately.":accounts?
    "Compare exact account names within this database. Row IDs can change or be reused. A matching name cannot establish identity.":
    "Choose All records to include uncompared rows. Other filters compare parsed fields at the same visit or download ID.";
  $("sourceScopeProvider").textContent=historyView(current)+(quarantine?
    " · Launch Services events. Exports include sensitive hosts and event identifiers.":accounts?
    " · Lastlog2 entries. Exports include account names and remote hosts.":source?.kind==="macOS Safari history"?
    " · Safari visits. Exports include sensitive hosts.":
    " · Visits and downloads from this profile. Exports include sensitive URLs and titles.");
  const recovered=["wal","rollback"].includes(current?.state);
  $("historyCompare").hidden=!recovered || current.comparison?.state!=="complete";
  if(recovered && $("historyCompare").hidden){
    $("sourceScopeProvider").textContent+=" Comparison unavailable. Review warnings in Evidence coverage.";
  }
  selectHistoryChange("");
  $("backToCoverage").hidden=true;
  $("removeLogScope").textContent="All sources ×";
  $("sourceScope").hidden=false;
  timelinePage();
  $("removeLogScope").focus({preventScroll:true});
  window.scrollTo(0,0);
}
function focusTimelinePid(pid){
  initTimeline();
  clearFilters();
  $("filters").elements.pid.value=String(pid);
  $("eventFilters").open=true;
  timelinePage();
  $("filters").elements.pid.focus({preventScroll:true});
  $("filters").elements.pid.scrollIntoView({block:"center"});
}
function focusComputer(name){
  if(!validComputer(name)) return;
  initTimeline();
  clearFilters();
  $("kind").value="Windows events";
  $("computer").value=name;
  $("eventFilters").open=true;
  timelinePage();
  window.scrollTo(0,0);
}
$("families").addEventListener("click",event=>{
  const button=event.target.closest("button[data-memory-source]");
  if(!button) return;
  const source=info.sources.find(s=>s.id===Number(button.dataset.memorySource) && s.kind==="Memory observations");
  if(!source) return;
  initTimeline();
  clearFilters();
  logScope={memory_source:String(source.id),kind:source.kind};
  if(button.hasAttribute("data-unresolved")) $("filters").elements.memory_clock.value="unresolved";
  $("kind").value=source.kind;
  $("kind").disabled=true;
  $("sourceScopeName").textContent="Source "+source.id+" · "+source.path;
  $("sourceScopeProvider").textContent="Indexed CSV rows only. A shared PID does not establish identity.";
  $("sourceScope").hidden=false;
  $("backToCoverage").hidden=true;
  $("removeLogScope").textContent="All sources ×";
  timelinePage();
  $("match").focus({preventScroll:true});
  window.scrollTo(0,0);
});
function focusLog(source,record){
  initTimeline();
  clearFilters();
  logScope={log_source:String(source.id),provider:record.provider,kind:"Windows events"};
  $("sourceScopeName").textContent="Source "+source.id+" · "+source.path;
  $("sourceScopeProvider").textContent=record.provider;
  $("sourceScope").hidden=false;
  $("kind").value="Windows events";
  $("kind").disabled=true;
  $("filters").elements.event_id.value=String(record.event_id);
  $("family").closest("details").open=true;
  timelinePage();
  window.scrollTo(0,0);
}
$("removeLogScope").onclick=()=>{
  clearLogScope();
  timelinePage();
  $("match").focus({preventScroll:true});
};
const generalHint=$("familyHint").textContent;
function familyHint(){
  $("familyHint").textContent=({
    RDP:"Compare client attempts and connections with destination authentication (1149) and session logon, shell or reconnect (21, 22, 25). Check source IP and session ID.",
    Logon:"For 4624, compare target account, source and logon type. A type 3 network logon alone cannot prove an interactive desktop.",
    WinRM:"Compare the initiating client (6) with shell activity on the destination (91). Check the account SID, process ID and nearby logons.",
    Process:"Use Sysmon 1 or Security 4688 for starts. Check image, parent and user, then clear the family and search Details for the process GUID.",
    Clock:"Compare the previous and new UTC values in Security 4616 and Kernel-General 1. The timeline keeps the recorded event time. Routine synchronization can also change the clock.",
    Boot:"Check the provider and channel. Service restarts, shutdown requests and reports of an earlier interruption are distinct from operating system starts.",
    Host:"EventLog 6011 records a computer name change. The Computer filter matches the event header. Open the record to check the previous and new names.",
    Defender:"Compare detection 1116 with action 1117. Check restore 1009 and configuration 5007 separately. Verify any later execution with a process record.",
    PowerShell:"Events 4103 and 4104 identify a writer PID. Clear this family before comparing that number with transcript headers, memory and process creation.",
    Task:"Compare registration with task starts, action results and process creation. Event 129 records a process ID without an instance GUID.",
    Share:"A 5145 access check alone cannot establish a completed copy. Check the destination journal and compare file hashes."
  })[$("family").value]||generalHint;
}
$("family").onchange=familyHint;
function focusFile(f){
  initTimeline();
  clearFilters();
  scopeId=f.id;
  $("reference").disabled=true;
  const label=document.createElement("bdi");
  label.textContent=fileGroupPath(f)||f.name;
  $("scopeName").replaceChildren(label," · "+ident(f.entity));
  $("scope").hidden=false;
  timelinePage();
}
function openWindow(start,end){
  initTimeline();
  clearFilters();
  $("start").value=start;
  $("end").value=end;
  $("eventFilters").open=true;
  timelinePage();
  $("start").focus({preventScroll:true});
  $("start").scrollIntoView({block:"center"});
}
async function pivotFile(event){
  const [file]=await api("file",{id:event.id});
  if(!file) return;
  $("record").close();
  clearTimeout(delay);
  ++listRequest;
  $("search").value=file.name;
  files=[file];more=false;
  page("history");
  if(event.entity?.startsWith("registry:")){
    selected=file;
    mode="related";
    renderList();
    loadEvents();
  } else select(file);
}
$("timeline").onclick=()=>{
  initTimeline();
  if(!timelineResult && !timelineDirty) timelinePage();
};
$("filters").addEventListener("input",filterChanged);
$("filters").addEventListener("invalid",event=>{
  if($("eventFilters").contains(event.target)) $("eventFilters").open=true;
},true);
$("filters").onsubmit=async e=>{
  e.preventDefault();
  const panel=$("eventFilters"), focus=document.activeElement;
  const pending=timelinePage(), request=timelineRequest;
  await pending;
  if(timelineResult && request===timelineRequest && panel.open && focus===document.activeElement){
    panel.open=false;
    if(panel.contains(focus)){
      const summary=panel.querySelector("summary");
      summary.focus({preventScroll:true});
      summary.scrollIntoView({block:"nearest"});
    }
  }
};
$("applyDetails").onclick=()=>$("filters").requestSubmit();
$("resetFilters").onclick=()=>{clearFilters();timelinePage();};
$("removeScope").onclick=()=>{scopeId=null;$("reference").disabled=false;$("scope").hidden=true;timelinePage();};
$("viewWindow").onclick=()=>{
  if($("from").reportValidity() && $("to").reportValidity()) openWindow($("from").value,$("to").value);
};
function moveTimelinePage(step){
  if(!timelineResult) return;
  const offset=Math.max(0,timelineResult.offset+step*timelineResult.page_size);
  focusReviewPage($("matches"),timelinePage(offset));
}
$("prev").onclick=()=>moveTimelinePage(-1);
$("more").onclick=()=>moveTimelinePage(1);
$("results").onclick=e=>{
  const item=e.target.closest("button[data-record]");
  if(item && timelineResult) show(timelineResult.records[Number(item.dataset.record)]);
};
