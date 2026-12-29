"use strict";

// Use the existing case picker. Keep search values out of URLs and browser history.
function investigationPanel(cases){
  const root=$("investigation");
  const modes=[
    ["filename","File history · name","Exact filename"],["path","File history · path","Exact recorded path"],
    ["sha256","File history · SHA-256","File hash, 64 hex digits"],["account","Account","Account or SID"],
    ["ip","IP address","IPv4 or IPv6"],["domain","Host or domain","Recorded host or domain"],
    ["tcp","TCP endpoint","Address and port"],["task","Scheduled task","Full task name"],
    ["service","Service","Service name"],["registry","Registry","Registry key"],
    ["artifacts","Windows · artifact inventory","Name, path or recorded host (optional)"],
    ["unix-uid","Unix UID · accounts, logins and memory","Decimal UID, e.g. 501"],
    ["linux","Linux · journal, logins, Audit, services and cron","Exact unit, boot ID, journal file or sequence ID, user, UID 42, host or IP (optional)"],
    ["ext4","Linux · ext4 inode times","Exact path or filename (optional)"],
    ["inode-owner","Disk · ext4 and APFS ownership","Stored UID or GID, e.g. UID 42"],
    ["ext4-owner","Linux · ext4 ownership","Stored UID or GID, e.g. UID 42"],
    ["apfs-owner","macOS · APFS ownership","Stored UID or GID, e.g. UID 501"],
    ["apfs","macOS · APFS inode and directory times","Exact path or filename (optional)"],
    ["macos","macOS · FSEvents, Safari, privacy and system records","Exact user, UID 501, path, FSEvent ID, node ID, bundle ID, service, decision, host or label (optional)"],
    ["packages","Packages · Linux and macOS","Exact name, identifier or version (optional)"],
    ["releases","OS versions · Windows, Linux and macOS","Exact name, version, ID or build (optional)"],
    ["host-label","Recorded host label · logs and settings","Full host name, including any suffix"],
    ["timezones","Timezone declarations · Windows and Linux","Exact key or zone name (optional)"],
    ["hostnames","Configured names · Windows, Linux and macOS","Exact configured name, including case (optional)"],
    ["network","Network · connections and DNS","IP or process name (optional)"],
    ["network-profiles","Windows · network profiles","Exact profile name or GUID (optional)"],
    ["transfers","Transfers · client and usage","Client file or program name (optional)"],
    ["directory","Directory · all activity","Host, account, SID, group or DN (optional)"],
    ["directory-changes","Directory · changes","Host, account, SID, group or DN (optional)"],
    ["directory-auth","Directory · authentication","Host, account, SID or IP (optional)"],
    ["memory-process","Memory · processes","PID (optional)"],["memory-region","Memory · flagged regions","PID (optional)"],
    ["memory-banner","Memory · kernel banners","Exact kernel release (optional)"],
    ["memory-kernel","Memory · kernel modules","Exact module name (optional)"],
    ["memory-file","Memory · descriptors and File handles","PID or exact object name (optional)"],
    ["memory","Memory · all observations","PID (optional)"]
  ];
  root.innerHTML='<details><summary>Investigation · files, systems, memory and network</summary>'+
    '<p>Use the cases above, including the current case. Timeline filters below apply separately.</p>'+
    '<form autocomplete="off"><label>Review<select id="traceMode"></select></label>'+
    '<label><span id="traceLabel"></span><input type="search" id="traceValue" maxlength="4096" spellcheck="false"></label>'+
    '<details><summary>UTC range</summary><label>From (UTC)<input id="traceStart" type="datetime-local" step="1"></label>'+
    '<label>To (UTC)<input id="traceEnd" type="datetime-local" step="1"></label>'+
    '<p>Bounds include both whole seconds and exclude undated observations.</p></details>'+
    '<button id="traceRun" type="submit">Trace evidence</button>'+
    '<button type="button" id="traceStop" hidden>Cancel</button></form>'+
    '<p role="status" tabindex="-1" id="traceStatus"></p>'+
    '<div id="traceReport" hidden><div class="exports"><a id="traceCSV" download>Export CSV</a>'+
    '<a id="traceJSON" download>Export JSON</a></div>'+
    '<p id="traceLimits"></p><div id="traceCoverage"></div>'+
    '<details id="traceFlows" hidden><summary>Packet flows · transport payload bytes</summary>'+
    '<div tabindex="0" role="region" aria-label="Matched packet flows"></div></details>'+
    '<div id="tracePager"><button type="button" id="tracePrev">← Previous</button>'+
    '<span id="traceRange"></span><button type="button" id="traceNext">Next →</button></div>'+
    '<div id="traceRows"></div></div></details>';
  const mode=$("traceMode"), value=$("traceValue"), status=$("traceStatus"), stop=$("traceStop");
  const run=$("traceRun"), report=$("traceReport"), pageSize=25;
  let job=null, revision=0, result=null, offset=0;
  mode.replaceChildren(...modes.map(([id,label])=>new Option(label,id)));
  async function post(data){
    const response=await fetch("investigation",{method:"POST",headers:{"X-STRATA":"1","Content-Type":"application/json"},
      body:JSON.stringify(data)});
    const reply=await response.json();
    if(!response.ok) throw new Error(reply.error || "Investigation unavailable.");
    return reply;
  }
  function reset(){
    revision++;
    if(job) post({action:"clear",job}).catch(()=>{});
    result=job=null;
    report.hidden=stop.hidden=true;
    run.disabled=false;
    status.textContent="";
    $("traceRows").replaceChildren();
    $("traceCoverage").replaceChildren();
    $("traceFlows").open=false;
    $("traceFlows").querySelector("div").replaceChildren();
    for(const fmt of ["CSV","JSON"]) $("trace"+fmt).removeAttribute("href");
  }
  function change(){
    reset();
    value.value="";
    value.required=mode.value.endsWith("-owner") || !/^(memory|directory|network|transfers|artifacts|linux|macos|ext4|apfs|packages|releases|timezones|hostnames)/.test(mode.value);
    $("traceLabel").textContent=modes[mode.selectedIndex][2];
  }
  mode.onchange=change;
  $("traceStart").oninput=$("traceEnd").oninput=value.oninput=reset;
  change();
  const letter=i=>'<span class="mergeKey">'+String.fromCharCode(65+i)+'</span>';
  const literal=v=>'<bdi>'+esc(String(v))+'</bdi>';
  function coverage(c,i){
    const stages=result.stages.map(s=>'<span class="'+(c.stages[s]?"observed":"missing")+'">'+
      esc(s)+' · '+num(c.stages[s] || 0)+'</span>').join("");
    const countLabel=c.inode_count!=null?(c.direct===1?" inode clock":" inode clocks"):(c.direct===1?" match":" matches");
    return '<section><strong>'+letter(i)+' '+literal(c.title)+'</strong>'+
      (c.shadow?'<p>Shadow copy · '+reviewTime(c.shadow.created)+'<br>'+literal(c.shadow.id)+'</p>':"")+
      '<p>'+num(c.direct)+countLabel+
      (c.related?' · '+num(c.related)+' by file reference':'')+' · '+num(c.undated)+' undated</p>'+
      (c.uid_roles?'<ul class="uidRoles">'+Object.entries(c.uid_roles).map(([role,n])=>
        '<li>'+esc(role)+' <strong>'+num(n)+'</strong></li>').join("")+'</ul>'+
        (c.listed_names>1?'<p class="warning">'+num(c.listed_names)+' listed names for this UID. Check each source.</p>':""):"")+
      (c.inode_count!=null?'<p class="inodeTotals">'+num(c.inode_count)+(c.inode_count===1?" inode":" inodes")+" · "+
        num(c.path_count)+(c.path_count===1?" path":" paths")+' within matches</p>':"")+
      (stages?'<div class="traceStages">'+stages+'</div>':"")+
      (c.warnings || c.ambiguous?'<p class="warning">'+[
        c.warnings && num(c.warnings)+(c.warnings===1?' import issue':' import issues'),
        c.ambiguous && num(c.ambiguous)+(c.ambiguous===1?' unusable metadata row':' unusable metadata rows')
      ].filter(Boolean).join(" · ")+'. Check Evidence coverage.</p>':"")+
      '<details><summary>Hosts and inputs</summary><p>Hosts in matches · '+
      (Object.keys(c.hosts).map(literal).join(", ") || "Unrecorded")+'</p><p>'+
      Object.entries(c.inputs).map(([k,n])=>literal(k)+" × "+num(n)).join(" · ")+'</p></details></section>';
  }
  function flowTimes(f){
    if(f.first===null) return '<p class="flowUnknown">Undated · isolated packet</p>';
    const clock=(label,t)=>'<span>'+label+'</span><time>'+reviewTime(t)+'</time>';
    return f.packets===1?clock("Observed UTC",f.first):clock("First UTC",f.first)+clock("Last UTC",f.last);
  }
  function item(r){
    const d=r.details, fields=Object.keys(r.matches).map(k=>esc(k)).join(" · ");
    const task=["Linux memory task observed","macOS memory process observed"].includes(r.action);
    const process=r.action==="Memory process observed";
    const endpoints=d.SourceIp && d.DestinationIp?d.SourceIp+" → "+d.DestinationIp:null;
    const packet=r.kind==="Packet capture";
    const release=versionKind(r.kind);
    const info=r.action==="Kernel banner observed"?
      [d["XNU build"],d["Build target"],"File offset "+d["File offset"],d["Banner bytes"]+" bytes",
       d.Segment && "Segment "+d.Segment,d["Recorded address"] && d["Address role"]+" "+d["Recorded address"]]:
      r.action==="Kernel module observed"?
      [d.Platform,d["CSV method"],d.Offset && "Offset "+d.Offset,d["Module base"] && "Base "+d["Module base"],
       d["Code size"] && "Code size "+d["Code size"],d["Module size"] && "Size "+d["Module size"],
       d["Size (bytes)"] && d["Size (bytes)"]+" bytes"]:
      r.action==="Memory descriptor observed"?
      [d.Platform,"FD "+d.FD,"PID "+d.PID,d.TID && "TID "+d.TID,d["Task name"],d["Inode type"],
       d.Device && "Device "+d.Device,d.Inode && "Inode "+d.Inode,"Open time unknown"]:
      r.action==="Memory handle observed" && d["Object type"]==="File"?
      ["Windows",d.Process,"PID "+d.PID,d.Handle && "Handle "+d.Handle,"Open time unknown"]:
      r.action==="Memory network endpoint"?
      [d.Platform,d["CSV method"],d["Task name"] || d.Owner,d.PID && "PID "+d.PID,d.TID && "TID "+d.TID,
       d.NetNS && "NetNS "+d.NetNS,d.FD && "FD "+d.FD,d.State,"Direction unrecorded"]:
      task?[d["Task name"],d["CSV method"],d.UID && "UID "+d.UID,d.EUID && "EUID "+d.EUID,d.PPID && "PPID "+d.PPID,d["Creation time status"]]:
      process?[d["CSV method"],d.PID && "PID "+d.PID,d.PPID && "PPID "+d.PPID,
      d["Tree depth"]!=null && "Tree depth "+d["Tree depth"],d["Exit evidence"],d["Matching observations"],
      d["Tree parent image"] && "Parent · "+d["Tree parent image"]+" · row "+d["Tree parent case row"],d["Tree caution"]]:
      timezoneKind(r.kind)?timezoneLabels(d).slice(1):
      d["Name role"]?[d["Name role"],d["Control set"] || d.Setting,d["Registry view"],d["Hive comparison"]]:
      result.mode==="network-profiles" && r.kind==="Windows events"?
      [...profileEventLabels(d),d["Registry lead"],d["Label comparison"]]:
      r.kind==="Windows network profiles"?[...networkProfileLabels(d),d["Registry view"],d["Hive comparison"]]:
      release?versionLabels(r.kind,d):
      accountListing(r.kind)?accountLabels(d):
      r.kind==="Linux lastlog2"?lastlog2Labels(d):
      (r.kind==="Linux journal export" || r.kind==="Linux native journal")?
      [d.Transport,d["Time status"]==="Recorded UTC"?"Reception UTC":d["Time status"],d["Monotonic microseconds"] && "Monotonic "+d["Monotonic microseconds"]+" µs"]:
      r.kind==="macOS privacy settings"?privacyLabels(d):
      r.kind==="macOS quarantine"?[...quarantineLabels(d),"Main database only"]:
      r.kind==="macOS FSEvents"?[...fsEventLabels(d),d.Flags]:
      r.kind==="macOS Safari downloads"?safariDownloadLabels(d):
      r.kind==="macOS Safari history"?
      ["Visit "+d["Visit ID"],d.Scheme,d["Host status"],
       d["Load successful flag"]==="0" && "Load flagged unsuccessful",
       d["Synthesized flag"]==="1" && "Marked synthesized","Main database only"]:
      r.kind==="Linux dpkg history"?
      [d["Package state"] && "State "+d["Package state"],
       d["Installed version"] && (d["Package state"]?"Version ":"Installed ")+d["Installed version"],
       d["Available version"] && "Available "+d["Available version"]]:
      r.kind==="macOS install history"?
      [d["Display version"] && "Version "+d["Display version"],d["Installer label"],d["Time status"],
       r.matches["Package identifier"]]:
      r.kind==="Linux Audit authentication"?auditLabels(d,r.path):
      r.kind==="Linux ext4 metadata" || apfsInodeClock(r)?
      [d.Inode && "Inode "+d.Inode,d["Owner UID"] && "Owner UID "+d["Owner UID"],
       d["Group GID"] && "Group GID "+d["Group GID"],d["Time status"]]:
      result.mode==="unix-uid"?[...Object.entries(r.matches).map(([role,value])=>role+" "+value),
        d.User && d.User!==r.path && "User · "+d.User,d.Terminal,d["Remote host"]]:
      ["linux","macos","ext4","apfs"].includes(result.mode)?
      [d.Inode && "Inode "+d.Inode,d["Clock field"]==="date_added" && "Parent inode "+d["Parent inode"],
        d.User && d.User!==r.path && "User · "+d.User,d.Method,d.SourceIp && "From "+d.SourceIp,
        d.Terminal,d["Remote host"],d.Label,d.Schedule,d.Agent,d["Time status"],d["Database view"]] :
      [r.stages.join(" · "),fields,...(packet?packetLabels(d):[]),packet && d.Protocol+" flow "+d.Flow,packet && d.Direction,
        packet && d["Transport payload bytes"]+" payload bytes",endpoints && endpoints!==r.path && endpoints,
        d.ServiceName,d["Transfer state"],d["Decode warning"]];
    const event={"Case record":r.id,"Time (UTC)":r.time,"File grouping":r.reference,
      "Historical path":r.historical_path,"Path status":r.path_status,...r.matches,...d};
    return '<article><div class="traceTop">'+letter(r.case_index)+'<strong>'+esc(r.action)+'</strong>'+
      '<time>'+reviewTime(r.time)+'</time></div>'+
      '<p>'+esc(r.kind)+' · '+literal(release?"Version declaration":(d["Name role"] || timezoneKind(r.kind))?"Configuration only":
        r.kind==="Linux Audit authentication" && d["Audit node"]?"Verify reported node":r.host || "Source computer unrecorded")+'</p>'+
      '<div class="traceTarget">'+literal(result.mode==="memory-file" && r.action==="Memory handle observed"?
        d["Object name"] || "Object name unavailable":r.historical_path || r.path)+'</div>'+
      (info.some(Boolean)?'<p>'+info.filter(Boolean).map(literal).join(r.kind==="Windows network profiles"?"<br>":" · ")+'</p>':"")+
      (release || accountListing(r.kind) || d["Name role"]?'<p><bdi>'+esc(r.source).replaceAll("/","/<wbr>")+'</bdi></p>':"")+
      (r.kind==="Linux dpkg history"?'<p>'+[d["Recorded timestamp"],d["Time status"]].filter(Boolean).map(literal).join(" · ")+'</p>':"")+
      reviewSource({...r,observed:r.kind==="Linux lastlog2"?null:r.path,event})+'</article>';
  }
  function renderPage(n,focus=false){
    offset=n;
    const records=result.records, end=Math.min(records.length,n+pageSize);
    $("traceRows").innerHTML=records.slice(n,end).map(item).join("");
    $("tracePager").hidden=records.length<=pageSize;
    $("traceRange").textContent=num(n+1)+"–"+num(end)+" of "+num(records.length);
    $("tracePrev").disabled=!n;
    $("traceNext").disabled=end>=records.length;
    if(focus) $("tracePager").scrollIntoView({block:"center"});
  }
  $("tracePrev").onclick=()=>renderPage(offset-pageSize,true);
  $("traceNext").onclick=()=>renderPage(offset+pageSize,true);
  stop.onclick=()=>{reset();status.textContent="Review cancelled.";run.focus();};
  root.querySelector("form").onsubmit=async e=>{
    e.preventDefault();
    if(run.disabled || !cases.length) return;
    reset();
    if(mode.value==="unix-uid" && !validUnixUid(value.value)){
      status.textContent=uidError;
      value.focus();
      return;
    }
    if(mode.value.endsWith("-owner") && !validOwner(value.value)){
      status.textContent=ownerError;
      value.focus();
      return;
    }
    const current=revision;
    run.disabled=true;
    stop.hidden=false;
    status.textContent="Opening selected cases…";
    try{
      let state=await post({action:"start",mode:mode.value,value:value.value,start:$("traceStart").value,
        end:$("traceEnd").value,peers:cases.slice(1).map(c=>c.token)});
      if(current!==revision){post({action:"clear",job:state.job}).catch(()=>{});return;}
      job=state.job;
      while(state.status==="running"){
        status.textContent=state.phase+" · Case "+state.case+" of "+state.cases+" · "+num(state.candidates)+" rows checked";
        await new Promise(resolve=>setTimeout(resolve,350));
        if(current!==revision) return;
        state=await post({action:"status",job});
        if(current!==revision) return;
      }
      if(state.status!=="complete") throw new Error(state.error || "Review cancelled.");
      result=state.result;
      const count=result.records.length;
      status.textContent=count?num(count)+(count===1?" observation":" observations")+" · UTC first, undated last":
        "No matching observations. Check the spelling, case inputs and warnings.";
      const dates=result.start || result.end?"UTC · "+(result.start || "Earliest")+" to "+(result.end || "Latest")+". ":"";
      $("traceLimits").textContent=dates+result.limits+" Exports include all matched rows and may contain sensitive metadata.";
      $("traceCoverage").innerHTML=result.cases.map(coverage).join("");
      $("traceFlows").hidden=!result.flows.length;
      $("traceFlows").querySelector("div").innerHTML=result.flows.map(f=>'<article>'+
        letter(f.case_index)+' <strong>'+esc(f.protocol)+' · flow '+esc(f.flow)+'</strong> · '+num(f.packets)+
        (f.packets===1?' packet<p>':' packets<p>')+literal(f.source)+'</p>A · '+literal(f.a)+'<br>B · '+literal(f.b)+
        '<p>A → B · '+num(f.ab)+' bytes &nbsp; B → A · '+num(f.ba)+' bytes</p>'+
        flowTimes(f)+'</article>').join("");
      for(const fmt of ["CSV","JSON"]) $("trace"+fmt).href="investigation."+fmt.toLowerCase()+"?job="+encodeURIComponent(job);
      renderPage(0);
      report.hidden=false;
    }catch(error){
      if(current===revision) status.textContent=error.message;
    }finally{
      if(current===revision){
        run.disabled=false;
        stop.hidden=true;
      }
    }
  };
  return reset;
}
