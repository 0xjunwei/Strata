"use strict";
(() => {
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return;
  const tab=$("combined"), panel=$("combinedView");
  tab.hidden=false;
  panel.innerHTML=`
    <div class="heading">
      <h1>Combined timeline</h1>
      <div class="exports" id="combinedExports" hidden>
        <a download="STRATA-combined.csv" id="combinedCsv">Export CSV</a>
        <a download="STRATA-combined.json" id="combinedJson">Export JSON</a>
      </div>
    </div>
    <div id="combinedCases" role="list" aria-label="Included cases"></div>
    <details id="combinedControls" open>
      <summary>Cases and filters<span id="combinedSummary"></span></summary>
      <div class="mergePick">
        <label>Case to add<select id="combinedRecent"></select></label>
        <input id="combinedPath" hidden type="text" aria-label="Case path" placeholder="Path to a STRATA .sqlite case" spellcheck="false" autocomplete="off">
        <button id="combinedBrowse" type="button">Browse…</button>
        <button id="combinedAdd" type="button">Add case</button>
      </div>
      <p id="combinedPickMessage" role="status"></p>
      <div id="investigation"></div>
      <details id="diskComparison" hidden>
        <summary>Compare disk inputs</summary>
        <p>Compare disk hashes, selected ranges and volumes across cases. Timeline filters and notes stay separate.</p>
        <div class="diskActions">
          <button type="button" id="diskCompare">Compare saved hashes</button>
          <div class="exports" id="diskCompareExports" hidden>
            <a download id="diskCompareCSV">Export CSV</a><a download id="diskCompareJSON">Export JSON</a>
          </div>
        </div>
        <p id="diskCompareStatus" role="status" tabindex="-1"></p>
        <div id="diskPairs"></div>
      </details>
      <form id="combinedForm" autocomplete="off">
        <div class="mergeFields">
          <label>Scope<select name="scope"><option value="events">All records</option><option value="findings">Saved findings</option></select></label>
          <label>File, site or title<input type="search" name="q" spellcheck="false" placeholder="Search paths and names"></label>
          <label>Artifact<select name="kind"><option value="">All sources</option></select></label>
          <label>Activity<select name="activity"></select></label>
          <label>From (UTC)<input name="start" type="datetime-local" step="1"></label>
          <label>To (UTC)<input name="end" type="datetime-local" step="1"></label>
        </div>
        <details id="combinedMore">
          <summary>More filters<span id="combinedExtra"></span></summary>
          <div class="mergeFields">
            <label>Time coverage<select name="time_scope"></select></label>
            <label>Memory CSV clocks<select name="memory_clock"></select></label>
            <label>Event family<select name="family"></select></label>
            <label>Event IDs<input name="event_id" placeholder="4624, 4648, 1149" maxlength="110"></label>
            <label>EVTX record ID<input name="record_id" inputmode="numeric" pattern="[0-9]{1,20}" maxlength="20"></label>
            <label>Computer<input name="computer" spellcheck="false" placeholder="Exact recorded name"></label>
            <label>Host label<input name="host_label" spellcheck="false" autocapitalize="none" autocomplete="off" placeholder="Full name across sources" aria-describedby="combinedHostHint"></label>
            <label>Provider<input name="provider" spellcheck="false" placeholder="Exact provider"></label>
            <label>Process ID<input name="pid" maxlength="10" placeholder="3280 or 0xcd0" spellcheck="false"></label>
            <label>Unix UID<input name="uid" inputmode="numeric" placeholder="Decimal UID" spellcheck="false" aria-describedby="combinedUidScope"></label>
            <label>Account or SID<input name="principal" spellcheck="false" placeholder="Exact name or SID"></label>
            <label>IP address<input name="ip" spellcheck="false" placeholder="IPv4 or IPv6"></label>
            <label>Inode ownership<input name="inode_owner" placeholder="UID 42 or GID 20" spellcheck="false" autocapitalize="off"></label>
            <label class="sourceMatchChoice">Source SHA-256<select name="source_match" aria-describedby="sourceMatchHelp">
              <option value="">No comparison</option>
              <option value="mark">Mark shared hashes</option>
              <option value="clocks">Transcript clock differences</option>
              <option value="shared">Shared hashes only</option>
            </select></label>
            <label>Details contain<input name="detail" spellcheck="false" placeholder="Hash, URL or logon ID"></label>
            <label class="journalFileID">USN v3 file ID<input name="usn_file_id" title="32 hexadecimal digits in stored order" placeholder="32 hex digits in stored order" pattern="[0-9a-fA-F]{32}" spellcheck="false" autocomplete="off"></label>
          </div>
          <p id="sourceMatchHelp">Compare source hashes across cases after filtering, up to 250,000 records. Repeated rows are kept. For clock differences, compare up to 25,000 PowerShell transcript rows.</p>
          <p id="combinedHostHint">Host label includes event, transcript and Linux authentication headers plus machine-name settings. A shared name cannot identify a device.</p>
          <p id="combinedUidScope">Unix UID matches local account listings, PAM session users, lastlog slots and Linux or macOS process UIDs. Effective IDs are separate.</p>
          <p>Event fields, computer and provider search Windows logs. Record IDs can repeat across logs. USN v3 file IDs are local to a journal. Verify the source before linking matches.</p>
        </details>
        <div class="mergeRun">
          <button id="combinedRun" type="submit">Build timeline</button>
          <button id="combinedClear" type="button">Reset filters</button>
          <p id="combinedScopeNote"></p>
        </div>
      </form>
    </details>
    <div class="mergeBar">
      <span id="combinedStatus" tabindex="-1" role="status"></span>
      <button id="combinedReview" type="button" hidden>Preview masked page for MCP</button>
      <div id="combinedPager" hidden>
        <button id="combinedPrev" type="button">← Previous</button>
        <button id="combinedNext" type="button">Next →</button>
      </div>
    </div>
    <aside id="sourceMatchSummary" aria-label="Source hash comparison" hidden></aside>
    <p id="combinedNotice" hidden></p>
    <section id="combinedTimes" aria-label="UTC comparison" hidden></section>
    <div id="combinedRows"></div>`;
  const form=$("combinedForm"), recent=$("combinedRecent"), path=$("combinedPath");
  const status=$("combinedStatus"), controls=$("combinedControls"), pick=$("combinedPickMessage");
  const cases=[], titles=new Map(), limit=8;
  const comparison=timeComparisonPanel($("combinedTimes"),$("combinedRows"));
  let reviewed=null, revision=0, picking=false, loaded=false, discardPreview;
  for(const key of ["activity","family","time_scope","memory_clock"]){
    const options=$("filters").elements[key].options;
    form.elements[key].replaceChildren(...Array.from(options,o=>new Option(o.text,o.value)));
  }

  async function manager(action,args){
    const response=await fetch("../../api/"+action,{method:"POST",
      headers:{"Content-Type":"application/json","X-STRATA":"1"},body:JSON.stringify(args)});
    const data=await response.json();
    if(!response.ok) throw new Error(data.error || "Case unavailable.");
    return data;
  }
  function key(i){
    return '<span class="mergeKey">'+String.fromCharCode(65+i)+'</span>';
  }
  const resetInvestigation=investigationPanel(cases);
  const diskPanel=$("diskComparison"), diskRun=$("diskCompare"), diskStatus=$("diskCompareStatus");
  let diskRevision=0;
  function clearDisks(){
    diskRevision++;
    diskStatus.textContent="";
    $("diskPairs").replaceChildren();
    $("diskCompareExports").hidden=true;
    for(const id of ["diskCompareCSV","diskCompareJSON"]) $(id).removeAttribute("href");
    diskRun.disabled=false;
  }
  function diskInventory(entry){
    const v=entry.volume;
    const slot=v?.apfs_slot!=null?" · APFS slot "+esc(v.apfs_slot):"";
    const volume=v?esc(v.filesystem)+" volume "+esc(v.volume)+slot+" · "+esc(v.view)+" · Offset "+esc(v.offset)+" bytes"+
      " · "+esc(v.volume_bytes)+" bytes":"Volume details unavailable";
    const digest=(item,label)=>'<div><strong>'+esc(label)+'</strong> · '+esc(item.bytes)+
      ' bytes<code>SHA-256 '+esc(item.sha256)+'</code></div>';
    const disk=entry.disk?digest(entry.disk,"Disk · "+entry.disk.basis):"";
    const range=entry.range_hash?digest(entry.range_hash,entry.range_hash.basis):
      '<p>Range hash · '+esc(entry.range_status)+'</p>';
    const inputs=entry.inputs.map(p=>digest(p,"Input "+p.input_number+
      (p.peer_cases.length?" · Also in "+p.peer_cases.join(", "):""))).join("");
    return '<details><summary>Case '+esc(entry.case)+' · '+esc(entry.format || entry.status)+
      (inputs?' · '+num(entry.inputs.length)+(entry.inputs.length===1?' input':' inputs'):'')+
      '</summary><p>'+volume+'</p><p>'+esc(entry.status)+'</p>'+range+disk+inputs+'</details>';
  }
  diskRun.onclick=async()=>{
    if(picking || cases.length<2) return;
    clearDisks();
    const request=diskRevision, query=new URLSearchParams();
    for(const c of cases.slice(1)) query.append("peer",c.token);
    diskRun.disabled=true;
    diskStatus.textContent="Comparing saved inputs…";
    try{
      const response=await fetch("disk-comparison?"+query);
      const data=await response.json();
      if(request!==diskRevision) return;
      if(!response.ok) throw new Error(data.error || "Comparison unavailable.");
      diskStatus.textContent=data.cases.length+" cases · "+data.comparisons.length+
        (data.comparisons.length===1?" pair":" pairs")+" · Exports use case letters and omit paths.";
      $("diskPairs").innerHTML=data.comparisons.map(p=>
        '<article><strong>'+esc(p.left)+' and '+esc(p.right)+'</strong>'+
        '<div>Disk hash · '+esc(p.disk)+'<span>Physical inputs · '+esc(p.physical)+
        (!p.shared_inputs?"":" ("+num(p.shared_inputs)+" shared)")+'</span></div>'+
        '<div>Range hash · '+esc(p.range_hash)+'<span>'+esc(p.range_basis)+'</span></div>'+
        '<div>Volume · <strong>'+esc(p.selection)+'</strong><span>'+esc(p.selection_basis)+'</span></div></article>'
      ).join("")+'<p>'+esc(data.limits)+'</p>'+data.cases.map(diskInventory).join("");
      query.set("reviewed",data.fingerprint);
      for(const fmt of ["csv","json"]) $("diskCompare"+fmt.toUpperCase()).href="disk-comparison."+fmt+"?"+query;
      $("diskCompareExports").hidden=false;
    }catch(error){
      if(request!==diskRevision) return;
      diskStatus.textContent=error.message;
    }
    diskRun.disabled=false;
    if(document.activeElement===document.body && diskPanel.open && !panel.hidden) diskStatus.focus();
  };
  function selection(){
    $("combinedCases").innerHTML=cases.map((item,i)=>
      '<div role="listitem">'+key(i)+'<bdi title="'+esc(item.path || item.title)+'">'+esc(item.title)+'</bdi>'+
      (item.demo?'<span class="mergeDemo">Demo</span>':'')+
      (i?'<button type="button" data-remove="'+i+'" aria-label="Remove '+esc(item.title)+'">×</button>':'<span>Current</span>')+
      '</div>').join("");
    for(const o of recent.options) o.disabled=!!o.value && cases.some(c=>c.path===o.value);
    if(recent.selectedOptions[0]?.disabled) recent.selectedIndex=Array.from(recent.options).findIndex(o=>!o.disabled);
    path.hidden=!!recent.value;
    diskPanel.hidden=cases.length<2;
    if(picking || diskPanel.hidden) clearDisks();
    if(picking) diskRun.disabled=true;
    else if(!diskStatus.textContent) diskRun.disabled=false;
    const full=cases.length>=limit;
    for(const el of [recent,path,$("combinedAdd"),$("combinedBrowse")]) el.disabled=full || picking;
    $("combinedRun").disabled=cases.length<2 || picking;
    pick.textContent=full?"Eight cases selected. Remove a case to choose another.":
      cases.length<2?"Add one to seven cases. No records are copied or changed.":"";
  }
  function clear(message=""){
    ++revision;
    discardPreview?.();
    discardPreview=null;
    $("combinedReview").hidden=true;
    $("combinedReview").onclick=null;
    reviewed=null;
    $("combinedRun").disabled=cases.length<2 || picking;
    $("combinedExports").hidden=$("combinedPager").hidden=$("combinedNotice").hidden=true;
    $("combinedCsv").removeAttribute("href");
    $("combinedJson").removeAttribute("href");
    $("combinedRows").replaceChildren();
    comparison.restore();
    $("sourceMatchSummary").hidden=true;
    $("sourceMatchSummary").replaceChildren();
    $("combinedSummary").textContent="";
    status.textContent=message;
    const n=Array.from($("combinedMore").querySelectorAll("input,select")).filter(c=>c.value).length;
    $("combinedExtra").textContent=n?" · "+n+" applied":"";
    $("combinedScopeNote").textContent=(form.elements.scope.value==="findings"?
      "Includes local analyst notes in results and exports. ":"")+
      "UTC bounds exclude undated records. Use More filters to review undated records separately.";
  }
  tab.onclick=async()=>{
    page("combined");
    if(loaded) return;
    loaded=true;
    try{
      if(!info) info=await api("summary");
      cases.push({title:info.title,demo:info.demo});
      for(const kind of info.kinds) form.elements.kind.add(new Option(kind,kind));
      const items=await api("partners").catch(()=>[]);
      for(const item of items) titles.set(item.path,item.title);
      recent.replaceChildren(...items.map(item=>new Option(item.title+" · "+item.path,item.path)),
        new Option("Enter a case path…",""));
      selection();
      clear();
    }catch(error){
      loaded=false;
      cases.length=0;
      status.textContent=error.message;
    }
  };
  $("combinedCases").onclick=event=>{
    const item=event.target.closest("[data-remove]");
    if(!item || picking) return;
    resetInvestigation();
    clearDisks();
    cases.splice(Number(item.dataset.remove),1);
    controls.open=true;
    selection();
    clear();
    $("combinedAdd").focus();
  };
  recent.onchange=()=>{path.hidden=!!recent.value;pick.textContent="";};
  $("combinedBrowse").onclick=async()=>{
    try{
      const native=window.webkit?.messageHandlers?.pick;
      const value=native?await native.postMessage("case"):(await manager("pick",{mode:"case"})).path;
      if(value && !picking){
        recent.value="";
        path.hidden=false;
        path.value=value;
        path.focus();
        pick.textContent="";
      }
    }catch(error){
      recent.value="";
      path.hidden=false;
      pick.textContent=error.message;
    }
  };
  $("combinedAdd").onclick=async()=>{
    const value=recent.value || path.value.trim();
    if(!value){pick.textContent="Choose a case or enter its full path.";return;}
    if(picking || cases.length>=limit) return;
    if(cases.some(c=>c.path===value)){pick.textContent="Already included.";return;}
    picking=true;
    selection();
    clear();
    pick.textContent="Checking case…";
    let failure="";
    try{
      const {url}=await manager("peer",{path:value});
      const token=/^view\/([\w-]+)\/$/.exec(url)?.[1];
      if(!token) throw new Error("Could not register this case.");
      const title=titles.get(value) || value.split(/[\\/]/).pop();
      resetInvestigation();
      cases.push({token,title,path:value});
      path.value="";
    }catch(error){
      failure=error.message;
    }finally{
      picking=false;
      selection();
      if(failure) pick.textContent=failure;
      // Disabling Add releases focus. Respect a reviewer who moved on during the lookup.
      else if(document.activeElement===document.body && !panel.hidden) $("combinedRun").focus();
    }
  };
  path.onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();$("combinedAdd").click();}};
  form.oninput=form.onchange=()=>clear("Apply the current filters to review the timeline.");
  $("combinedClear").onclick=()=>{
    form.reset();
    $("combinedMore").open=false;
    clear();
  };
  form.addEventListener("invalid",e=>{
    if($("combinedMore").contains(e.target)) $("combinedMore").open=true;
  },true);

  function brief(value){
    // Truncate only the preview and never split a Unicode surrogate pair.
    if(typeof value==="string" && value.length>350){
      let end=0, count=0;
      for(const character of value){
        if(count++===350) return esc(value.slice(0,end)+"…");
        end+=character.length;
      }
    }
    return esc(value);
  }
  function eventLabel(r){
    if(r.kind==="Packet capture"){
      try{
        const fields=packetLabels(JSON.parse(r.details));
        return fields.length?'<span class="mergeContext">'+fields.map(esc).join(" · ")+'</span>':"";
      }catch{return "";}
    }
    if(r.kind==="USN Journal" && r.entity?.startsWith("usn3:"))
      return '<span class="mergeContext">'+esc(ident(r.entity))+'</span>';
    if(apfsInodeClock(r)){
      try{
        return '<span class="mergeContext">'+apfsOwnerContext(JSON.parse(r.details)).join(" · ")+'</span>';
      }catch{return "";}
    }
    if(accountListing(r.kind) || r.kind==="Linux authentication" || r.kind==="Linux lastlog"){
      const labels=uidContext(r);
      return labels.length?'<span class="mergeContext">'+labels.join(" · ")+'</span>':"";
    }
    if(r.kind==="RecentDocs"){
      try{
        const labels=recentDocsLabels(JSON.parse(r.details));
        return labels.length?'<span class="mergeContext">'+labels.join(" · ")+'</span>':"";
      }catch{return "";}
    }
    if(r.kind==="macOS FSEvents"){
      try{return '<span class="mergeContext">'+fsEventLabels(JSON.parse(r.details)).map(esc).join(" · ")+'</span>';}
      catch{return "";}
    }
    if(r.kind==="Linux lastlog2"){
      try{return '<span class="mergeContext">'+lastlog2Labels(JSON.parse(r.details)).map(esc).join(" · ")+'</span>';}
      catch{return "";}
    }
    if(["Linux ext4 metadata","Linux native journal","Linux journal export","Memory observations","Cloud transfers","Firewall records"].includes(r.kind)){
      try{
        const format=r.kind==="Linux ext4 metadata"?ext4ClockContext:
          (r.kind==="Linux journal export" || r.kind==="Linux native journal")?journalContext:r.kind==="Firewall records"?firewallContext:
          r.kind==="Cloud transfers"?transferClockContext:memoryClockContext;
        const data=JSON.parse(r.details);
        const clock=format(data);
        if(r.kind==="Linux ext4 metadata"){
          const line=labels=>'<span class="mergeContext">'+labels.join(" · ")+'</span>';
          return (clock.length?line(clock):"")+line(ext4OwnerContext(data));
        }
        if(r.kind==="Memory observations"){
          clock.push(...fileHandleContext(r,data),...uidContext(r,data));
          if(data.PID!=null && !pidInTaskLabel(r,data)) clock.unshift("PID "+esc(data.PID));
          if(data.Owner) clock.push("Owner "+esc(data.Owner));
          if(data.State) clock.push(esc(data.State));
        }
        return clock.length?'<span class="mergeContext">'+clock.join(" · ")+'</span>':"";
      }catch{return "";}
    }
    if(timezoneKind(r.kind)){
      return '<span class="mergeContext">'+timezoneLabels(JSON.parse(r.details)).map(esc).join(" · ")+'</span>';
    }
    if(r.kind==="macOS APFS metadata" && r.action==="APFS quarantine attribute"){
      try{return '<span class="mergeContext">'+attributeLabels(JSON.parse(r.details)).join(" · ")+'</span>';}
      catch{return "";}
    }
    if(r.kind==="macOS APFS metadata" && r.action==="APFS directory entry added"){
      try{return '<span class="mergeContext">'+apfsEntryContext(JSON.parse(r.details)).join(" · ")+'</span>';}
      catch{return "";}
    }
    const browser=browserKind(r.kind) || r.kind==="macOS Safari history" || r.kind==="macOS Safari downloads";
    if(browser || r.kind==="Windows Error Reporting" || r.kind==="macOS crash reports" || r.kind==="Prefetch" || r.action==="launchd schedule setting" || r.kind==="Linux cron" || r.kind==="Linux systemd timers" || r.kind==="Hosts file mappings" || r.kind==="macOS network interfaces" || r.kind==="macOS privacy settings" || versionKind(r.kind) || r.kind==="PowerShell transcripts" || r.kind==="SRUM network usage"){
      try{
        const context=versionKind(r.kind)?versionLabels(r.kind,JSON.parse(r.details)).map(esc):
          r.kind==="Windows Error Reporting"?werLabels(JSON.parse(r.details)).map(esc):
          r.kind==="macOS crash reports"?crashLabels(JSON.parse(r.details)).map(esc):
          r.action==="launchd schedule setting"?launchdLabels(JSON.parse(r.details)).map(esc):
          r.kind==="Linux cron"?cronLabels(JSON.parse(r.details)).map(esc):
          r.kind==="Linux systemd timers"?timerLabels(JSON.parse(r.details)).map(esc):
          r.kind==="Hosts file mappings"?mappingLabels(JSON.parse(r.details)).map(esc):
          r.kind==="macOS network interfaces"?interfaceLabels(JSON.parse(r.details)).map(esc):
          r.kind==="macOS privacy settings"?privacyLabels(JSON.parse(r.details)).map(esc):
          r.kind==="Prefetch"?prefetchLabels(JSON.parse(r.details)):
          browser?browserLabels(r.kind,JSON.parse(r.details)):
          r.kind==="SRUM network usage"?srumContext(r.details,r.action):transcriptContext(JSON.parse(r.details));
        return context.length?'<span class="mergeContext">'+context.join(" · ")+'</span>':"";
      }
      catch{return "";}
    }
    if(r.kind==="Linux Audit authentication"){
      try{return '<span class="mergeContext">'+auditLabels(JSON.parse(r.details),r.path).map(esc).join(" · ")+'</span>';}
      catch{return "";}
    }
    if(r.kind==="Windows network profiles" || r.kind==="Windows DHCP settings"){
      const labels=r.kind==="Windows DHCP settings"?dhcpLabels:networkProfileLabels;
      try{return '<span class="mergeContext">'+labels(JSON.parse(r.details)).map(esc).join("<br>")+'</span>';}
      catch{return "";}
    }
    if(r.kind!=="Windows events") return "";
    try{
      const fields=JSON.parse(r.details);
      return '<span class="mergeContext">'+[fields.Computer,"Event "+fields["Event ID"],
        "Record "+exactRecordId(fields,r.locator),...networkLabels(fields),...profileEventLabels(fields),...processRoleLabels(fields,r.path),
        ...serviceLabels(fields),...defenderLabels(fields),logonLabel(fields),...logonContext(fields),
        ...schedulerLabels(fields),...rdpLabels(fields,r.path)].filter(Boolean).map(brief).join(" · ")+'</span>';
    }catch{return "";}
  }
  function overlapSummary(match){
    const box=$("sourceMatchSummary");
    if(!match) return;
    if(match.clocks){
      const c=match.clocks;
      box.innerHTML='<strong>Transcript clock differences · '+num(c.differing_markers)+' of '+num(c.shared_markers)+
        ' shared markers</strong><span>'+num(match.checked)+' filtered rows · '+num(c.differing_rows)+' with differences · '+
        num(match.unavailable)+' without a usable hash · '+num(c.skipped_rows)+' with unverified marker fields</span>'+
        '<p>Both readings must pass the filters. Clear UTC bounds to include undated markers. '+
        'Same UTC with a different basis is included. A difference cannot establish the correct clock or host.</p>';
      box.hidden=false;
      return;
    }
    const count=match.shared_hashes;
    box.innerHTML='<strong>'+num(count)+(count===1?" shared source hash":" shared source hashes")+'</strong>'+
      '<span>'+num(match.checked)+' checked · '+num(match.shared_records)+' with a shared source hash · '+
      num(match.unavailable)+' without a usable hash</span>'+
      '<p>Matches cover all filtered pages. They cannot establish host identity or independent corroboration. '+
      'Check database sidecars, hive replay and clock settings separately.</p>';
    box.hidden=false;
  }
  function sourceLabel(row){
    if(!row.source_hash_status) return "";
    if(row.clock_peers){
      return row.clock_peers.map(peer=>{
        const letter=String.fromCharCode(65+peer.case_index);
        const label="Case "+letter+" · R"+peer.id+(peer.count>1?" (first of "+peer.count+")":"");
        const value=[peer.utc || "Undated",peer.status,peer.zone,peer.offset,peer.database].filter(Boolean);
        return '<span class="mergeClock"><strong>'+esc(peer.difference)+'</strong>'+esc(label)+
          '<span>'+value.map(esc).join(" · ")+'</span></span>';
      }).join("");
    }
    const peers=row.source_hash_peer_indexes;
    if(peers.length){
      const letters=peers.map(i=>String.fromCharCode(65+i)).join(", ");
      return '<span class="mergeShared">Source SHA-256 also in '+(peers.length===1?"case ":"cases ")+esc(letters)+'</span>';
    }
    return '<span class="mergeContext">'+(row.source_hash_status==="Unavailable"?
      "Source SHA-256 unavailable":"No other case matches this source SHA-256")+'</span>';
  }
  function rows(data){
    let day="", html="";
    data.records.forEach((r,i)=>{
      const date=r.time?r.time.slice(0,10):"Undated";
      if(day!==date){
        day=date;
        html+='<h2>'+esc(day)+(r.time?" · UTC":" observations")+'</h2>';
      }
      html+='<details data-result="'+i+'"><summary>'+eventTime(r.time)+
        '<span class="mergeCase">'+key(r.case_index)+'<bdi>'+brief(r.case_title)+'</bdi></span>'+
        '<span class="mergeAction"><strong>'+esc(r.action)+'</strong><bdi>'+brief(r.historical_path || r.path)+'</bdi>'+
        (data.filters.host_label?'<span class="mergeContext">'+hostLabelCaption(r)+'</span>':"")+
        eventLabel(r)+sourceLabel(r)+(r.note?'<span class="mergeComment">Note · '+brief(r.note)+'</span>':'')+'</span>'+
        '<span class="mergeCitation">'+esc(r.kind)+'<small>R'+esc(r.id)+'</small></span></summary></details>';
    });
    $("combinedRows").innerHTML=html;
  }
  function expand(element,r){
    // The same record must carry the same clock interpretation, field roles
    // and hash scope when opened here or in its own case.
    let data;
    try{
      data=parseEvidenceJSON(r.details);
    }catch{
      data={"Parser details":r.details};
    }
    if(!data || typeof data!=="object" || Array.isArray(data)) data={"Parser details":r.details};
    if(r.kind==="Windows events" && "Record ID" in data) data["Record ID"]=exactRecordId(data,r.locator);
    const body=document.createElement("div");
    body.className="mergeEvidence";
    evidenceDetails(body,r,data,r.case_title);
    const open=document.createElement("button");
    open.type="button";
    open.dataset.open=element.dataset.result;
    open.textContent="Open record in case "+String.fromCharCode(65+r.case_index);
    const actions=document.createElement("div");
    actions.className="mergeActions";
    actions.append(open,comparison.control(r,reviewed.clocks[element.dataset.result]));
    body.prepend(actions);
    element.append(body);
  }
  $("combinedRows").addEventListener("toggle",event=>{
    const item=event.target;
    if(!reviewed || !item.open || !item.matches("details[data-result]") || item.children.length>1) return;
    expand(item,reviewed.records[Number(item.dataset.result)]);
  },true);
  $("combinedRows").onclick=async e=>{
    const button=e.target.closest("[data-open]");
    if(!button || !reviewed) return;
    const r=reviewed.records[Number(button.dataset.open)];
    if(!Number.isSafeInteger(r.id) || r.id<1) return;
    if(r.case_index){
      location.assign("../../view/"+cases[r.case_index].token+"/#record="+r.id);
      return;
    }
    try{
      const row=await api("record",{id:r.id});
      if(button.isConnected && !panel.hidden) show(row);
    }catch(error){status.textContent=error.message;}
  };

  function describe(){
    const labels=[];
    for(const el of form.elements){
      if(!el.name || !el.value) continue;
      const name=el.labels[0].firstChild.textContent;
      const value=el.options?el.selectedOptions[0].text:el.value;
      labels.push(el.name==="scope"?value:name+" · "+value);
    }
    return labels.join("   /   ");
  }
  function revealStatus(){
    if(!panel.hidden && document.activeElement===status) status.scrollIntoView({block:"center"});
  }
  async function build(offset=0){
    if(cases.length<2 || picking) return;
    if(form.elements.inode_owner.value && !validOwner(form.elements.inode_owner.value)){
      clear(ownerError);
      controls.open=true;
      $("combinedMore").open=true;
      form.elements.inode_owner.focus();
      return;
    }
    if(form.elements.host_label.value && !validHostLabel(form.elements.host_label.value)){
      clear("Enter a complete ASCII host name with a letter. Omit placeholders, IP addresses and spaces.");
      controls.open=true;
      $("combinedMore").open=true;
      form.elements.host_label.focus();
      return;
    }
    if(form.elements.uid.value && !validUnixUid(form.elements.uid.value)){
      clear(uidError);
      controls.open=true;
      $("combinedMore").open=true;
      form.elements.uid.focus();
      return;
    }
    if(form.elements.time_scope.value==="undated" && (form.elements.start.value || form.elements.end.value)){
      clear("Clear both UTC bounds to review undated records.");
      controls.open=true;
      $("combinedMore").open=true;
      status.focus({preventScroll:true});
      revealStatus();
      return;
    }
    const prior=reviewed;
    const priorTimes=comparison.selected();
    clear("Reading selected cases…");
    status.focus({preventScroll:true});
    revealStatus();
    const request=revision;
    $("combinedRun").disabled=true;
    const params=new URLSearchParams();
    for(const c of cases.slice(1)) params.append("peer",c.token);
    for(const [name,value] of new FormData(form)) if(value) params.set(name,value);
    const query=new URLSearchParams(params);
    query.set("offset",offset);
    if(prior) query.set("reviewed",prior.fingerprint);
    try{
      const response=await fetch("combined?"+query);
      const data=await response.json();
      if(request!==revision) return;
      if(!response.ok) throw new Error(data.error || "Check the selected cases and filters.");
      if(prior && prior.fingerprint!==data.fingerprint) throw new Error("Selection changed. Build the timeline again.");
      data.cases.forEach((entry,i)=>Object.assign(cases[i],entry));
      selection();
      reviewed=data;
      const count=data.records.length;
      overlapSummary(data.source_match);
      if(!count){
        status.textContent=data.source_match?.clocks?
          "No differing interpretations of shared transcript markers in this selection.":data.source_match?.mode==="shared"?
          "No shared source hashes in the filtered selection.":data.scope==="findings"?
          "No findings match. Save records in each case or broaden the filters.":"No records match. Try a wider period or fewer filters.";
        controls.open=true;
        return;
      }
      rows(data);
      if(prior) comparison.restore(priorTimes);
      $("combinedReview").hidden=false;
      $("combinedReview").onclick=()=>{
        if(reviewed!==data) return;
        const filters=Object.fromEntries(query);
        delete filters.peer;
        filters.reviewed=data.fingerprint;
        const args={filters,peers:cases.slice(1).map(c=>c.token),rows:data.records.map(r=>[r.case_index,r.id])};
        const open=index=>{
          if(reviewed!==data) return;
          const row=$("combinedRows").querySelector('[data-result="'+index+'"]');
          page("combined");
          row.open=true;
          row.querySelector("summary").focus({preventScroll:true});
          row.scrollIntoView({block:"start"});
        };
        const discard=reviewSelection("combined",null,{args,open});
        if(discard) discardPreview=discard;
        else status.textContent="Wait for the current AI review request to finish.";
      };
      $("combinedSummary").textContent=describe();
      // Keep a filter visible if the reviewer moved there during the request.
      if(!controls.contains(document.activeElement)) controls.open=false;
      status.textContent="Records "+num(offset+1)+"–"+num(offset+count)+" · "+cases.length+" cases";
      $("combinedNotice").textContent=(data.filters.host_label?"Names can be reused. Confirm host identity separately. ":"")+
        (data.filters.uid?uidNotice(data.filters.uid):"")+(data.filters.pid?"A PID can recur on one or more hosts. Check which field matched. ":"")+"Expand two records to compare times. Check converted clocks and time bases. Ties follow case order. "+
        "Overlapping evidence can repeat. Exports include all matching "+(data.scope==="findings"?"findings and notes.":"records and their parser details.")+
        browserExportWarning(data.filters)+(data.filters.inode_owner?" "+ownerHint:"");
      $("combinedNotice").hidden=false;
      $("combinedPager").hidden=!offset && !data.more;
      $("combinedPrev").disabled=!offset;
      $("combinedNext").disabled=!data.more;
      params.set("reviewed",data.fingerprint);
      $("combinedCsv").href="combined.csv?"+params;
      $("combinedJson").href="combined.json?"+params;
      $("combinedExports").hidden=false;
    }catch(error){
      if(request!==revision) return;
      clear(error.message);
      controls.open=true;
      revealStatus();
    }finally{
      if(request===revision){
        $("combinedRun").disabled=false;
        revealStatus();
      }
    }
  }
  form.onsubmit=e=>{e.preventDefault();build();};
  $("combinedPrev").onclick=()=>{if(reviewed) build(Math.max(0,reviewed.offset-reviewed.page_size));};
  $("combinedNext").onclick=()=>{if(reviewed?.more) build(reviewed.offset+reviewed.page_size);};
})();
