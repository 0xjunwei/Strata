"use strict";

(() => {
  const root=$("sessionView");
  const states={all:"All groups",ended:"Start and end",no_end:"No end record",no_start:"No start record",review:"Needs review"};
  root.innerHTML=
    '<div class="heading"><h1>Logon sessions</h1><div class="exports" id="sessionExports" hidden>'+
      '<a id="sessionCSV" download>Export CSV</a><a id="sessionJSON" download>Export JSON</a></div></div>'+
    '<div id="sessionOverview">'+
      '<form id="sessionForm" autocomplete="off">'+
        '<label>Search evidence<input id="sessionQuery" type="search" placeholder="Account, SID, IP, computer, logon ID or image…" spellcheck="false" autocapitalize="none"></label>'+
        '<label>Computer<input id="sessionComputer" type="search" placeholder="Exact recorded name" spellcheck="false" autocapitalize="none"></label>'+
        '<label>Logon type<input id="sessionType" type="text" inputmode="numeric" placeholder="e.g. 3 or 10"></label>'+
        '<button type="reset" id="sessionReset">Reset</button></form>'+
      '<div id="sessionScopes" role="group" aria-label="Groups to show and export">'+
        Object.entries(states).map(([key,label])=>'<button data-session-scope="'+key+'">'+label+' <span></span></button>').join("")+
      '</div></div>'+
    '<div id="sessionAnchor" hidden><strong>Groups containing the selected event</strong>'+
      '<button id="sessionSelected">View selected record ›</button><button id="sessionClearAnchor">Clear selection</button></div>'+
    '<button id="sessionBack" hidden>‹ Back to results</button><div id="sessionInfo" hidden></div>'+
    '<p id="sessionHint"></p><div id="sessionNotices" hidden></div><p id="sessionError" role="alert"></p>'+
    '<div class="sessionSummary" role="status"><strong id="sessionStatus" tabindex="-1"></strong><span id="sessionExportHint"></span></div>'+
    '<div id="sessionRows"></div><div class="pager" id="sessionPager" hidden>'+
      '<button id="sessionPrev">Previous</button><span id="sessionRange"></span><button id="sessionNext">Next</button></div>'+
    '<p id="sessionCoverage"></p><p id="sessionLimit"></p>';

  const q=$("sessionQuery"), host=$("sessionComputer"), type=$("sessionType"), form=$("sessionForm");
  const tabs=$("sessionScopes").querySelectorAll("button"), rows=$("sessionRows"), info=$("sessionInfo");
  const notice=$("sessionNotices"), error=$("sessionError"), status=$("sessionStatus");
  const pager=$("sessionPager"), downloads=$("sessionExports");
  let scope="all", anchor=null, group=null, saved=null, response=null, timer, pending, lookup;

  function available(value){return value!=null && value!=="";}
  function value(text,missing="Unavailable"){
    return available(text)?'<bdi>'+esc(text)+'</bdi>':'<span class="sessionMissing">'+missing+'</span>';
  }
  function count(n,singular,plural=singular+"s"){
    return num(n)+" "+(n===1?singular:plural);
  }
  function timestamp(utc){
    if(!utc) return '<span class="sessionMissing">Unknown</span>';
    const [date,clock]=utc.replace(/Z$/,"").split("T");
    return '<time datetime="'+esc(utc)+'">'+esc(date)+' <span>'+esc(clock)+'</span></time>';
  }
  function logonType(code){
    if(!available(code)) return '<span class="sessionMissing">Type unavailable</span>';
    const name=logonTypes.get(String(code));
    return 'Type '+esc(code)+(name?' · '+esc(name):"");
  }
  function state(item){
    const key=Object.hasOwn(states,item.state) && item.state!=="all"?item.state:"review";
    return '<strong class="sessionState" data-state="'+key+'">'+states[key]+'</strong>';
  }
  function period(item){
    return '<span class="sessionPeriod"><small>Observed · UTC</small>'+
      '<span><span>First</span>'+timestamp(item.first)+'</span>'+
      '<span><span>Last</span>'+timestamp(item.last)+'</span></span>';
  }
  function overview(item,index){
    return '<button class="sessionGrid sessionGroup" data-session-group="'+index+'">'+
      '<span class="sessionIdentity"><strong>'+value(item.account,"Account unavailable")+'</strong>'+
        value(item.computer,"Computer unavailable")+'<span>Logon ID <code>'+esc(item.luid)+'</code></span></span>'+
      '<span class="sessionAccess">'+logonType(item.logon_type)+'<span>'+value(item.address,"Address unavailable")+'</span></span>'+
      period(item)+'<span class="sessionEvidence">'+state(item)+'<span>'+count(item.observations,"observation")+'</span>'+
        '<span class="sessionOpen">View evidence ›</span></span></button>';
  }
  function attribute(label,text){
    return available(text)?'<div><span>'+label+'</span> '+value(text)+'</div>':"";
  }
  function summary(item){
    const startup=item.boot_id!=null?'<button id="sessionBoot">Check earlier startup ›</button>':
      '<span class="sessionMissing">Earlier startup unknown</span>';
    const activity=[count(item.processes,"process event"),count(item.privileges,"privilege event"),
      count(item.reconnects,"reconnect"),count(item.disconnects,"disconnect")];
    info.innerHTML='<div class="sessionTitle"><h2>'+value(item.account,"Account unavailable")+'</h2>'+state(item)+'</div>'+
      '<div class="sessionFacts"><div><strong>'+value(item.computer,"Computer unavailable")+'</strong>'+
        '<div>Logon ID <code>'+esc(item.luid)+'</code></div>'+attribute("SID",item.sid)+startup+'</div>'+
        '<div>'+logonType(item.logon_type)+attribute("Address",item.address)+'<div>'+activity.join(" · ")+'</div></div>'+
        '<div class="sessionBounds"><div>4624 logon · UTC '+timestamp(item.start)+'</div><div>4634 end · UTC '+timestamp(item.end)+'</div>'+
          '<div>'+count(item.starts,"start record")+' · '+count(item.ends,"end record")+'</div></div></div>'+
        (item.problems.length?'<ul>'+item.problems.map(problem=>'<li>'+esc(problem)+'</li>').join("")+'</ul>':"");
    if(item.boot_id!=null) $("sessionBoot").onclick=()=>window.focusBoot(item.boot_id);
    info.hidden=false;
  }
  function source(row,index){
    const extra=[["Case row",row.id],["Computer",row.computer],["Record locator",row.locator],
      ["Recorded logon ID",row.recorded_luid],
      ["AccountName",row.account_name],["AccountDomain",row.account_domain],
      ["Recorded SystemTime",row.system_time_raw],["Creation FILETIME",row.creation_filetime],
      ["Event creation status",row.creation_status],["Recorded Sysmon UtcTime",row.event_time_raw],
      ["Sysmon clock status",row.event_time_status]].filter(([,v])=>available(v));
    const file=row.source.split(/[\\/]/).pop();
    return '<div class="sessionSource"><button data-session-record="'+index+'">Record '+esc(row.record_id)+' ›</button>'+
      '<details><summary>Source '+esc(row.source_id)+' · <bdi>'+esc(file)+'</bdi></summary>'+
      '<bdi>'+esc(row.source)+'</bdi><strong>Channel</strong>'+value(row.channel)+
      extra.map(([label,v])=>'<strong>'+label+'</strong><code>'+esc(v)+'</code>').join("")+
      '<strong>SHA-256</strong><code>'+esc(row.sha256||"Unavailable")+'</code></details></div>';
  }
  function observation(row,index){
    return '<div class="sessionGrid sessionEvent"><div class="sessionLogged"><small>Logged · UTC</small>'+timestamp(row.time)+'</div>'+
      '<div class="sessionAction"><strong>'+esc(row.action)+'</strong><span>'+esc(row.provider)+' · '+esc(row.event_id)+'</span>'+
        '<div>'+value(row.role,"Role unavailable")+'</div><div>'+esc(row.field)+' <code>'+esc(row.luid)+'</code></div></div>'+
      '<div class="sessionFields"><strong>'+value(row.account,"Account unavailable")+'</strong>'+
        (row.account_warning?'<div class="sessionCaution">'+esc(row.account_warning)+'</div>'+
          attribute("AccountName",row.account_name)+attribute("AccountDomain",row.account_domain):"")+
        attribute("Omitted logon fields",row.omitted_logon_fields)+
        attribute("Computer",row.computer)+attribute("SID",row.sid)+
        (available(row.logon_type)?'<div>'+logonType(row.logon_type)+'</div>':"")+
        attribute("Address",row.address)+attribute("Station",row.station)+attribute("Authentication",row.auth)+
        attribute("Image",row.image)+attribute("PID",row.process_id)+
        (row.event_id===4672 && !available(row.privileges)?'<div>Privilege list unavailable</div>':attribute("Privileges assigned",row.privileges))+
        '</div>'+source(row,index)+'</div>';
  }
  function render(data,args){
    const {total,limit,offset,counts,coverage}=data, detail=group!=null;
    if(detail) summary(data.group);
    else if(anchor==null){
      for(const tab of tabs){
        const key=tab.dataset.sessionScope;
        tab.querySelector("span").textContent=num(key==="all"?Object.values(counts).reduce((n,x)=>n+x,0):counts[key]);
      }
    }
    notice.innerHTML=data.notices.map(message=>'<p>'+esc(message)+'</p>').join("");
    notice.hidden=!data.notices.length;
    status.textContent=count(total,detail?"observation":"group");
    $("sessionExportHint").textContent=detail?"Exports include every observation in this group.":"Exports include all matching groups. Open a group for record citations.";
    $("sessionLimit").textContent=data.limitation;
    if(coverage) $("sessionCoverage").textContent=(coverage.limited?"Partial case coverage":"Case coverage")+" · "+
      count(coverage.events,"event")+" considered · "+count(coverage.observations,"observation")+" · "+
      num(coverage.omitted)+" omitted · "+num(coverage.unplaced)+" unplaced";
    const labels=detail?["Logged · UTC","Event and logon ID","Recorded details","Record and log"]:
      ["Account and computer","Type and address","Observed · UTC","Evidence"];
    const head='<div aria-hidden="true" class="sessionGrid sessionHead '+(detail?"sessionDetailsHead":"")+'">'+
      labels.map(label=>'<span>'+label+'</span>').join("")+'</div>';
    rows.innerHTML=total?head+data.records.map(detail?observation:overview).join(""):
      '<p class="sessionEmpty">'+(detail?"No observations available.":anchor!=null?
        "No group contains this event. Review its logon fields and the coverage notes.":"No matching logon groups. Check your filters and the available logs.")+'</p>';
    pager.hidden=total<=limit;
    $("sessionRange").textContent=num(offset+1)+"–"+num(Math.min(offset+limit,total))+" of "+num(total);
    $("sessionPrev").disabled=offset===0;
    $("sessionNext").disabled=offset+limit>=total;
    for(const format of ["csv","json"]){
      const link=$("session"+format.toUpperCase());
      link.href="sessions."+format+"?"+new URLSearchParams(args);
      link.download=(detail?"session-observations":"logon-sessions")+"."+format;
    }
    downloads.hidden=false;
  }

  function invalidate(){
    clearTimeout(timer);
    pending?.abort();
    lookup?.abort();
    response=null;
    notice.hidden=pager.hidden=downloads.hidden=info.hidden=true;
    $("sessionOverview").hidden=anchor!=null || group!=null;
    $("sessionAnchor").hidden=anchor==null || group!=null;
    $("sessionBack").hidden=group==null;
    for(const tab of tabs){
      tab.setAttribute("aria-pressed",String(tab.dataset.sessionScope===scope));
      tab.querySelector("span").textContent="";
    }
    $("sessionHint").textContent=group!=null?
      "Check the account role and logon ID field on each record. A disconnect or logoff request alone cannot establish when a session ended.":
      "First and last show the earliest and latest observations. A missing start or end record leaves the session duration uncertain.";
    status.textContent="Reading logon evidence…";
    error.textContent=$("sessionExportHint").textContent=$("sessionCoverage").textContent=$("sessionLimit").textContent="";
    info.replaceChildren();
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
  }
  function selection(){
    if(group!=null) return {group};
    if(anchor!=null) return {anchor};
    const args={scope};
    if(q.value){
      if(Array.from(q.value).length>255 || /[\p{C}\p{Zl}\p{Zp}]/u.test(q.value) || !q.value.trim()){
        error.textContent="Use up to 255 printable characters in the search field.";
        return;
      }
      args.q=q.value;
    }
    if(host.value){
      if(!validComputer(host.value)){
        error.textContent="Enter an exact computer name without spaces, up to 255 characters.";
        return;
      }
      args.computer=host.value;
    }
    if(type.value){
      if(!/^[0-9]{1,3}$/.test(type.value)){
        error.textContent="Enter a logon type of one to three digits.";
        return;
      }
      args.logon_type=type.value;
    }
    return args;
  }
  async function load(offset=0,restore=null){
    invalidate();
    const request=pending=new AbortController();
    try{
      const args=selection();
      if(!args){status.textContent="";return;}
      const result=await fetch("sessions?"+new URLSearchParams({...args,offset}),{signal:request.signal});
      if(!result.ok) throw Error("Session query failed");
      const data=await result.json();
      if(request.signal.aborted) return;
      render(data,args);
      response=data;
      if(restore && !root.hidden){
        rows.querySelector('[data-session-group="'+restore.index+'"]')?.focus({preventScroll:true});
        window.scrollTo(0,restore.y);
      }
    }catch{
      if(request.signal.aborted) return;
      status.textContent="Logon evidence unavailable";
      error.textContent="Check the selected record, filters and local case connection.";
    }finally{
      if(!request.signal.aborted) rows.removeAttribute("aria-busy");
    }
  }
  async function inspect(id){
    lookup?.abort();
    const request=lookup=new AbortController();
    error.textContent="";
    try{
      const result=await fetch("record?"+new URLSearchParams({id}),{signal:request.signal});
      if(!result.ok) throw Error("Record unavailable");
      const record=await result.json();
      if(!request.signal.aborted && !root.hidden) show(record);
    }catch{
      if(!request.signal.aborted) error.textContent="Could not open the source record. Check the case connection.";
    }
  }
  rows.onclick=event=>{
    const button=event.target.closest("button");
    if(!button || !response) return;
    const {sessionGroup,sessionRecord}=button.dataset;
    if(sessionGroup!=null){
      saved={index:sessionGroup,offset:response.offset,y:window.scrollY};
      group=response.records[sessionGroup].id;
      load();
      window.scrollTo(0,0);
      $("sessionBack").focus({preventScroll:true});
    }else if(sessionRecord!=null) inspect(response.records[sessionRecord].id);
  };
  function move(step){
    if(!response) return;
    focusReviewPage(status,load(response.offset+step*response.limit));
  }
  function reset(id=null){
    anchor=id;
    group=saved=null;
    scope="all";
    q.value=host.value=type.value="";
    load();
  }
  $("sessionBack").onclick=()=>{group=null;load(saved.offset,saved);};
  $("sessionSelected").onclick=()=>inspect(anchor);
  $("sessionClearAnchor").onclick=()=>{reset();q.focus();};
  $("sessionPrev").onclick=()=>move(-1);
  $("sessionNext").onclick=()=>move(1);
  for(const tab of tabs) tab.onclick=()=>{scope=tab.dataset.sessionScope;load();};
  form.onsubmit=event=>{event.preventDefault();load();};
  form.onreset=event=>{event.preventDefault();reset();};
  form.oninput=()=>{invalidate();timer=setTimeout(()=>load(),300);};
  $("sessions").onclick=()=>{page("sessions");if(!response) load();};
  window.focusSession=id=>{page("sessions");reset(id);};
})();
