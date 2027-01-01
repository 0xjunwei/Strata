"use strict";

(() => {
  const root=$("bootView");
  const scopes={
    all:["All events","Several records can describe one startup. Compare logged UTC with the time reported by Windows."],
    start:["OS starts","Two providers can record the same startup. Compare the times and computer names before counting starts."],
    stop:["Shutdowns","These events record Windows beginning shutdown. Completion needs separate evidence."],
    request:["Requests","A shutdown or restart request can be cancelled. Look for a later shutdown or startup record."],
    unexpected:["Unexpected","These events report an earlier unclean shutdown. The logged time can be much later than the interruption."],
    service:["Log service","The Event Log service can restart while Windows keeps running. Check for a separate OS startup record."]
  };
  root.innerHTML=
    '<div class="heading"><h1>Boot activity</h1><div class="exports" id="bootExports" hidden>'+
      '<a id="bootCSV" download>Export CSV</a><a id="bootJSON" download>Export JSON</a></div></div>'+
    '<div id="bootPlatforms" role="group" aria-label="Boot evidence">'+
      '<button id="bootWindows">Windows events</button><button id="bootJournal">Linux journal</button></div>'+
    '<div id="bootWindowsPanel">'+
    '<section id="shutdownClocks" hidden aria-label="SYSTEM shutdown clocks">'+
      '<div><strong id="shutdownCount"></strong>'+
      '<p>All SYSTEM hives in this case. These values are separate from event filters and exports. Verify the host and shutdown independently.</p></div>'+
      '<button id="shutdownReview">Review in case timeline</button></section>'+
    '<div id="bootAnchor" hidden><div class="bootAnchorHead">'+
      '<strong id="bootFocus" tabindex="-1"></strong><button id="bootClearAnchor">Clear selection</button></div>'+
      '<div id="bootContext"></div><p id="bootContextHint"></p></div>'+
    '<div class="bootTools"><p id="bootHelp"></p>'+
      '<form id="bootForm" autocomplete="off"><input type="search" id="bootComputer" aria-label="Exact recorded computer name" '+
      'placeholder="Exact computer name…" spellcheck="false" autocapitalize="none" aria-describedby="bootError">'+
      '<button type="reset" id="bootReset">Reset</button></form></div>'+
    '<div id="bootScopes" role="group" aria-label="Events to show and export">'+
      Object.entries(scopes).map(([key,[label]])=>'<button data-boot-scope="'+key+'">'+label+' <span></span></button>').join("")+'</div>'+
    '</div><div id="journalTools" hidden>'+
      '<form id="journalFilter" autocomplete="off">'+
        '<label>Boot ID<input type="search" id="journalBoot" maxlength="64" placeholder="32 hexadecimal digits" '+
        'spellcheck="false" autocapitalize="none" aria-describedby="bootError"></label>'+
        '<label><input type="checkbox" id="journalMissing">Without a usable ID</label>'+
        '<button type="reset">Reset</button></form>'+
      '<div id="journalSelection" hidden><button id="journalBack">‹ Back to groups</button>'+
        '<div id="journalSource"></div></div></div>'+
    '<div id="bootNotices" hidden></div><p id="bootError" role="alert"></p>'+
    '<div class="bootSummary" role="status"><strong id="bootStatus" tabindex="-1"></strong><span id="bootCounts"></span></div>'+
    '<div id="bootRows"></div><div class="pager" id="bootPager" hidden>'+
      '<button id="bootPrev">Previous</button><span id="bootRange"></span><button id="bootNext">Next</button></div>'+
    '<p id="bootLimit"></p>';
  const host=$("bootComputer"), form=$("bootForm"), tabs=$("bootScopes").querySelectorAll("button");
  const rows=$("bootRows"), status=$("bootStatus"), notices=$("bootNotices"), error=$("bootError");
  const downloads=$("bootExports"), pager=$("bootPager");
  let scope="all", anchor=null, response=null, version=0, lookup=0, timer;

  const boot=$("journalBoot"), missing=$("journalMissing");
  let journal=false, selection=null, started=false;
  const shutdownKind="Windows shutdown clock";
  function shutdownSummary(){
    const sources=(info?.sources || []).filter(s=>s.kind===shutdownKind);
    $("shutdownClocks").hidden=!sources.length;
    if(!sources.length) return;
    const total=sources.reduce((n,s)=>n+s.n,0);
    const undated=sources.reduce((n,s)=>n+(s.undated || 0),0);
    const issue=sources.some(s=>s.issues);
    $("shutdownCount").textContent="Registry ShutdownTime · "+(total?num(total)+(total===1?" value":" values")+
      (undated?" · "+num(undated)+" undated":""):"No values indexed")+(issue?" · Check Evidence coverage":"");
    $("shutdownReview").hidden=!total;
  }
  $("shutdownReview").onclick=()=>{
    initTimeline();
    clearFilters();
    $("kind").value=shutdownKind;
    timelinePage();
    const control=document.querySelector("#kind+.ftChoice") || $("kind");
    control.focus({preventScroll:true});
    control.scrollIntoView({block:"center"});
  };

  function timestamp(value){
    if(!value) return '<span class="bootMissing">Time unavailable</span>';
    // Keep the full UTC precision from the reader, including sub-millisecond ticks.
    const [date,clock]=value.replace(/Z$/,"").split("T");
    return '<time datetime="'+esc(value)+'">'+esc(date)+' <span>'+esc(clock)+'</span></time>';
  }
  function record(row,key){
    return '<button data-boot-record="'+key+'">Record '+esc(row.record_id)+' ›</button>';
  }
  function source(row,index){
    const file=row.source.split(/[\\/]/).pop();
    return '<div class="bootSource">'+record(row,index)+eventCitation(row,file,[
      ["Reported UTC",row.reported_time],["Recorded Sysmon UtcTime",row.event_time_raw],
      ["Sysmon clock status",row.event_time_status]])+'</div>';
  }
  function observation(row){
    const reported=row.event_id===12 || row.event_id===13;
    return '<div class="bootObservation"><strong>'+esc(row.action)+'</strong>'+
      '<bdi>'+esc(row.provider)+'</bdi> · '+esc(row.event_id)+
      (reported?'<div class="bootPayload">Reported '+(row.event_id===12?"start":"shutdown")+' · UTC<br>'+timestamp(row.reported_time)+'</div>':"")+
      (row.boot_mode!=null?'<div>Boot mode '+esc(row.boot_mode)+'</div>':"")+
      (row.bugcheck!=null?'<div>Bugcheck code '+esc(row.bugcheck)+'</div>':"")+'</div>';
  }
  function renderRow(row,index){
    return '<div class="bootGrid bootRow"><div class="bootLogged"><small>Logged · UTC</small>'+timestamp(row.time)+'</div>'+
      observation(row)+'<div class="bootMachine"><small>Recorded Computer</small>'+
      '<strong><bdi>'+esc(row.computer||"Unavailable")+'</bdi></strong>'+
      (validComputer(row.computer)?'<button data-boot-name="'+index+'" title="Show all indexed events for this exact computer name">View timeline ›</button>':"")+
      '</div>'+source(row,index)+'</div>';
  }
  function marker(label,row,key){
    return '<div><small>'+label+'</small>'+(row?
      '<strong>'+esc(row.action||"Selected event")+' · '+esc(row.event_id)+'</strong>'+timestamp(row.time)+source(row,key):
      '<span class="bootMissing">Unknown · no unique marker</span>')+'</div>';
  }
  function context(item){
    $("bootFocus").innerHTML=(item.computer_usable?"Events on ":"Recorded label · ")+"<bdi>"+esc(item.computer)+"</bdi>";
    if(!item.computer_usable){
      $("bootContext").innerHTML=marker("Selected · UTC",item,"selected");
      $("bootContextHint").textContent="Startup context unavailable. The rows below match the recorded text only.";
      return;
    }
    $("bootContext").innerHTML=marker("Earlier · UTC",item.before,"before")+
      marker("Selected · UTC",item,"selected")+marker("Later · UTC",item.after,"after");
    $("bootContextHint").textContent=(item.coincident?
      num(item.coincident)+" OS "+(item.coincident===1?"marker shares":"markers share")+" the selected time. ":"")+
      "This comparison uses the nearest OS startup or shutdown records by logged UTC, regardless of the filter below. Gaps or clock changes can obscure session boundaries.";
  }
  function journalSource(row){
    const name=row.source.split(/[\\/]/).pop();
    return '<details class="eventCitation"><summary>Source '+num(row.source_id)+' · <bdi>'+esc(name)+'</bdi></summary>'+
      '<div><b>'+esc(row.kind)+'</b><code><bdi>'+esc(row.source)+'</bdi></code>'+
      '<b>SHA-256</b><code>'+esc(row.sha256)+'</code></div></details>';
  }
  function bootLabel(row){
    return row.boot_id?'<code>'+esc(row.boot_id)+'</code>':'<strong>Without a usable ID</strong>';
  }
  // The case timeline pads to seven places. Journals record microseconds.
  const journalTime=value=>timestamp(value.replace(/0Z$/,"Z"));
  function journalBound(row,index,side){
    const entry=row[side];
    const label=(side==="earliest"?"Earliest":"Latest")+" reception · "+entry.time+" · Record "+entry.id;
    return '<button class="journalBound" data-boot-record="'+index+'" data-bound="'+side+'" aria-label="'+
      esc(label)+'" title="'+esc(entry.locator)+'">'+journalTime(entry.time)+'<span>R'+entry.id+'</span></button>';
  }
  function journalGroup(row,index){
    const times=row.dated?journalBound(row,index,"earliest")+
      (row.earliest.time===row.latest.time?"":journalBound(row,index,"latest")):'<span class="bootMissing">No dated entries</span>';
    return '<div class="journalGrid journalGroup">'+
      '<div>'+bootLabel(row)+journalSource(row)+'</div>'+
      '<div><small>Reception bounds · UTC</small>'+times+'</div>'+
      '<div><strong>'+num(row.entries)+(row.entries===1?" entry":" entries")+'</strong> · '+num(row.undated)+
      ' undated<br>'+num(row.monotonic_readings)+' with monotonic time</div>'+
      '<button data-journal-group="'+index+'" aria-label="View entries for source '+row.source_id+' · '+
      esc(row.boot_id||"without a usable ID")+'">View entries ›</button></div>';
  }
  function journalEntry(row,index){
    return '<div class="journalGrid journalEntry"><div><button data-boot-record="'+index+'">Record R'+row.id+' ›</button><span>'+esc(row.locator)+' · '+num(row.entry_bytes)+' bytes</span>'+
      (row.sequence!=null?'<div>Sequence <code>'+esc(row.sequence)+'</code></div>':"")+
      (row.sequence_id?'<div>Sequence ID <code>'+esc(row.sequence_id)+'</code></div>':"")+
      (row.sequence_status && !["Recorded","Unavailable"].includes(row.sequence_status)?
        '<span class="warning">'+esc(row.sequence_status)+' sequence metadata</span>':"")+'</div>'+
      '<div><small>Reception · UTC</small>'+(row.time?journalTime(row.time):'<strong>Undated · '+esc(row.status)+'</strong>')+
      (row.realtime_us!=null?'<code>'+esc(row.realtime_us)+' µs</code>':"")+'</div>'+
      '<div><small>Monotonic time</small>'+(row.monotonic_us!=null?'<code>'+esc(row.monotonic_us)+' µs</code>':"Unavailable")+
      '</div></div>';
  }
  function renderJournal(data){
    const {entries,undated,missing_id}=data.counts;
    status.textContent=selection?"Source "+selection.source_id+" · "+(selection.boot_id||"Without a usable ID"):
      num(data.total)+(data.total===1?" source group":" source groups");
    $("bootCounts").textContent=num(entries)+(entries===1?" entry":" entries")+" · "+num(undated)+
      " undated · "+num(missing_id)+" without ID";
    $("bootLimit").textContent=(selection?"Entries follow native index or export order. ":
      "Each group covers one source and boot ID. ")+data.limitation+" Exports include all matching pages.";
    const titles=selection?["Entry and location","Reception · UTC / Unix µs","Monotonic time"]:
      ["Boot ID and source","Reception bounds · UTC","Coverage",""];
    rows.innerHTML=data.total?'<div class="journalGrid bootHead" aria-hidden="true">'+
      titles.map(title=>'<span>'+title+'</span>').join("")+'</div>'+
      data.records.map(selection?journalEntry:journalGroup).join(""):
      '<p class="bootEmpty">No matching journal entries. Check the filters and Evidence coverage.</p>';
  }
  function renderWindows(data,args){
    const {total,source_count,counts}=data;
    if(data.anchor) context(data.anchor);
    for(const tab of tabs){
      const key=tab.dataset.bootScope;
      tab.querySelector("span").textContent=num(key==="all"?Object.values(counts).reduce((n,x)=>n+x,0):counts[key]);
    }
    status.textContent=num(total)+(total===1?" event":" events");
    $("bootCounts").textContent=num(source_count)+(source_count===1?" Windows log in case":" Windows logs in case");
    $("bootLimit").textContent=data.limitation+" Exports include all matching events across pages."+
      (data.anchor?.computer_usable?" JSON includes full citations for the earlier and later records.":"");
    rows.innerHTML=total?
      '<div class="bootGrid bootHead" aria-hidden="true"><span>Logged · UTC</span><span>Observation and provider</span>'+
      '<span>Recorded Computer</span><span>Record and log</span></div>'+data.records.map(renderRow).join(""):
      '<p class="bootEmpty">'+(args.computer || args.anchor || scope!=="all"?
        "No matching boot events. Check the exact name and event type.":"No indexed boot events in this case.")+'</p>';
  }
  function render(data,args){
    const {total,offset,limit}=data;
    notices.innerHTML=data.notices.map(message=>'<p>'+esc(message)+'</p>').join("");
    notices.hidden=!data.notices.length;
    if(journal) renderJournal(data);
    else renderWindows(data,args);
    pager.hidden=total<=limit;
    $("bootRange").textContent=num(offset+1)+"–"+num(Math.min(offset+limit,total))+" of "+num(total);
    $("bootPrev").disabled=offset===0;
    $("bootNext").disabled=offset+limit>=total;
    for(const format of ["csv","json"]){
      const link=$("boot"+format.toUpperCase());
      link.href="boots."+format+"?"+new URLSearchParams(args);
      link.download="boot-activity-"+args.scope+"."+format;
    }
    downloads.hidden=false;
  }
  function invalidate(){
    clearTimeout(timer);
    ++version;
    ++lookup;
    response=null;
    notices.hidden=pager.hidden=downloads.hidden=true;
    form.hidden=anchor!=null;
    $("bootAnchor").hidden=!form.hidden;
    $("bootFocus").textContent="Selected event";
    $("bootContext").replaceChildren();
    $("bootContextHint").textContent="";
    $("bootHelp").textContent=scope==="all" && anchor==null?
      "One startup can produce several events. In a Windows record, choose Check boot activity to see nearby startup and shutdown records.":scopes[scope][1];
    for(const tab of tabs){
      tab.setAttribute("aria-pressed",String(tab.dataset.bootScope===scope));
      tab.querySelector("span").textContent="";
    }
    $("bootWindows").setAttribute("aria-pressed",String(!journal));
    $("bootJournal").setAttribute("aria-pressed",String(journal));
    $("bootWindowsPanel").hidden=journal;
    $("journalTools").hidden=!journal;
    $("journalFilter").hidden=!!selection;
    $("journalSelection").hidden=!selection;
    $("journalSource").innerHTML=selection?journalSource(selection):"";
    rows.classList.toggle("journalDetail",!!selection);
    boot.removeAttribute("aria-invalid");
    status.textContent=journal?"Reading journal entries…":"Reading Windows logs…";
    error.textContent=$("bootCounts").textContent=$("bootLimit").textContent="";
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
  }
  async function load(offset=0){
    shutdownSummary();
    invalidate();
    const request=version, args={scope};
    try{
      if(journal){
        args.scope=selection?"journal-entries":"journal";
        if(selection) args.source_id=selection.source_id;
        const value=selection?selection.boot_id||"missing":missing.checked?"missing":boot.value.trim();
        if(!selection && !missing.checked && value && (!/^[0-9a-f]{32}$/i.test(value) || /^0+$/.test(value))){
          status.textContent="";
          boot.setAttribute("aria-invalid","true");
          error.textContent="Enter a nonzero 32-digit hexadecimal boot ID.";
          return;
        }
        if(value) args.boot=value;
      }else if(anchor!=null) args.anchor=anchor;
      else if(host.value){
        if(!validComputer(host.value)){
          status.textContent="";
          error.textContent="Enter the exact computer name without spaces, up to 255 characters.";
          return;
        }
        args.computer=host.value;
      }
      const data=await api("boots",{...args,offset});
      if(request!==version) return;
      render(data,args);
      response=data;
    }catch{
      if(request!==version) return;
      status.textContent="Boot activity unavailable";
      error.textContent=journal?"Check the journal selection and local case connection.":anchor!=null?"Check the selected event, its computer name and its timestamp.":
        "Check the exact computer name and local case connection.";
    }finally{
      if(request===version) rows.removeAttribute("aria-busy");
    }
  }
  async function inspect(event){
    const button=event.target.closest("button");
    if(!button || !response) return;
    const {bootName,bootRecord}=button.dataset, request=++lookup;
    if(button.dataset.journalGroup!=null){
      const position=button.dataset.journalGroup;
      selection={...response.records[position],pageOffset:response.offset,position};
      focusReviewPage(status,load());
      return;
    }
    if(bootName!=null){
      focusComputer(response.records[bootName].computer);
      return;
    }
    const selected=response.anchor;
    const row=button.dataset.bound?response.records[bootRecord][button.dataset.bound]:
      bootRecord==="selected"?selected:bootRecord==="before"||bootRecord==="after"?
      selected[bootRecord]:response.records[bootRecord];
    error.textContent="";
    try{
      const eventRow=await api("record",{id:row.id});
      if(request===lookup && button.isConnected && !root.hidden) show(eventRow);
    }catch{
      if(request===lookup) error.textContent="Could not open the source record. Check the case connection.";
    }
  }
  function move(step){
    if(!response) return;
    focusReviewPage(status,load(response.offset+step*response.limit));
  }
  function reset(id=null){
    anchor=id;
    host.value="";
    scope="all";
    load();
  }
  rows.onclick=$("bootContext").onclick=inspect;
  $("bootPrev").onclick=()=>move(-1);
  $("bootNext").onclick=()=>move(1);
  for(const tab of tabs) tab.onclick=()=>{scope=tab.dataset.bootScope;load();};
  form.onsubmit=event=>{event.preventDefault();load();};
  form.onreset=event=>{event.preventDefault();reset();};
  host.oninput=()=>{invalidate();timer=setTimeout(()=>load(),300);};
  $("bootClearAnchor").onclick=()=>{reset();host.focus();};
  $("journalBack").onclick=async()=>{
    const {pageOffset,position}=selection;
    selection=null;
    await focusReviewPage(status,load(pageOffset));
    if(document.activeElement===status) rows.querySelector('[data-journal-group="'+position+'"]')?.focus();
  };
  boot.oninput=()=>{invalidate();timer=setTimeout(()=>load(),300);};
  missing.onchange=()=>{boot.value="";boot.disabled=missing.checked;load();};
  $("journalFilter").onsubmit=e=>{e.preventDefault();load();};
  $("journalFilter").onreset=e=>{
    e.preventDefault();boot.value="";boot.disabled=missing.checked=false;load();boot.focus();
  };
  function choose(linux){
    started=true;
    journal=linux;
    selection=null;
    reset();
  }
  $("bootWindows").onclick=()=>choose(false);
  $("bootJournal").onclick=()=>choose(true);
  $("boots").onclick=()=>{
    page("boots");
    if(!started){
      const kinds=(info?.sources||[]).map(s=>s.kind);
      choose(!kinds.includes("Windows events") && !kinds.includes(shutdownKind) &&
        kinds.some(k=>k==="Linux journal export" || k==="Linux native journal"));
    }else if(!response) load();
  };
  window.focusBoot=id=>{
    page("boots");started=true;journal=false;selection=null;reset(id);$("bootFocus").focus();
  };
})();
