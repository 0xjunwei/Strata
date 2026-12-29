"use strict";

(() => {
  const root=$("clockView");
  root.innerHTML=
    '<div class="heading"><h1>Clock changes</h1><div class="exports" id="clockExports" hidden>'+
      '<a id="clockCSV" download="clock-changes.csv">Export CSV</a>'+
      '<a id="clockJSON" download="clock-changes.json">Export JSON</a></div></div>'+
    '<div class="clockScopes" role="group" aria-label="Clock record type">'+
      '<button type="button" id="clockWindows" aria-pressed="true">Windows events</button>'+
      '<button type="button" id="clockLinux" aria-pressed="false">Linux wtmp</button>'+
      '<button type="button" id="clockJournal" aria-pressed="false">Linux journal</button>'+
    '<button type="button" id="clockOrigin" aria-pressed="false">Journal source time</button></div>'+
    '<p id="clockWindowsIntro" class="clockIntro">Each row shows one Windows event. Change is the new time minus the previous time. STRATA leaves all timestamps as recorded. '+
      '<button type="button" id="fromClock">Check computer names ›</button></p>'+
    '<p id="clockLinuxIntro" class="clockIntro" hidden>Change is NEW_TIME minus the immediately preceding OLD_TIME in one file. Both records keep their original timestamps. Check unpaired markers separately.</p>'+
    '<p id="clockJournalIntro" class="clockIntro" hidden>Compare adjacent entries in one file and boot, in native index or export order. Difference is elapsed reception time minus elapsed monotonic time. Suspend can also cause a difference. Verify the original clocks before drawing conclusions.</p>'+
    '<p id="clockOriginIntro" class="clockIntro" hidden>Compare reception with the source time in each Linux journal entry. Only reception time places an entry on the timeline. Unresolved readings stay visible here.</p>'+
    '<form id="clockFilters" autocomplete="off">'+
      '<label><span id="clockSearchLabel">Computer</span><input type="search" id="clockHost" maxlength="255" placeholder="Name contains…" spellcheck="false"></label>'+
      '<label><span id="clockDirectionLabel">Direction</span><select id="clockDirection"></select></label>'+
      '<label>Minimum size (s)<input id="clockMinimum" type="text" inputmode="decimal" maxlength="24" placeholder="Any" aria-describedby="clockMinHint clockError"></label>'+
      '<label>Order by<select id="clockOrder"><option value="largest">Largest change</option>'+
        '<option value="time">Earliest logged</option></select></label>'+
      '<label id="clockBootField" hidden>Boot ID (exact)<input id="clockBoot" maxlength="64" placeholder="32 hexadecimal digits" spellcheck="false" aria-describedby="clockError"></label>'+
      '<button id="clockReset" type="reset">Reset</button></form>'+
    '<p id="clockMinHint">Minimum size applies in both directions. Leave it blank to include events with unknown times.</p>'+
    '<div id="clockNotices" hidden></div><p role="alert" id="clockError"></p>'+
    '<div class="clockStats" role="status"><strong id="clockStatus" tabindex="-1"></strong><span id="clockCounts"></span></div>'+
    '<div id="clockRows"></div><div id="clockPager" class="pager" hidden>'+
      '<button id="clockPrev">Previous</button><span id="clockRange"></span><button id="clockNext">Next</button></div>'+
    '<p id="clockLimit"></p><p class="clockFoot">Timeline links include both whole seconds across the case. Exports include all matching rows across pages.</p>';
  const form=$("clockFilters"), host=$("clockHost"), direction=$("clockDirection"), minimum=$("clockMinimum");
  const order=$("clockOrder"), rows=$("clockRows"), pager=$("clockPager"), status=$("clockStatus");
  const error=$("clockError"), notices=$("clockNotices"), downloads=$("clockExports");
  const boot=$("clockBoot");
  const changes={backward:"Backward",forward:"Forward",unchanged:"No change",unknown:"Unknown"};
  const differences={negative:"Negative",positive:"Positive",equal:"Equal",unknown:"Unresolved"};
  const quantity=(n,label)=>num(n)+" "+label+(n===1?"":"s");
  let response=null, version=0, lookup=0, timer;
  let linux=false, journal=false, origin=false, started=false, directions=changes;

  function timestamp(value){
    // Keep every recorded fractional digit, including ticks below millisecond precision.
    if(!value) return '<span class="clockMissing">Unavailable</span>';
    const [day,part]=value.replace(/Z$/,"").split("T");
    return '<time datetime="'+esc(value)+'" title="'+esc(value)+'">'+esc(day)+' <span>'+esc(part)+'</span></time>';
  }
  function eventName(code){
    return code===4616?"Security 4616":"Kernel-General 1";
  }
  function bounds(row){
    return origin?[row.source_utc,row.reception_utc]:[row.previous,row.current];
  }
  function interval(row,index){
    return bounds(row).every(Boolean)?
      '<button class="clockPivot" data-clock-interval="'+index+'" type="button" title="Open all case activity between these clock readings, including both whole UTC seconds">View interval in timeline ›</button>':"";
  }
  function matches(row,index){
    const pivot=interval(row,index);
    if(!row.peer_count) return pivot?'<div class="clockMatches">'+pivot+'</div>':"";
    const other=eventName(row.event_id===4616?1:4616);
    const buttons=row.peers.map((peer,i)=>
      '<button type="button" data-clock-peer="'+i+'" data-row="'+index+'">'+
      other+' · Record '+esc(peer.record_id)+' · Source '+esc(peer.source_id)+' ›</button>');
    const extra=row.peer_count-buttons.length;
    return '<div class="clockMatches"><span>Matching computer name and times</span>'+buttons.join("")+
      (extra>0?'<span>and '+num(extra)+' more</span>':"")+pivot+'</div>';
  }
  function elapsedSeconds(raw){
    // Format the original signed microsecond string without rounding large counters.
    const digits=raw.replace(/^-/,"").padStart(7,"0");
    return (raw.startsWith("-")?"-":"")+digits.slice(0,-6)+"."+digits.slice(-6)+" s";
  }
  function sourceObservation(row,index,amount,label){
    const fields=[["Source",row.source],["SHA-256",row.sha256],["Boot ID",row.boot_id||"Unavailable"],
      ["Entry · R"+row.id,row.locator+" · "+row.entry_bytes+" bytes"],
      ["Source field","_SOURCE_REALTIME_TIMESTAMP"],["Source fields",row.source_fields??"Not indexed"],
      ["Source Unix µs",row.source_us??row.source_status],["Source UTC",row.source_utc||row.source_status],
      ["Reception field","__REALTIME_TIMESTAMP"],["Reception fields",row.reception_fields],
      ["Reception Unix µs",row.reception_us??row.reception_status],["Reception UTC",row.reception_utc||row.reception_status]];
    const reading=(stamp,status)=>stamp?timestamp(stamp.slice(0,26)+"Z"):
      '<span class="clockMissing">'+esc(status)+'</span>';
    return '<div class="clockEntry"><div class="clockGrid wtmpGrid">'+
      '<span class="clockAmount" data-direction="'+esc(row.direction)+'"><strong>'+amount+'</strong><span>'+esc(label)+'</span></span>'+
      '<span class="clockTimes sourceTimes"><span><small>Source</small>'+reading(row.source_utc,row.source_status)+'</span>'+
      '<span><small>Reception</small>'+reading(row.reception_utc,row.reception_status)+'</span></span>'+
      '<span class="clockSource"><strong>'+esc(row.locator)+'</strong><bdi>'+esc(row.source)+'</bdi></span></div>'+
      '<div class="clockMatches"><button type="button" data-clock-record="'+index+'">Open entry · R'+esc(row.id)+' ›</button>'+
      interval(row,index)+'</div>'+citation(row,fields)+'</div>';
  }
  function citation(row,fields){
    return '<details class="eventCitation"><summary>Source '+esc(row.source_id)+' · Raw clocks and locations</summary><div>'+
      fields.map(([k,v])=>'<b>'+esc(k)+'</b><code><bdi>'+esc(v)+'</bdi></code>').join("")+'</div></details>';
  }
  function linuxObservation(row,index,amount,label){
    const buttons=[], fields=[["Source",row.source],["SHA-256",row.sha256||"Unavailable"]];
    const reading=side=>row[side]?timestamp(row[side].slice(0,26)+"Z"):
      '<span class="clockMissing">'+(row[side+"_id"]?"Unresolved":"No marker")+'</span>';
    if(journal){
      fields.push(["Boot ID",row.boot_id||"Unavailable"]);
      if(row.current_boot_id && row.current_boot_id!==row.boot_id)
        fields.push(["Next entry · recorded boot ID",row.current_boot_id]);
    }
    const markers=journal?[["previous","First"],["current","Next"]]:[["previous","OLD_TIME"],["current","NEW_TIME"]];
    for(const [side,marker] of markers){
      const id=row[side+"_id"];
      if(!id) continue;
      buttons.push('<button type="button" data-clock-marker="'+side+'" data-row="'+index+'">'+
        marker+' · R'+esc(id)+' ›</button>');
      if(journal){
        fields.push([marker+" · R"+id,row[side+"_locator"]+" · "+row[side+"_entry_bytes"]+" bytes"],
          [marker+" · Reception µs",row[side+"_realtime_us"]??row[side+"_status"]],
          [marker+" · Monotonic µs",row[side+"_monotonic_us"]??"Unavailable"]);
      }else{
        fields.push([marker+" · R"+id,row[side+"_locator"]],[marker+" · ut_tv",
          row[side+"_seconds"]+" s, "+row[side+"_microseconds"]+" µs"]);
      }
      fields.push([marker+" · UTC",row[side]||"Unresolved"]);
    }
    const description=journal && !row.reason?
      '<span>Reception '+esc(elapsedSeconds(row.realtime_elapsed_us))+'</span>'+
      '<span>Monotonic '+esc(elapsedSeconds(row.monotonic_elapsed_us))+'</span>':
      '<strong>'+esc(row.reason||row.pairing)+'</strong>';
    const times=journal?(row.current_id?[["previous","First"],["current","Next"]]:[["previous","Only"]]):
      [["previous","Previous"],["current","New"]];
    return '<div class="clockEntry">'+
      '<div class="clockGrid wtmpGrid"><span class="clockAmount" data-direction="'+esc(row.direction)+'">'+
      '<strong>'+amount+'</strong><span>'+esc(label)+'</span></span>'+
      '<span class="clockTimes">'+times.map(([side,name])=>'<span><small>'+name+'</small>'+reading(side)+'</span>').join("")+'</span>'+
      '<span class="clockSource">'+description+'<bdi>'+esc(row.source)+'</bdi></span></div>'+
      '<div class="clockMatches">'+buttons.join("")+interval(row,index)+'</div>'+
      citation(row,fields)+'</div>';
  }
  function observation(row,index){
    const delta=row.delta_seconds==null?"—":esc(row.delta_seconds);
    const [whole,fraction]=delta.split(".");
    const amount=row.delta_seconds==null?"—":whole+(fraction?"<wbr>":"")+
      '<span class="clockFraction">'+(fraction?"."+fraction:"")+'<small> s</small></span>';
    const label=directions[row.direction]||"Unknown";
    if(origin) return sourceObservation(row,index,amount,label);
    if(linux) return linuxObservation(row,index,amount,label);
    return '<div class="clockEntry"><button type="button" class="clockGrid" data-clock-record="'+index+'">'+
      '<span class="clockAmount" data-direction="'+esc(row.direction)+'"><strong class="'+(delta.length>14?"longDelta":"")+'">'+amount+'</strong>'+
        '<span>'+esc(label)+'</span></span>'+
      '<span class="clockTimes"><span><small>Previous</small>'+timestamp(row.previous)+'</span>'+
        '<span><small>New</small>'+timestamp(row.current)+'</span></span>'+
      '<span class="clockLogged"><small>Logged</small>'+timestamp(row.time)+'</span>'+
      '<span class="clockSource" title="'+esc(row.source||"Source path unavailable")+'">'+
        '<strong><bdi>'+esc(row.computer||"Computer unavailable")+'</bdi></strong>'+
        '<span title="'+esc(row.provider)+'">'+eventName(row.event_id)+' · Source '+esc(row.source_id)+'</span>'+
        '<span class="clockRecord">Record '+esc(row.record_id)+' ›</span></span>'+
      '</button>'+matches(row,index)+
      eventCitation(row,"Clocks and source · Record "+row.record_id,[
        ["Matching",row.computer_usable?null:"Computer unavailable or unusable for matching"],
        ["Stored "+row.previous_field,row.previous_raw||"Unavailable"],["Stored NewTime",row.current_raw||"Unavailable"],
        ["Previous UTC",row.previous||"Unavailable"],["New UTC",row.current||"Unavailable"]])+'</div>';
  }
  function render(data,args){
    const {total,offset,limit,counts}=data;
    status.textContent=linux?quantity(total,"row"):num(total)+(total===1?" event":" events");
    const labels=Object.keys(directions).filter(key=>counts[key]).map(key=>directions[key]+" "+num(counts[key]));
    if(origin) labels.push(num(counts.comparable)+" comparable");
    if(counts.paired) labels.push(linux?quantity(counts.paired,"adjacent pair"):num(counts.paired)+" with a matching event");
    $("clockCounts").textContent=labels.join("  ·  ");
    notices.innerHTML=data.notices.map(message=>'<p>'+esc(message)+'</p>').join("");
    notices.hidden=!data.notices.length;
    rows.innerHTML=total?
      '<div class="clockGrid clockHead'+(linux?" wtmpGrid":"")+'" aria-hidden="true">'+
        (origin?'<span>Difference (s)</span><span>Clock readings · UTC</span><span>Entry and source</span>':
        journal?'<span>Difference (s)</span><span>Reception · UTC</span><span>Elapsed times and source</span>':
        '<span>Change (seconds)</span><span>Clock reading · UTC</span>'+(linux?'<span>Markers and source</span>':
          '<span>Logged · UTC</span><span>Computer and event</span>'))+'</div>'+
      data.records.map(observation).join(""):
      '<p class="clockEmpty">'+(args.host||args.source||args.boot||args.direction||args.minimum?
        "No matching events. Reset the filters to review all clock records.":journal?
        "No journal entries indexed. Check Evidence coverage for journal files or exports.":linux?
        "No wtmp clock markers indexed. Check Evidence coverage and verify the file layout.":
        "No clock events indexed. Check Windows log coverage before ruling out a change.")+'</p>';
    $("clockLimit").textContent=data.limitation;
    pager.hidden=total<=limit;
    $("clockRange").textContent=num(offset+1)+"–"+num(Math.min(offset+limit,total))+" of "+num(total);
    $("clockPrev").disabled=offset===0;
    $("clockNext").disabled=offset+limit>=total;
    const params=new URLSearchParams(args);
    $("clockCSV").href="clock.csv?"+params;
    $("clockJSON").href="clock.json?"+params;
    downloads.hidden=false;
  }
  function invalidate(){
    clearTimeout(timer);
    ++version;
    ++lookup;
    response=null;
    notices.hidden=pager.hidden=downloads.hidden=true;
    minimum.removeAttribute("aria-invalid");
    boot.removeAttribute("aria-invalid");
    status.textContent="Reading clock events…";
    error.textContent=$("clockCounts").textContent=$("clockLimit").textContent="";
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
  }
  async function load(offset=0){
    invalidate();
    const request=version, size=minimum.value.trim().replace(/^\./,"0.");
    const args={direction:direction.value,minimum:size,order:order.value,
      ...(linux?{scope:origin?"journal-source":journal?"journal":"wtmp",source:host.value.trim()}:{host:host.value.trim()}),
      ...(journal && boot.value.trim()?{boot:boot.value.trim()}:{})};
    try{
      if(size && (!/^[0-9]{1,14}(?:\.[0-9]{1,7})?$/.test(size) || (!journal && size.split(".")[0].length>12))){
        minimum.setAttribute("aria-invalid","true");
        status.textContent="";
        error.textContent="Enter zero or a positive number of seconds with up to seven decimal places.";
        return;
      }
      if(args.boot && (!/^[0-9a-fA-F]{32}$/.test(args.boot) || /^0+$/.test(args.boot))){
        boot.setAttribute("aria-invalid","true");
        status.textContent="";
        error.textContent="Enter a nonzero 32-digit hexadecimal boot ID.";
        return;
      }
      const data=await api("clock",{...args,offset});
      if(request!==version) return;
      render(data,args);
      response=data;
    }catch{
      if(request!==version) return;
      status.textContent="Clock review unavailable";
      error.textContent="Check the case and filters, then try again.";
    }finally{
      if(request===version) rows.removeAttribute("aria-busy");
    }
  }
  rows.onclick=async event=>{
    const button=event.target.closest("button");
    if(!button || !response) return;
    const {clockRecord,clockPeer,clockInterval,clockMarker,row}=button.dataset;
    if(clockInterval!=null){
      const [previous,current]=bounds(response.records[clockInterval]);
      if(previous && current){
        ++lookup;
        const [start,end]=[previous,current].sort();
        openWindow(start.slice(0,19),end.slice(0,19));
      }
      return;
    }
    const item=clockMarker?{id:response.records[row][clockMarker+"_id"]}:
      clockRecord!=null?response.records[clockRecord]:response.records[row].peers[clockPeer];
    const request=++lookup;
    error.textContent="";
    try{
      const record=await api("record",{id:item.id});
      if(request===lookup && button.isConnected && !root.hidden) show(record);
    }catch{
      if(request===lookup) error.textContent="Could not open the source record. Check the case connection.";
    }
  };
  function reset(){
    host.value=boot.value=minimum.value=direction.value="";
    order.value="largest";
    load();
  }
  form.onreset=e=>{e.preventDefault();reset();};
  form.onsubmit=e=>{e.preventDefault();load();};
  direction.onchange=order.onchange=()=>load();
  boot.oninput=host.oninput=minimum.oninput=()=>{invalidate();timer=setTimeout(()=>load(),300);};
  function move(step){
    if(!response) return;
    focusReviewPage(status,load(response.offset+step*response.limit));
  }
  $("clockNext").onclick=()=>move(1);
  $("clockPrev").onclick=()=>move(-1);
  function choose(scope){
    started=true;
    linux=scope!=="windows";
    origin=scope==="journal-source";
    journal=origin || scope==="journal";
    directions=journal?differences:changes;
    $("clockOrigin").setAttribute("aria-pressed",String(origin));
    $("clockJournal").setAttribute("aria-pressed",String(journal && !origin));
    $("clockLinux").setAttribute("aria-pressed",String(linux && !journal));
    $("clockWindows").setAttribute("aria-pressed",String(!linux));
    $("clockLinuxIntro").hidden=!linux || journal;
    $("clockJournalIntro").hidden=!journal || origin;
    $("clockOriginIntro").hidden=!origin;
    $("clockBootField").hidden=!journal;
    boot.disabled=!journal;
    $("clockDirectionLabel").textContent=journal?"Difference":"Direction";
    direction.replaceChildren(new Option(journal?"All differences":"All directions",""),
      ...Object.entries(directions).map(([key,text])=>new Option(text,key)));
    order.options[0].textContent=journal?"Largest difference":"Largest change";
    $("clockMinHint").textContent=origin?
      "Difference is reception minus source time. Negative means reception is earlier. The minimum applies to both signs.":journal?
      "Positive means more time elapsed on the reception clock. The minimum applies to both signs. Clear it to include unresolved readings.":
      "Minimum size applies in both directions. Leave it blank to include events with unknown times.";
    $("clockWindowsIntro").hidden=linux;
    $("clockSearchLabel").textContent=linux?"Source path":"Computer";
    host.placeholder=linux?"Path contains…":"Name contains…";
    order.options[1].textContent=origin?"Reception UTC":linux?"First reading UTC":"Earliest logged";
    reset();
  }
  $("clockOrigin").onclick=()=>choose("journal-source");
  $("clockJournal").onclick=()=>choose("journal");
  $("clockLinux").onclick=()=>choose("wtmp");
  $("clockWindows").onclick=()=>choose("windows");
  $("clock").onclick=()=>{
    page("clock");
    const sources=info?.sources || [];
    if(!started){
      const has=kind=>sources.some(s=>s.kind===kind);
      choose(has("Windows events")?"windows":has("Linux login accounting")?"wtmp":
        (has("Linux journal export") || has("Linux native journal"))?"journal":"windows");
    }
    else if(!response) load();
  };
  $("logWindows").addEventListener("click",event=>{
    if(event.target.closest("#clockFromLogs")){page("clock");choose("windows");}
  });
})();
