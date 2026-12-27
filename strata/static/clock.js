"use strict";

(() => {
  const root=$("clockView");
  root.innerHTML=
    '<div class="heading"><h1>Clock changes</h1><div class="exports" id="clockExports" hidden>'+
      '<a id="clockCSV" download="clock-changes.csv">Export CSV</a>'+
      '<a id="clockJSON" download="clock-changes.json">Export JSON</a></div></div>'+
    '<p class="clockIntro">Each row shows one Windows event. Change is the new time minus the previous time. STRATA leaves all timestamps as recorded. '+
      '<button type="button" id="fromClock">Check computer names ›</button></p>'+
    '<form id="clockFilters" autocomplete="off">'+
      '<label>Computer<input type="search" id="clockHost" maxlength="255" placeholder="Name contains…" spellcheck="false"></label>'+
      '<label>Direction<select id="clockDirection"><option value="">All directions</option>'+
        '<option value="backward">Backward</option><option value="forward">Forward</option>'+
        '<option value="unchanged">No change</option><option value="unknown">Unknown</option></select></label>'+
      '<label>Minimum size (s)<input id="clockMinimum" type="text" inputmode="decimal" maxlength="24" placeholder="Any" aria-describedby="clockMinHint clockError"></label>'+
      '<label>Order by<select id="clockOrder"><option value="largest">Largest change</option>'+
        '<option value="time">Earliest logged</option></select></label>'+
      '<button id="clockReset" type="reset">Reset</button></form>'+
    '<p id="clockMinHint">Minimum size applies in both directions. Leave it blank to include events with unknown times.</p>'+
    '<div id="clockNotices" hidden></div><p role="alert" id="clockError"></p>'+
    '<div class="clockStats" role="status"><strong id="clockStatus" tabindex="-1"></strong><span id="clockCounts"></span></div>'+
    '<div id="clockRows"></div><div id="clockPager" class="pager" hidden>'+
      '<button id="clockPrev">Previous</button><span id="clockRange"></span><button id="clockNext">Next</button></div>'+
    '<p id="clockLimit"></p><p class="clockFoot">Timeline links include both whole seconds across the case. Exports include all matching events across pages.</p>';
  const form=$("clockFilters"), host=$("clockHost"), direction=$("clockDirection"), minimum=$("clockMinimum");
  const order=$("clockOrder"), rows=$("clockRows"), pager=$("clockPager"), status=$("clockStatus");
  const error=$("clockError"), notices=$("clockNotices"), downloads=$("clockExports");
  const directions={backward:"Backward",forward:"Forward",unchanged:"No change",unknown:"Unknown"};
  let response=null, version=0, lookup=0, timer;

  function timestamp(value){
    // Keep every recorded fractional digit, including ticks below millisecond precision.
    if(!value) return '<span class="clockMissing">Unavailable</span>';
    const [day,part]=value.replace(/Z$/,"").split("T");
    return '<time datetime="'+esc(value)+'" title="'+esc(value)+'">'+esc(day)+' <span>'+esc(part)+'</span></time>';
  }
  function eventName(code){
    return code===4616?"Security 4616":"Kernel-General 1";
  }
  function matches(row,index){
    const pivot=row.previous && row.current?
      '<button class="clockPivot" data-clock-interval="'+index+'" type="button" title="Open all case activity between these clock readings, including both whole UTC seconds">View interval in timeline ›</button>':"";
    if(!row.peer_count) return pivot?'<div class="clockMatches">'+pivot+'</div>':"";
    const other=eventName(row.event_id===4616?1:4616);
    const buttons=row.peers.map((peer,i)=>
      '<button type="button" data-clock-peer="'+i+'" data-row="'+index+'">'+
      other+' · Record '+esc(peer.record_id)+' · Source '+esc(peer.source_id)+' ›</button>');
    const extra=row.peer_count-buttons.length;
    return '<div class="clockMatches"><span>Matching computer name and times</span>'+buttons.join("")+
      (extra>0?'<span>and '+num(extra)+' more</span>':"")+pivot+'</div>';
  }
  function observation(row,index){
    const delta=row.delta_seconds==null?"—":esc(row.delta_seconds);
    const [whole,fraction]=delta.split(".");
    const amount=row.delta_seconds==null?"—":whole+(fraction?"<wbr>":"")+
      '<span class="clockFraction">'+(fraction?"."+fraction:"")+'<small> s</small></span>';
    const label=directions[row.direction]||"Unknown";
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
    status.textContent=num(total)+(total===1?" event":" events");
    const labels=Object.keys(directions).filter(key=>counts[key]).map(key=>directions[key]+" "+num(counts[key]));
    if(counts.paired) labels.push(num(counts.paired)+" with a matching event");
    $("clockCounts").textContent=labels.join("  ·  ");
    notices.innerHTML=data.notices.map(message=>'<p>'+esc(message)+'</p>').join("");
    notices.hidden=!data.notices.length;
    rows.innerHTML=total?
      '<div class="clockGrid clockHead" aria-hidden="true"><span>Change (seconds)</span>'+
        '<span>Clock reading · UTC</span><span>Logged · UTC</span><span>Computer and event</span></div>'+
      data.records.map(observation).join(""):
      '<p class="clockEmpty">'+(args.host||args.direction||args.minimum?
        "No matching events. Reset the filters to review all clock records.":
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
    status.textContent="Reading clock events…";
    error.textContent=$("clockCounts").textContent=$("clockLimit").textContent="";
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
  }
  async function load(offset=0){
    invalidate();
    const request=version, size=minimum.value.trim().replace(/^\./,"0.");
    const args={host:host.value.trim(),direction:direction.value,minimum:size,order:order.value};
    try{
      if(size && !/^[0-9]{1,12}(?:\.[0-9]{1,7})?$/.test(size)){
        minimum.setAttribute("aria-invalid","true");
        status.textContent="";
        error.textContent="Enter zero or a positive number of seconds with up to seven decimal places.";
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
    const {clockRecord,clockPeer,clockInterval,row}=button.dataset;
    if(clockInterval!=null){
      const {previous,current}=response.records[clockInterval];
      if(previous && current){
        ++lookup;
        const [start,end]=[previous,current].sort();
        openWindow(start.slice(0,19),end.slice(0,19));
      }
      return;
    }
    const item=clockRecord!=null?response.records[clockRecord]:response.records[row].peers[clockPeer];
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
    host.value=minimum.value=direction.value="";
    order.value="largest";
    load();
  }
  form.onreset=e=>{e.preventDefault();reset();};
  form.onsubmit=e=>{e.preventDefault();load();};
  direction.onchange=order.onchange=()=>load();
  host.oninput=minimum.oninput=()=>{invalidate();timer=setTimeout(()=>load(),300);};
  function move(step){
    if(!response) return;
    focusReviewPage(status,load(response.offset+step*response.limit));
  }
  $("clockNext").onclick=()=>move(1);
  $("clockPrev").onclick=()=>move(-1);
  $("clock").onclick=()=>{page("clock");if(!response) load();};
  $("logWindows").addEventListener("click",event=>{
    if(event.target.closest("#clockFromLogs")){page("clock");reset();}
  });
})();
