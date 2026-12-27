"use strict";

(() => {
  const root=$("pidView");
  root.innerHTML=
    '<div class="heading"><div class="pidTitle"><button id="pidBack">‹ Process tree</button><h1>PID history</h1></div>'+
      '<div class="exports" id="pidExports" hidden><a id="pidCSV" download="pid-history.csv">Export CSV</a>'+
      '<a id="pidJSON" download="pid-history.json">Export JSON</a></div></div>'+
    '<form id="pidForm" autocomplete="off" novalidate>'+
      '<label>Recorded computer<input id="pidComputer" type="search" placeholder="Exact name, including any domain" '+
      'list="pidComputers" spellcheck="false" autocapitalize="none" required aria-describedby="pidError"></label>'+
      '<datalist id="pidComputers"></datalist>'+
      '<label>Process ID<input id="pidNumber" type="text" placeholder="Decimal or 0x hex" spellcheck="false" '+
      'autocapitalize="none" required aria-describedby="pidError"></label>'+
      '<button id="pidSearch" type="submit">Compare</button><button type="reset" id="pidReset">Reset</button></form>'+
    '<div id="pidAnchor" hidden><strong>Selected event</strong>'+
      '<button id="pidSelected">Open selected record ›</button><button id="pidClearAnchor">Clear selection</button></div>'+
    '<p id="pidError" role="alert"></p>'+
    '<div id="pidGuide"><h2>Compare a PID across Windows logs</h2>'+
      '<p>Copy the exact name from <strong>Computer names</strong>. Enter a decimal PID or its hexadecimal form. '+
      'For example, <code>3280</code> and <code>0xcd0</code> search for the same value.</p>'+
      '<p>Windows can assign the same number to different processes. Check the process GUID, image and startup records before connecting events.</p>'+
      '<button id="pidExample" hidden>Try PID 3280 on demo.invalid ›</button></div>'+
    '<div class="pidSummary" role="status"><strong id="pidStatus" tabindex="-1"></strong><span id="pidCounts"></span></div>'+
    '<p id="pidGuids"></p><div id="pidNotices" hidden></div>'+
    '<div id="pidRows"></div><div class="pager" id="pidPager" hidden>'+
      '<button id="pidPrev">Previous</button><span id="pidRange"></span><button id="pidNext">Next</button></div>'+
    '<p id="pidLimit"></p>';
  const form=$("pidForm"), computer=$("pidComputer"), number=$("pidNumber"), guide=$("pidGuide");
  const rows=$("pidRows"), status=$("pidStatus"), error=$("pidError"), notices=$("pidNotices");
  const downloads=$("pidExports"), pager=$("pidPager"), guids=$("pidGuids");
  let anchor=null, data=null, pending, lookup;

  function count(n,singular,plural=singular+"s"){
    return num(n)+" "+(n===1?singular:plural);
  }
  function timestamp(utc){
    if(!utc) return '<span class="pidMissing">Unknown</span>';
    const [date,time]=utc.replace(/Z$/,"").split("T");
    return '<time datetime="'+esc(utc)+'">'+esc(date)+' <span>'+esc(time)+'</span></time>';
  }
  function attribute(label,text){
    return text!=null && text!==""?'<div><span>'+esc(label)+'</span> <bdi>'+esc(text)+'</bdi></div>':"";
  }
  function pathLabel(text){
    // Permit wraps at Windows channel separators without editing the copied filename.
    return esc(text).replace(/%4/g,"%4<wbr>");
  }
  function sourceField(label,value){
    return value?'<strong>'+esc(label)+'</strong><bdi>'+esc(value)+'</bdi>':"";
  }
  function source(row,index){
    const file=row.source.split(/[\\/]/).pop();
    return '<div class="pidSource"><button data-pid-record="'+index+'">Record '+esc(row.record_id)+' ›</button>'+
      (row.boot_id!=null?'<button data-pid-boot="'+index+'">Earlier startup ›</button>':
        '<span class="pidMissing">Earlier startup unknown</span>')+
      '<details><summary>Source '+esc(row.source_id)+' · <bdi>'+pathLabel(file)+'</bdi></summary>'+
      '<bdi>'+pathLabel(row.source)+'</bdi>'+
      sourceField("Case row",row.id)+sourceField("Record locator",row.locator||"Unavailable")+
      sourceField("Channel",row.channel)+sourceField("Computer",row.computer)+
      sourceField("Recorded SystemTime",row.system_time_raw)+
      sourceField("Creation FILETIME",row.creation_filetime)+
      sourceField("Recorded Sysmon UtcTime",row.event_time_raw)+
      '<strong>SHA-256</strong><code>'+esc(row.sha256||"Unavailable")+'</code></details></div>';
  }
  function observation(row,index){
    const difference=anchor!=null && !row.selected && row.delta_seconds!=null?
      '<div class="pidDifference"><small>From selected event</small><code>'+esc(row.delta_seconds)+' s</code></div>':"";
    return '<div class="pidGrid pidRow'+(row.selected?" pidChosen":"")+'">'+
      '<div class="pidLogged"><small>Logged · UTC</small>'+timestamp(row.time)+
        (row.creation_status?'<div class="pidClockWarning">'+esc(row.creation_status)+'</div>':"")+
        (row.event_time?'<div class="pidEventTime"><small>Sysmon UtcTime</small>'+timestamp(row.event_time)+'</div>':"")+
        (row.event_time_status?'<div class="pidClockWarning">'+esc(row.event_time_status)+'</div>':"")+
        difference+'</div>'+
      '<div class="pidActivity"><strong>'+esc(row.action)+'</strong><span>Event '+esc(row.event_id)+' · '+esc(row.provider)+'</span>'+
        '<div>'+esc(row.role)+'</div><div>'+esc(row.field)+' <code>'+esc(row.pid_raw)+'</code></div></div>'+
      '<div class="pidIdentity">'+(row.image?'<strong><bdi>'+esc(row.image)+'</bdi></strong>':'<span class="pidMissing">Image unavailable</span>')+
        attribute(row.account_role||"Account",row.account)+attribute("Logon ID",row.logon_id)+
        (row.guid?'<div><span>Process GUID</span> <code>'+esc(row.guid)+'</code></div>':"")+
        (row.relation?'<div class="pidRelation">'+esc(row.relation)+'</div>':"")+'</div>'+
      source(row,index)+'</div>';
  }
  function render(result,args){
    const {records,total,offset,limit,counts,start_guids}=result;
    status.innerHTML='<bdi>'+esc(result.computer)+'</bdi> · PID <code>'+esc(result.pid)+'</code> '+
      '(<code>0x'+esc(result.pid.toString(16))+'</code>)';
    const kinds=[[counts.start,"start"],[counts.exit,"exit"],[counts.network,"network event"],
      [counts.task,"task event"],[counts.shell,"shell event"]];
    $("pidCounts").textContent=[count(total,"event"),...kinds.filter(([n])=>n).map(([n,label])=>count(n,label))].join(" · ");
    // The review already gives the distinct count in its PID reuse warning.
    guids.textContent=!total || start_guids>1?"":
      (start_guids===1?"One process GUID appears in the start records. ":"No process GUID appears in a start record. ")+
      "A shared PID alone cannot establish process identity.";
    notices.innerHTML=result.notices.map(message=>'<p>'+esc(message)+'</p>').join("");
    notices.hidden=!result.notices.length;
    $("pidLimit").textContent=result.limitation+" Exports include all matching events across pages.";
    rows.innerHTML=total?
      '<div class="pidGrid pidHead" aria-hidden="true"><span>Logged · UTC</span><span>Event and PID field</span>'+
      '<span>Image and identity</span><span>Record and log</span></div>'+records.map(observation).join(""):
      '<p class="pidEmpty">No matching events. Check the exact computer name, PID and available logs.</p>';
    pager.hidden=total<=limit;
    $("pidRange").textContent=num(offset+1)+"–"+num(Math.min(total,offset+limit))+" of "+num(total);
    $("pidPrev").disabled=offset===0;
    $("pidNext").disabled=offset+limit>=total;
    for(const format of ["csv","json"]) $("pid"+format.toUpperCase()).href="pids."+format+"?"+new URLSearchParams(args);
    downloads.hidden=false;
  }
  function invalidate(){
    pending?.abort();
    lookup?.abort();
    data=null;
    form.hidden=anchor!=null;
    $("pidAnchor").hidden=anchor==null;
    notices.hidden=pager.hidden=downloads.hidden=true;
    error.textContent=status.textContent=guids.textContent=$("pidCounts").textContent=$("pidLimit").textContent="";
    rows.replaceChildren();
    rows.removeAttribute("aria-busy");
  }
  function selection(){
    if(anchor!=null){
      if(Number.isSafeInteger(anchor) && anchor>0) return {anchor};
      error.textContent="Choose an available Windows record.";
    }else if(!validComputer(computer.value)){
      error.textContent="Enter the exact recorded name without spaces, up to 255 characters.";
      computer.focus();
    }else if(!/^(?:[0-9]{1,10}|0[xX][a-fA-F0-9]{1,8})$/.test(number.value) ||
             Number(number.value)<1 || Number(number.value)>4294967295){
      error.textContent="Enter a PID from 1 to 4294967295 in decimal or 0x hexadecimal form.";
      number.focus();
    }else return {computer:computer.value,pid:number.value};
  }
  async function load(offset=0){
    invalidate();
    const args=selection();
    if(!args) return;
    const request=pending=new AbortController();
    guide.hidden=true;
    status.textContent="Reading process events…";
    rows.setAttribute("aria-busy","true");
    try{
      const result=await fetch("pids?"+new URLSearchParams({...args,offset}),{signal:request.signal});
      if(!result.ok) throw Error("PID query failed");
      const response=await result.json();
      if(request.signal.aborted) return;
      render(response,args);
      data=response;
    }catch{
      if(request.signal.aborted) return;
      status.textContent="";
      error.textContent=anchor!=null?"Could not compare this record. Check its computer, PID and the case connection.":
        "Could not read PID history. Check the exact computer name, PID and case connection.";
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
  function reset(){
    anchor=null;
    computer.value=number.value="";
    invalidate();
    guide.hidden=false;
    computer.focus({preventScroll:true});
  }
  function move(step){
    if(!data) return;
    focusReviewPage(status,load(data.offset+step*data.limit));
  }
  rows.onclick=event=>{
    const button=event.target.closest("button");
    if(!button || !data) return;
    const {pidRecord,pidBoot}=button.dataset;
    if(pidRecord!=null) inspect(data.records[pidRecord].id);
    else if(pidBoot!=null) inspect(data.records[pidBoot].boot_id);
  };
  form.onsubmit=event=>{event.preventDefault();load();};
  form.oninput=()=>{invalidate();guide.hidden=false;};
  form.onreset=event=>{event.preventDefault();reset();};
  $("pidSelected").onclick=()=>inspect(anchor);
  $("pidClearAnchor").onclick=()=>{
    if(!data){reset();return;}
    anchor=null;
    computer.value=data.computer;
    number.value=String(data.pid);
    load();
    computer.focus({preventScroll:true});
  };
  $("pidExample").onclick=()=>{computer.value="demo.invalid";number.value="3280";load();};
  $("pidPrev").onclick=()=>move(-1);
  $("pidNext").onclick=()=>move(1);
  $("pidBack").onclick=()=>{invalidate();$("processes").click();};
  window.openPidHistory=(eventId=null)=>{
    page("pids");
    $("pidExample").hidden=!info?.demo;
    const hosts=Array.from($("treeHost").options).slice(0,128).filter(option=>validComputer(option.value));
    $("pidComputers").replaceChildren(...hosts.map(option=>new Option(option.value,option.value)));
    if(eventId==null) reset();
    else{
      anchor=eventId;
      computer.value=number.value="";
      guide.hidden=true;
      load();
    }
  };
})();
