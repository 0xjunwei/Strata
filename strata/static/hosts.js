"use strict";

(() => {
  const root=$("hostView");
  root.innerHTML=
    '<div class="heading"><h1>Computer names</h1><div class="exports" id="hostExports" hidden>'+
      '<a id="hostCSV" download>Export CSV</a><a id="hostJSON" download>Export JSON</a></div></div>'+
    '<div class="hostTools"><form id="hostFilter" autocomplete="off">'+
      '<input type="search" aria-label="Search computer names" id="hostSearch" placeholder="Find a name…" spellcheck="false" autocapitalize="none">'+
      '<button type="reset" id="hostReset">Reset</button></form>'+
      '<div class="hostScopes" role="group" aria-label="View and export">'+
        '<button id="hostNames" aria-pressed="true">Recorded names <span id="hostNamesTotal"></span></button>'+
        '<button id="hostChanges" aria-pressed="false">Name changes <span id="hostChangesTotal"></span></button>'+
        '<button id="hostConfigured" aria-pressed="false">Configured names <span id="hostConfiguredTotal"></span></button></div></div>'+
    '<p id="hostHelp"></p><label id="hostLayoutFilter" hidden>Source layout '+
      '<select id="hostLayout"><option value="">All paths</option></select></label>'+
    '<div id="hostNotices" hidden></div><p id="hostError" role="alert"></p>'+
    '<div class="hostSummary" role="status"><strong id="hostStatus" tabindex="-1"></strong><span id="hostCounts"></span></div>'+
    '<div id="hostRows"></div><div class="pager" id="hostPager" hidden>'+
      '<button id="hostPrev">Previous</button><span id="hostRange"></span><button id="hostNext">Next</button></div>'+
    '<p id="hostLimit"></p>';
  const status=$("hostStatus"), rows=$("hostRows"), error=$("hostError"), search=$("hostSearch");
  const notices=$("hostNotices"), pager=$("hostPager"), downloads=$("hostExports");
  let scope="names", response=null, version=0, lookup=0, timer;

  function timestamp(value){
    if(!value) return '<span class="hostMissing">Unavailable</span>';
    const [day,part]=value.replace(/Z$/,"").split("T");
    return '<time datetime="'+esc(value)+'" title="'+esc(value)+'">'+esc(day)+' <span>'+esc(part)+'</span></time>';
  }
  function source(row){
    const full=row.source_layout && row.source.length<=100;
    const file=full?row.source:row.source.split(/[\\/]/).pop();
    const hive=row.system_hive;
    const detail=(key,value)=>value==null?"":'<span>'+esc(key)+'</span><code>'+esc(String(value))+'</code>';
    const replay=hive?Object.entries(hive).map(([key,value])=>
      key==="Applied Registry logs" && Array.isArray(value)?
        registryLogFields(value).map(([label,text])=>detail(label,text)).join(""):detail(key,value)).join(""):"";
    return '<details class="hostSource"><summary title="'+esc(row.source)+'">Source '+esc(row.source_id)+
      ' · <bdi>'+esc(file).replaceAll("/","/<wbr>")+'</bdi></summary><div>'+
      (full?"":'<bdi>'+esc(row.source).replaceAll("/","/<wbr>")+'</bdi>')+
      detail(hive?"Main hive SHA-256":"SHA-256",row.sha256||"Unavailable")+replay+'</div></details>';
  }
  function nameField(value){
    return value?'<strong><bdi>'+esc(value)+'</bdi></strong>':'<span class="hostMissing">Unavailable</span>';
  }
  function computer(row,index){
    return '<div class="hostComputer"><small>Recorded Computer</small>'+nameField(row.computer)+
      (validComputer(row.computer)?'<button type="button" data-host-name="'+index+
        '" title="Open indexed Windows events with this exact Computer name across all logs">View timeline ›</button>':"")+'</div>';
  }
  function observation(row,index){
    const range=row.min_record==null?"Record numbers unavailable":row.min_record===row.max_record?
      "Record "+esc(row.min_record):"Records "+esc(row.min_record)+"–"+esc(row.max_record);
    return '<div class="hostGrid hostRow">'+computer(row,index)+
      '<div class="hostEvents"><span>'+num(row.decoded)+' decoded</span><span>'+num(row.indexed)+' indexed</span></div>'+
      '<div class="hostTimes"><div><small>First</small>'+timestamp(row.first)+'</div>'+
        '<div><small>Last</small>'+timestamp(row.last)+'</div></div>'+
      '<div class="hostLog">'+range+source(row)+'</div></div>';
  }
  function change(row,index){
    return '<div class="hostGrid hostRow hostChange">'+computer(row,index)+
      '<div class="hostPayload"><div><small>Previous</small>'+nameField(row.previous)+'</div>'+
        '<div><small>→ New</small>'+nameField(row.current)+'</div></div>'+
      '<div class="hostLogged"><small>Logged · UTC</small>'+timestamp(row.time)+'</div>'+
      '<div class="hostLog"><button type="button" data-host-record="'+index+'">Record '+esc(row.record_id)+
        ' ›</button>'+source(row)+'</div></div>';
  }
  function setting(row,index){
    return '<div class="hostGrid hostRow hostSetting">'+
      '<div class="hostComputer"><small>Configured name</small>'+nameField(row.name)+'</div>'+
      '<div class="hostRole">'+esc(row.role)+'<span>'+esc(row.source_layout)+'</span></div>'+
      '<div class="hostSettingPath">'+esc(row.kind)+' · Undated'+
      (row.system_hive?' · '+esc(row.system_hive["Registry view"]):'')+
      '<code>'+esc(row.locator).replaceAll("\\","\\<wbr>")+'</code></div>'+
      '<div class="hostLog"><button type="button" data-host-record="'+index+'">Case record '+esc(String(row.id))+
        ' ›</button>'+source(row)+'</div></div>';
  }
  function render(data,args){
    const {total,offset,limit,source_count,name_count}=data;
    const names=scope==="names", configured=scope==="configured";
    $("hostNamesTotal").textContent=num(data.names_total);
    $("hostChangesTotal").textContent=num(data.changes_total);
    $("hostConfiguredTotal").textContent=num(data.configured_total);
    if(configured){
      const select=$("hostLayout");
      select.replaceChildren(new Option("All paths",""));
      for(const [name,count] of Object.entries(data.layouts)){
        if(count || args.layout===name) select.add(new Option(name+" ("+num(count)+")",name));
      }
      select.value=args.layout || "";
    }
    status.textContent=configured?num(total)+(total===1?" name setting":" name settings"):
      names?num(name_count)+(name_count===1?" distinct name":" distinct names"):
      num(total)+(total===1?" name change event":" name change events");
    $("hostCounts").textContent=configured?
      num(data.configuration_files)+(data.configuration_files===1?" configuration file in case":" configuration files in case"):
      num(source_count)+(source_count===1?" Windows log in case":" Windows logs in case");
    notices.innerHTML=data.notices.map(message=>'<p>'+esc(message)+'</p>').join("");
    notices.hidden=!data.notices.length;
    $("hostLimit").textContent=data.limitation;
    const header=configured?
      '<div class="hostGrid hostHead" aria-hidden="true"><span>Configured name</span><span>Role and layout</span><span>Source and location</span><span>Verification</span></div>':
      names?
      '<div class="hostGrid hostHead" aria-hidden="true"><span>Recorded Computer</span><span>Events</span><span>Observed · UTC</span><span>Record numbers and log</span></div>':
      '<div class="hostGrid hostHead hostChange" aria-hidden="true"><span>Recorded Computer</span><span>Reported change</span><span>Logged · UTC</span><span>EventLog 6011</span></div>';
    rows.innerHTML=total?header+data.records.map(configured?setting:names?observation:change).join(""):
      '<p class="hostEmpty">'+(args.q || args.layout?"No matches in this view. Try a shorter name or reset the search.":
        configured?"No supported name settings available.":
        names?"No recorded computer names available.":"No indexed EventLog 6011 records available.")+'</p>';
    pager.hidden=total<=limit;
    $("hostRange").textContent=num(offset+1)+"–"+num(Math.min(offset+limit,total))+" of "+num(total);
    $("hostPrev").disabled=offset===0;
    $("hostNext").disabled=offset+limit>=total;
    const params=new URLSearchParams(args);
    for(const format of ["csv","json"]){
      const link=$("host"+format.toUpperCase());
      link.href="hosts."+format+"?"+params;
      link.download=(configured?"configured-names":names?"computer-names":"computer-name-changes")+"."+format;
    }
    downloads.hidden=false;
  }
  function invalidate(){
    clearTimeout(timer);
    ++version;
    ++lookup;
    response=null;
    notices.hidden=pager.hidden=downloads.hidden=true;
    status.textContent="Reading computer names…";
    error.textContent=$("hostCounts").textContent=$("hostLimit").textContent="";
    $("hostNamesTotal").textContent=$("hostChangesTotal").textContent=$("hostConfiguredTotal").textContent="";
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
  }
  async function load(offset=0){
    invalidate();
    const request=version, names=scope==="names", args={scope,q:search.value.trim()};
    $("hostLayoutFilter").hidden=scope!=="configured";
    if(scope!=="configured") $("hostLayout").value="";
    else if($("hostLayout").value) args.layout=$("hostLayout").value;
    $("hostNames").setAttribute("aria-pressed",String(names));
    $("hostChanges").setAttribute("aria-pressed",String(scope==="changes"));
    $("hostConfigured").setAttribute("aria-pressed",String(scope==="configured"));
    $("hostHelp").textContent=scope==="configured"?
      "Layout describes the saved path. A collection may start anywhere. Even a volume root cannot establish the active name. Open a case record to verify the setting or add a note.":
      (names?
      "Each row shows one Computer name in one log. ":
      "EventLog 6011 reports the previous and new names separately from the Computer field. Search checks all three names. ")+
      "View timeline opens indexed Windows events with the exact recorded Computer name across all logs.";
    try{
      if(Array.from(args.q).length>255 || /[\p{C}\p{Zl}\p{Zp}]/u.test(args.q)){
        status.textContent="";
        error.textContent="Search with up to 255 printable characters.";
        return;
      }
      const data=await api("hosts",{...args,offset});
      if(request!==version) return;
      render(data,args);
      response=data;
    }catch{
      if(request!==version) return;
      status.textContent="Computer names unavailable";
      error.textContent="Check the search text and local case connection.";
    }finally{
      if(request===version) rows.removeAttribute("aria-busy");
    }
  }
  rows.onclick=async event=>{
    const button=event.target.closest("button");
    if(!button || !response) return;
    const {hostName,hostRecord}=button.dataset, request=++lookup;
    if(hostName!=null){
      focusComputer(response.records[hostName].computer);
      return;
    }
    error.textContent="";
    try{
      const record=await api("record",{id:response.records[hostRecord].id});
      if(request===lookup && button.isConnected && !root.hidden) show(record);
    }catch{
      if(request===lookup) error.textContent="Could not open the source record. Check the case connection.";
    }
  };
  function move(step){
    if(!response) return;
    focusReviewPage(status,load(response.offset+step*response.limit));
  }
  $("hostPrev").onclick=()=>move(-1);
  $("hostNext").onclick=()=>move(1);
  $("hostNames").onclick=()=>{scope="names";load();};
  $("hostChanges").onclick=()=>{scope="changes";load();};
  $("hostConfigured").onclick=()=>{scope="configured";load();};
  $("hostFilter").onsubmit=event=>{event.preventDefault();load();};
  $("hostLayout").onchange=()=>load();
  $("hostFilter").onreset=event=>{event.preventDefault();search.value="";$("hostLayout").value="";load();};
  search.oninput=()=>{invalidate();timer=setTimeout(()=>load(),300);};
  $("hosts").onclick=()=>{
    page("hosts");
    if(!response){
      if(!version && info?.sources.some(s=>["Windows computer names","Linux hostname","macOS computer names"].includes(s.kind)) &&
         !info.sources.some(s=>s.kind==="Windows events")) scope="configured";
      load();
    }
  };
  $("fromClock").onclick=()=>{
    page("hosts");
    search.value=$("clockHost").value;
    scope="names";
    load();
  };
})();
