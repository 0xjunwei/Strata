"use strict";

(() => {
  const root=$("taskView");
  root.innerHTML=
    '<div class="heading"><h1>Scheduled tasks</h1><div class="exports" id="taskExports" hidden>'+
    '<a id="taskCSV" download="task-evidence.csv">Export CSV</a><a id="taskJSON" download="task-evidence.json">Export JSON</a></div></div>'+
    '<p id="taskIntro">Compare task files, Registry keys and Windows events by name. Check the computer and task instance before linking activity.</p>'+
    '<form id="taskFilters">'+
    '<label>Search task evidence<input type="search" id="taskSearch" maxlength="512" placeholder="Task, program, account, host or ID" spellcheck="false"></label>'+
    '<label>Evidence to review<select id="taskScope">'+
    '<option value="">All task names</option><option value="started">Recorded task start</option>'+
    '<option value="events_only">Event logs only</option><option value="xml_only">Task file only</option>'+
    '<option value="registry_only">Registry only</option><option value="unpaired">Unpaired Registry keys</option>'+
    '<option value="difference">Conflicting names or IDs</option><option value="without_xml">No task file</option>'+
    '<option value="without_events">No events</option><option value="multiple_hosts">Multiple computers</option></select></label>'+
    '<label>Order by<select id="taskSort"><option value="latest">Latest event</option><option value="name">Name A–Z</option>'+
    '<option value="count">Most records</option></select></label><button id="taskReset" type="button">Reset</button></form>'+
    '<div id="taskDetail" hidden><button id="taskBack">← Task names</button><h2 tabindex="-1" dir="auto" id="taskName"></h2>'+
    '<p id="taskContext"></p><p id="taskCaution" hidden></p>'+
    '<div class="taskTools"><label>Source<select id="taskOrigin"><option value="">All sources</option>'+
    '<option value="XML">Task file</option><option value="Tree">TaskCache · Tree</option>'+
    '<option value="Tasks">TaskCache · Tasks</option><option value="Scheduler">Task Scheduler</option>'+
    '<option value="Security">Security</option></select></label>'+
    '<span id="taskInstance" hidden></span><button id="taskClear" hidden>Clear instance</button></div></div>'+
    '<div class="taskStats"><strong role="status" id="taskStatus"></strong>'+
    '<button id="taskToggle" aria-expanded="false" aria-controls="taskCoverage">Coverage</button></div>'+
    '<div id="taskCoverage" hidden></div><p id="taskError" role="alert"></p><div id="taskRows"></div>'+
    '<div class="pager" id="taskPages" hidden><button id="taskPrev">Previous</button><span id="taskRange"></span><button id="taskNext">Next</button></div>'+
    '<p class="taskFoot">Open a row to inspect the source. Exports include every record in the selected task groups across all pages.</p>';
  const rows=$("taskRows"), search=$("taskSearch"), scope=$("taskScope"), sort=$("taskSort");
  const detail=$("taskDetail"), origin=$("taskOrigin"), status=$("taskStatus"), error=$("taskError");
  const coverage=$("taskCoverage"), toggle=$("taskToggle"), pager=$("taskPages"), downloads=$("taskExports");
  let result=null, current=null, instance=null, previous=null, version=0, timer, lookup=0;
  const count=(n,label)=>num(n)+" "+label+(n===1?"":"s");
  const field=x=>'<bdi>'+esc(x)+'</bdi>';
  const time=t=>t?'<time title="'+esc(t)+'">'+esc(String(t).slice(0,10))+' <span>'+
    esc(String(t).slice(11).replace(/Z$/,"").replace(/(\.\d*?)0+$/,"$1").replace(/\.$/,""))+'</span></time>':"—";
  const label={XML:"Task file",Tree:"TaskCache · Tree",Tasks:"TaskCache · Tasks",Scheduler:"Task Scheduler",Security:"Security"};
  const head=names=>'<div class="taskRow taskHead">'+names.map(x=>'<span>'+x+'</span>').join("")+'<span></span></div>';
  const arrow='<span aria-hidden="true" class="taskArrow">›</span>';

  function cautions(g){
    return [g.unnamed?"Missing task path":"",g.uri_mismatch?"File path and URI differ":"",
      g.shared_guid?"One Registry ID has multiple names":"",g.guid_mismatch?"Registry IDs differ":"",
      g.unpaired?"Unpaired Registry key":"",g.hosts>1?"Multiple computers":"",g.xml>1?"Multiple task files":""].filter(Boolean);
  }
  function group(g,i){
    const notes=cautions(g);
    const files=[g.xml?count(g.xml,"file"):"",g.tree+g.cache?count(g.tree+g.cache,"Registry key"):""].filter(Boolean);
    const secondary=g.events===g.n?"Event logs only":!g.events?"No events in case":"";
    const line=notes.length?notes.join(" · "):secondary;
    return '<button type="button" class="taskRow" data-group="'+i+'">'+
      '<span><strong>'+field(g.name)+'</strong>'+(line?'<small class="'+(notes.length?'taskNotice':'')+'">'+esc(line)+'</small>':'')+'</span>'+
      '<span>'+esc(files.join(" · ")||"—")+'</span>'+
      '<span>'+count(g.events,"event")+(g.events?'<small>'+count(g.starts,"task start")+'</small>':'')+'</span>'+
      '<span>'+time(g.latest)+'</span>'+arrow+'</button>';
  }
  function content(r){
    const d=r.details;
    if(r.origin==="XML"){
      const enabled=d.Enabled===false?"Disabled":d.Enabled===true?"Enabled":"";
      const actions=Array.isArray(d.Actions)?d.Actions.join(", "):"";
      const triggers=Array.isArray(d.Triggers)?d.Triggers.join(", "):"";
      return [actions==="Exec"?"Configured program":actions||"Task definition",r.executable || (Array.isArray(d["COM class IDs"])?d["COM class IDs"].join(", "):""),
        r.identity || "Principal unavailable",[enabled,d.Hidden===true?"Hidden":"",triggers.replace(/([a-z])([A-Z])/g,"$1 $2")].filter(Boolean).join(" · ")];
    }
    if(r.origin==="Tree" || r.origin==="Tasks"){
      return [r.origin==="Tree"?"Name to ID":"ID to path",r.guid || "ID unavailable",r.view || "Registry snapshot",
        d["Key last write (UTC)"]?"Key write · "+stamp(d["Key last write (UTC)"]):"Key time unavailable"];
    }
    const identifier=d["Event ID"]?"Event "+d["Event ID"]+" · Record "+(d["Record ID"]??"—"):"";
    return [r.action,[identifier,r.executable,r.result!=null?"Result "+r.result:""].filter(Boolean).join(" · "),
      r.host||"Computer unavailable",r.identity];
  }
  function record(r,i){
    const [title,description,primary,secondary]=content(r);
    const button=!instance && r.instance && r.host && r.host.length<=512?
      '<button class="taskFollow" data-follow="'+i+'" title="'+esc(r.instance)+'">Follow instance</button>':"";
    const hasTime=r.origin==="Scheduler" || r.origin==="Security";
    const path=String(r.artifact_path||"").replace(/\//g,"\\").replace(/^\\/,"");
    const expected=r.origin==="XML"?"Windows\\System32\\Tasks"+r.name:"Windows\\System32\\config\\SOFTWARE";
    const alternate=!hasTime && path.toLowerCase()!==expected.toLowerCase();
    return '<div class="taskEntry"><button type="button" data-record="'+i+'" class="taskRow">'+
      '<span><strong>'+esc(label[r.origin])+'</strong>'+(hasTime?time(r.time):'<small>Configuration</small>')+
        (alternate?'<small>Check source · '+field(r.artifact_path)+'</small>':'')+'</span>'+
      '<span><strong>'+field(title)+'</strong>'+(description?'<small>'+field(description)+'</small>':'')+'</span>'+
      '<span>'+field(primary)+(secondary?'<small>'+field(secondary)+'</small>':'')+'</span>'+arrow+'</button>'+button+'</div>';
  }
  function drawCoverage(c){
    const inputs=c.inputs, n=c.sources;
    const warnings=Object.values(inputs).reduce((total,s)=>total+s.warnings,0);
    const limited=inputs["Registry TaskCache"].limited;
    toggle.textContent="Coverage"+(warnings?" · "+count(warnings,"warning"):"");
    const line=(name,kind,summary)=>'<div><strong>'+name+'</strong><span>'+count(inputs[kind].count,"input")+
      ' · '+count(inputs[kind].warnings,"warning")+'</span><span>'+summary+'</span></div>';
    coverage.innerHTML='<p>Whole case, before filtering. Input warnings cover the full artifact family.</p>'+
      line("Task files","Task definitions",count(n.XML,"definition"))+
      line("SOFTWARE","Registry TaskCache",num(n.Tree)+" Tree · "+num(n.Tasks)+" Tasks")+
      line("Windows logs","Windows events",num(n.Scheduler)+" Scheduler · "+num(n.Security)+" Security")+
      (limited?'<p class="taskNotice">'+count(limited,"Registry input")+' with partial or skipped replay. Check Recovery details.</p>':'')+
      (c.omitted?'<p>'+count(c.omitted,"record")+' omitted because the task identity or event fields were unusable.</p>':'')+
      '<p>A Registry pair requires the same path and ID in one SOFTWARE hive. Missing records can reflect collection gaps, retention or parser limits. Reimport older cases to read task files and Registry keys.</p>';
  }
  toggle.onclick=()=>{coverage.hidden=!coverage.hidden;toggle.setAttribute("aria-expanded",String(!coverage.hidden));};

  function render(data,args){
    drawCoverage(data.coverage);
    const {total,offset,page_size:size}=data;
    rows.classList.toggle("taskRecords",!!current);
    if(current){
      const g=data.group;
      $("taskName").textContent=g?.name || current;
      $("taskContext").textContent=g?[count(g.xml,"task file"),count(g.tree+g.cache,"Registry key"),
        count(g.events,"event"),count(g.starts,"task start")].join("   ·   "):"No task group in this case.";
      const problems=g?cautions(g):[];
      $("taskCaution").hidden=!problems.length;
      $("taskCaution").textContent=problems.join(" · ");
      status.textContent=count(total,"record")+(instance?" in this instance":"");
      rows.innerHTML=total?head(["Source · UTC","Observation","Context"])+data.records.map(record).join(""):"";
    }else{
      status.textContent=count(total,"task group")+" · "+count(data.observations,"record");
      rows.innerHTML=total?head(["Task name","File and Registry","Windows logs","Latest event · UTC"])+data.items.map(group).join(""):"";
    }
    if(!total){
      const empty=!Object.values(data.coverage.sources).some(Boolean);
      rows.innerHTML='<p class="taskEmpty">'+(empty?"No matching task evidence in this case. Check Coverage for available sources.":
        "No results for these filters. Try another source or clear the filters.")+'</p>';
    }
    pager.hidden=total<=size;
    $("taskRange").textContent=num(offset+1)+"–"+num(Math.min(offset+size,total))+" of "+num(total);
    $("taskPrev").disabled=!offset;
    $("taskNext").disabled=offset+size>=total;
    $("taskCSV").href="tasks.csv?"+new URLSearchParams(args);
    $("taskJSON").href="tasks.json?"+new URLSearchParams(args);
    downloads.hidden=false;
  }

  function invalidate(){
    clearTimeout(timer);
    version++; lookup++; result=null;
    error.textContent="";
    downloads.hidden=pager.hidden=true;
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
    status.textContent="Searching…";
  }
  async function load(offset=0,restore){
    invalidate();
    const request=version;
    const args=current?{task:current,origin:origin.value,...instance}:
      {q:search.value.trim(),scope:scope.value,sort:sort.value};
    try{
      const data=await api("tasks",{...args,offset});
      if(version!==request) return;
      result=data;
      render(data,args);
      if(restore!=null && !root.hidden) rows.querySelector('[data-group="'+restore+'"]')?.focus();
    }catch{
      if(version===request) {status.textContent="Task review unavailable";error.textContent="Check the case and your filters, then try again.";}
    }finally{
      if(version===request) rows.removeAttribute("aria-busy");
    }
  }
  function follow(value){
    instance=value;
    $("taskInstance").hidden=$("taskClear").hidden=!value;
    $("taskInstance").textContent=value?value.host+" · "+value.instance:"";
    origin.value="";
  }
  function change(key){
    current=key;
    detail.hidden=!key;
    $("taskFilters").hidden=!!key;
    $("taskIntro").textContent=key?"Task settings can change over time. Check the event instance and action result before drawing conclusions.":
      "Compare task files, Registry keys and Windows events by name. Check the computer and task instance before linking activity.";
    follow(null);
    if(key){
      $("taskName").textContent=key;
      $("taskContext").textContent="";
      $("taskCaution").hidden=true;
      $("taskName").focus({preventScroll:true});
      window.scrollTo(0,0);
    }
  }
  $("taskBack").onclick=()=>{
    change(null);
    load(previous?.offset||0,previous?.index);
  };
  $("taskClear").onclick=()=>{follow(null);load();};
  rows.onclick=async event=>{
    const button=event.target.closest("button");
    if(!button || !result) return;
    if(button.hasAttribute("data-group")){
      const index=Number(button.dataset.group);
      previous={offset:result.offset,index};
      change(result.items[index].key);load();return;
    }
    if(button.hasAttribute("data-follow")){
      const {host,instance}=result.records[Number(button.dataset.follow)];
      follow({host,instance});load();detail.scrollIntoView({block:"start"});return;
    }
    const r=result.records[Number(button.dataset.record)], token=++lookup;
    try{
      const entry=await api("record",{id:r.id});
      if(token===lookup && button.isConnected && !root.hidden) show(entry);
    }catch{
      if(token===lookup) error.textContent="Could not load this source record. Try again.";
    }
  };
  $("taskFilters").onsubmit=event=>{event.preventDefault();load();};
  search.oninput=()=>{invalidate();timer=setTimeout(()=>load(),280);};
  origin.onchange=scope.onchange=sort.onchange=()=>load();
  $("taskReset").onclick=()=>{search.value=scope.value="";sort.value="latest";load();};
  function move(step){
    if(!result) return;
    load(result.offset+step*result.page_size);
    status.scrollIntoView({block:"start"});
  }
  $("taskPrev").onclick=()=>move(-1);
  $("taskNext").onclick=()=>move(1);
  $("tasks").onclick=()=>{page("tasks");if(!result) load();};
  window.openTasks=name=>{
    if($("record").open) $("record").close();
    page("tasks");previous=null;search.value=scope.value="";sort.value="latest";
    change(name);load();
  };
})();
