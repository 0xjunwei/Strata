"use strict";

(() => {
  const root=$("taskView");
  root.innerHTML=
    '<div class="heading"><h1>Scheduled tasks</h1><div class="exports" id="taskExports" hidden>'+
    '<a id="taskCSV" download="task-evidence.csv">Export CSV</a><a id="taskJSON" download="task-evidence.json">Export JSON</a></div></div>'+
    '<p id="taskIntro">Compare task files, Registry keys and Windows events by name. Check the computer and task instance before linking activity.</p>'+
    '<form id="taskFilters">'+
    '<label>Search task evidence<input type="search" id="taskSearch" maxlength="512" placeholder="Task, program, trigger, host or PID" spellcheck="false"></label>'+
    '<label>Evidence to review<select id="taskScope">'+
    '<option value="">All task names</option><option value="started">Recorded task start</option>'+
    '<option value="processes">Process creation recorded</option><option value="failures">Start or action failure</option>'+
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
    '<span id="taskInstance" hidden></span><button id="taskClear" aria-describedby="taskInstance" hidden>Clear instance</button></div></div>'+
    '<section id="taskInstanceReview" aria-labelledby="taskInstanceHeading" hidden></section>'+
    '<div class="taskStats"><strong role="status" id="taskStatus" tabindex="-1"></strong>'+
    '<button id="taskToggle" aria-expanded="false" aria-controls="taskCoverage">Coverage</button></div>'+
    '<div id="taskCoverage" hidden></div><p id="taskError" role="alert"></p><div id="taskRows"></div>'+
    '<div class="pager" id="taskPages" hidden><button id="taskPrev">Previous</button><span id="taskRange"></span><button id="taskNext">Next</button></div>'+
    '<p class="taskFoot">Open a row to inspect the source. Exports include every record in the selected task groups across all pages.</p>';
  const rows=$("taskRows"), search=$("taskSearch"), scope=$("taskScope"), sort=$("taskSort");
  const detail=$("taskDetail"), origin=$("taskOrigin"), status=$("taskStatus"), error=$("taskError");
  const coverage=$("taskCoverage"), toggle=$("taskToggle"), pager=$("taskPages"), downloads=$("taskExports");
  let result=null, current=null, instance=null, previous=null, beforeFollow=null, version=0, timer, lookup=0;
  const count=(n,label)=>num(n)+" "+label+(n===1?"":"s");
  const field=x=>'<bdi>'+esc(x)+'</bdi>';
  const time=t=>t?'<time datetime="'+esc(t)+'" title="'+esc(t)+'">'+reviewTime(t)+'</time>':"—";
  const label={XML:"Task file",Tree:"TaskCache · Tree",Tasks:"TaskCache · Tasks",Scheduler:"Task Scheduler",Security:"Security"};
  const head=names=>'<div class="taskRow taskHead">'+names.map(x=>'<span>'+x+'</span>').join("")+'<span></span></div>';
  const arrow='<span aria-hidden="true" class="taskArrow">›</span>';

  // Keep each trigger intact. A task's Enabled setting and the individual
  // trigger state refer to different parts of the definition.
  const triggerNames=new Map([
    ["BootTrigger","At startup"],["RegistrationTrigger","On registration"],
    ["IdleTrigger","On idle"],["TimeTrigger","Time"],["EventTrigger","On event"],
    ["LogonTrigger","At logon"],["SessionStateChangeTrigger","Session change"],
    ["CalendarTrigger","Calendar"],["WnfStateChangeTrigger","WNF state change"]
  ]);
  function elapsed(raw,seconds){
    if(!Number.isSafeInteger(seconds) || seconds<1) return raw;
    const parts=[];
    for(const [size,unit] of [[86400,"day"],[3600,"hour"],[60,"minute"],[1,"second"]]){
      if(seconds>=size) parts.push(count(Math.floor(seconds/size),unit));
      seconds%=size;
    }
    return parts.join(" ")+" · "+raw;
  }
  function scheduleFields(s){
    const fields=[];
    function add(label,value){
      if(value!=null && value!=="") fields.push([label,value]);
    }
    if(s.pattern){
      const scale=s.pattern==="Weekly"?"week":s.pattern==="Daily"?"day":null;
      add("Calendar",scale && Number.isSafeInteger(s.every) && s.every>1?
        "Every "+count(s.every,scale):s.pattern);
    }
    for(const [key,label] of [["months","Months"],["days_of_month","Days of month"],
        ["weeks_of_month","Week positions"],["weekdays","Weekdays"]]){
      if(Array.isArray(s[key]) && s[key].length<=32 && s[key].every(v=>typeof v==="string"))
        add(label,s[key].join(", "));
    }
    for(const key of ["start","end"]){
      if(!s[key]) continue;
      const label=key==="start"?"Start boundary":"End boundary";
      const basis=s[key+"_basis"];
      add(label,s[key]+(basis==="Local"?" · Local time, offset unknown":""));
      if(basis==="Offset") add(label+" (UTC)",s[key+"_utc"]);
    }
    add("Repeat every",elapsed(s.interval,s.interval_seconds));
    if(s.duration_omitted) add("Repeat duration","Not specified");
    else add("Repeat duration",elapsed(s.duration,s.duration_seconds));
    if(typeof s.stop_at_end==="boolean") add("Stop at duration end",s.stop_at_end?"Yes":"No");
    add("Delay",elapsed(s.delay,s.delay_seconds));
    add("Random delay",elapsed(s.random_delay,s.random_delay_seconds));
    if(Array.isArray(s.notes)) add("Parser notes",s.notes.join(" "));
    return fields;
  }
  function triggers(data){
    const entries=data["Trigger schedules"];
    return Array.isArray(entries) && entries.length<=64 && entries.every(s=>
      s && typeof s==="object" && typeof s.type==="string" && Number.isSafeInteger(s.number))?entries:[];
  }
  window.taskTriggerGroups=data=>triggers(data).map(s=>[
    "Configured trigger "+s.number,[["Trigger type",s.type],["Trigger enabled",s.enabled??"Not specified"],...scheduleFields(s)]
  ]);
  function configuration(data){
    const entries=triggers(data);
    if(!entries.length){
      return data.Triggers?.length && !("Trigger schedules" in data)?
        '<p class="taskOlder">Only trigger types are available. Reimport the task file to inspect its schedule.</p>':"";
    }
    function item(s){
      const name=triggerNames.get(s.type) || s.type;
      const fields=scheduleFields(s);
      const detail=([k,v])=>{
        const wide=k.includes("boundary") || ["Parser notes","Months","Days of month","Weekdays","Week positions"].includes(k);
        return '<dt'+(wide?' class="taskWide"':'')+'>'+esc(k)+'</dt><dd>'+field(v)+'</dd>';
      };
      return '<div class="taskTrigger"><div><strong>Trigger '+esc(s.number)+' · '+field(name)+'</strong>'+
        '<span>Trigger enabled · '+(s.enabled===true?"Yes":s.enabled===false?"No":"Not specified")+'</span></div>'+
        (fields.length?'<dl>'+fields.map(detail).join("")+'</dl>':"")+'</div>';
    }
    const more=entries.length-3;
    return '<section class="taskPlan" aria-label="Configured triggers">'+
      '<h3>Configured triggers</h3>'+entries.slice(0,3).map(item).join("")+
      (more>0?'<details><summary>'+count(more,"additional trigger")+'</summary>'+
        entries.slice(3).map(item).join("")+'</details>':"")+'</section>';
  }

  function requestNote(r){
    const notes=[];
    if(r.origin==="Scheduler" && ["107","110","153","322","324","325"].includes(String(r.details["Event ID"]))) notes.push(r.meaning);
    if(r.details["Task fields omitted"]) notes.push("Omitted · "+r.details["Task fields omitted"]);
    return notes.join(" ");
  }

  function cautions(g){
    return [g.unnamed?"Missing task path":"",g.uri_mismatch?"File path and URI differ":"",
      g.name?.endsWith(" ")?"Task name ends in a space":"",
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
      '<span>'+count(g.events,"event")+(g.events?'<small>'+count(g.starts,"task start")+'</small>':'')+
      (g.failures?'<small class="taskNotice">'+count(g.failures,"failure event")+'</small>':'')+'</span>'+
      '<span>'+time(g.latest)+'</span>'+arrow+'</button>';
  }
  function content(r){
    const d=r.details;
    if(r.origin==="XML"){
      const enabled=d.Enabled===false?"Task disabled":d.Enabled===true?"Task enabled":"";
      const actions=Array.isArray(d.Actions)?d.Actions.join(", "):"";
      const types=!triggers(d).length && Array.isArray(d.Triggers)?d.Triggers.join(", "):"";
      return [actions==="Exec"?"Configured program":actions||"Task definition",r.executable || (Array.isArray(d["COM class IDs"])?d["COM class IDs"].join(", "):""),
        r.identity || "Principal unavailable",[enabled,d.Hidden===true?"Hidden":"",types.replace(/([a-z])([A-Z])/g,"$1 $2")].filter(Boolean).join(" · ")];
    }
    if(r.origin==="Tree" || r.origin==="Tasks"){
      return [r.origin==="Tree"?"Name to ID":"ID to path",r.guid || "ID unavailable",r.view || "Registry snapshot",
        d["Key last write (UTC)"]?"Key write · "+d["Key last write (UTC)"]:
          d["Key last write FILETIME status"]?"Key write · "+d["Key last write FILETIME status"]:"Key time unavailable"];
    }
    const identifier=d["Event ID"]?"Event "+d["Event ID"]+" · Record "+(exactRecordId(d,r.locator)??"—"):"";
    const pid=r.pid?"Process ID "+r.pid:d.EnginePID?"Engine PID "+d.EnginePID:"";
    return [r.action,[identifier,pid,r.executable,r.result!=null?"Result "+r.result:""].filter(Boolean).join(" · "),
      r.host||"Computer unavailable",r.identity];
  }
  function record(r,i){
    const [title,description,primary,secondary]=content(r);
    const canFollow=!instance && r.host && !r.host_warning;
    function instanceButton(key,guid,role){
      if(!canFollow || !guid) return "";
      const label=role==="Queued"?"Follow queued instance":role==="Running"?"Follow running instance":"Follow instance";
      return '<button class="taskFollow" data-'+key+'="'+i+'" title="'+esc(guid)+'" aria-label="'+
        esc(label+" "+guid+" on "+r.host+" · Case row "+r.id)+'">'+label+'</button>';
    }
    const shared=r.instance && r.instance===r.running_instance;
    let button=instanceButton("follow",r.instance,shared?"Instance":r.instance_role);
    if(!shared) button+=instanceButton("running",r.running_instance,"Running");
    const roles=[];
    if(r.instance_role==="Queued") roles.push(["Queued",r.details.QueuedTaskInstanceId]);
    if(r.instance_role==="Running") roles.push(["Running",r.details.TaskInstanceId]);
    if(r.running_instance) roles.push(["Running",r.details.RunningTaskInstanceId]);
    const references=roles.map(([name,value])=>
      '<small class="taskReference">'+name+' · '+field(value)+'</small>').join("");
    if(r.pid && r.time && !r.host_warning) button+='<button class="taskFollow" data-check="'+i+'">Compare process records</button>';
    const reason=requestNote(r);
    const uri=r.origin==="XML" && r.details["URI mismatch"]===true && r.details["Declared URI"];
    const hasTime=r.origin==="Scheduler" || r.origin==="Security";
    const original=r.indexed_time && r.indexed_time!==r.time?
      '<small class="taskClock'+(r.time?'':' taskNotice')+'">'+(r.time?'Indexed time':'Unusable UTC')+
      ' · '+field(r.indexed_time)+'</small>':"";
    const path=String(r.artifact_path||"").replace(/\//g,"\\").replace(/^\\/,"");
    const expected=r.origin==="XML"?"Windows\\System32\\Tasks"+r.name:"Windows\\System32\\config\\SOFTWARE";
    const alternate=!hasTime && path.toLowerCase()!==expected.toLowerCase();
    return '<div class="taskEntry"><button type="button" data-record="'+i+'" class="taskRow">'+
      '<span><strong>'+esc(label[r.origin])+'</strong>'+(hasTime?(r.time?time(r.time):'<small>Undated event</small>'):'<small>Configuration</small>')+original+
        (alternate?'<small>Check source · '+field(r.artifact_path)+'</small>':'')+'</span>'+
      '<span><strong>'+field(title)+'</strong>'+(description?'<small>'+field(description)+'</small>':'')+
        (typeof uri==="string"?'<small class="taskNotice">Declared URI'+
          (uri.endsWith(" ")?" (ends in a space)":"")+' · '+field(uri)+'</small>':'')+
        (reason?'<small class="taskReason">'+esc(reason)+'</small>':'')+
        (r.host_warning?'<small class="taskNotice">'+esc(r.host_warning)+'</small>':'')+'</span>'+
      '<span>'+field(primary)+(secondary?'<small>'+field(secondary)+'</small>':'')+references+'</span>'+arrow+'</button>'+
      (r.origin==="XML"?configuration(r.details):"")+button+'</div>';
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
      '<p>'+count(c.processes,"Scheduler process record")+' · '+count(c.failures,"failure event")+' in named task groups. A task can have several failure events.</p>'+
      (limited?'<p class="taskNotice">'+count(limited,"Registry input")+' with partial or skipped replay. Check Recovery details.</p>':'')+
      (c.omitted?'<p>'+count(c.omitted,"record")+' outside these groups because of missing or invalid paths, unusable fields or conflicting event channels. Review the original timeline entries.</p>':'')+
      '<p>A Registry pair requires the same path and ID in one SOFTWARE hive. Missing records can reflect collection gaps, retention or parser limits. Reimport older sources to include additional triggers and failures.</p>';
  }
  toggle.onclick=()=>{coverage.hidden=!coverage.hidden;toggle.setAttribute("aria-expanded",String(!coverage.hidden));};

  function instanceReview(review){
    const panel=$("taskInstanceReview");
    if(!review?.total) return;
    const counts=[["Task starts",100,review.starts],["Task completions",102,review.completions],
      ["Action starts",200,review.action_starts],["Action completions",201,review.action_completions],
      ["Schedule triggers",107,review.schedule_requests],["Queued requests","324, 325",review.queued_requests],
      ["Already running",324,review.running_references],["Ignored requests",322,review.ignored]];
    panel.innerHTML='<h3 id="taskInstanceHeading">Scheduler records matching this instance ID</h3>'+
      '<dl>'+counts.map(([name,code,n])=>'<div><dt>'+name+' · '+code+'</dt><dd>'+num(n)+'</dd></div>').join("")+'</dl>'+
      '<p>Counts cover all matching pages. Triggers and queue records cannot establish a new start. Check action results before inferring success.</p>'+
      (review.notices.length?'<ul class="taskNotice">'+review.notices.map(t=>'<li>'+esc(t)+'</li>').join("")+'</ul>':"");
    panel.hidden=false;
    status.setAttribute("aria-describedby",panel.id);
  }

  function render(data,args){
    drawCoverage(data.coverage);
    const {total,offset,page_size:size}=data;
    rows.classList.toggle("taskRecords",!!current);
    if(current){
      const g=data.group;
      const totals=instance || origin.value?"Whole task group · ":"";
      $("taskName").textContent=g?.name || current;
      $("taskContext").textContent=g?totals+[count(g.xml,"task file"),count(g.tree+g.cache,"Registry key"),
        count(g.events,"event"),count(g.starts,"task start")].join("   ·   "):"No task group in this case.";
      const problems=g?cautions(g):[];
      $("taskCaution").hidden=!problems.length;
      $("taskCaution").textContent=problems.join(" · ");
      status.textContent=count(total,"record")+(instance?" matching this instance ID":"");
      instanceReview(data.instance_review);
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
    $("taskInstanceReview").hidden=true;
    status.removeAttribute("aria-describedby");
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
    status.textContent="Searching…";
  }
  async function load(offset=0,restore){
    invalidate();
    // The initiating button can disappear during paging, Back or Clear.
    // Restore the row only if the reviewer stayed on the loading status.
    if(restore){
      status.focus({preventScroll:true});
      status.scrollIntoView({block:"start"});
    }
    const request=version;
    const args=current?{task:current,origin:origin.value,...instance}:
      {q:search.value.trim(),scope:scope.value,sort:sort.value};
    try{
      const data=await api("tasks",{...args,offset});
      if(version!==request) return;
      result=data;
      render(data,args);
      if(restore && !root.hidden && document.activeElement===status){
        const target=rows.querySelector(restore) || status;
        target.focus({preventScroll:true});
        target.scrollIntoView({block:"nearest"});
      }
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
    beforeFollow=null;
    detail.hidden=!key;
    $("taskFilters").hidden=!!key;
    $("taskIntro").textContent=key?"Task files show configuration at collection. Follow a logged instance to compare its trigger, start and action result.":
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
    load(previous?.offset||0,previous?`[data-group="${previous.index}"]`:null);
  };
  $("taskClear").onclick=()=>{
    follow(null);
    if(beforeFollow) origin.value=beforeFollow.origin;
    load(beforeFollow?.offset||0,beforeFollow?.selector);
    beforeFollow=null;
  };
  rows.onclick=async event=>{
    const button=event.target.closest("button");
    if(!button || !result) return;
    if(button.hasAttribute("data-group")){
      const index=Number(button.dataset.group);
      previous={offset:result.offset,index};
      change(result.items[index].key);load();return;
    }
    if(button.hasAttribute("data-follow") || button.hasAttribute("data-running")){
      const running=button.hasAttribute("data-running");
      const index=Number(running?button.dataset.running:button.dataset.follow);
      const item=result.records[index];
      beforeFollow={origin:origin.value,offset:result.offset,selector:`[data-${running?"running":"follow"}="${index}"]`};
      follow({host:item.host,instance:running?item.running_instance:item.instance});
      load();
      $("taskClear").focus({preventScroll:true});
      $("taskClear").scrollIntoView({block:"center"});
      return;
    }
    const r=result.records[Number(button.dataset.record ?? button.dataset.check)], token=++lookup;
    try{
      const entry=await api("record",{id:r.id});
      if(token===lookup && button.isConnected && !root.hidden){
        show(entry);
        if(button.hasAttribute("data-check")) $("processComparison").focus();
      }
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
    load(result.offset+step*result.page_size,current?"button[data-record]":"button[data-group]");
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

// Keep the comparison in the record dialog so it also works for ungrouped events.
(() => {
  const panel=document.createElement("section");
  panel.id="processComparison";
  panel.tabIndex=-1;
  panel.setAttribute("aria-label","Scheduler process comparison");
  panel.hidden=true;
  $("noteTools").before(panel);
  let revision=0;
  const pathLabels={match:"Same absolute path",mismatch:"Different absolute paths",
    missing:"Path unavailable",unresolved:"No full path comparison"};
  window.compareTaskProcess=async (record,details,context)=>{
    const token=++revision;
    panel.hidden=true;
    panel.replaceChildren();
    panel.onclick=null;
    if(context?.anchor){
      const {anchor,restore}=context;
      panel.hidden=false;
      const back=document.createElement("button");
      back.textContent="← Return to Scheduler event · Case row "+anchor.id;
      back.onclick=()=>{show(anchor,{restore});panel.focus();};
      panel.append(back);
      return;
    }
    if(record.kind!=="Windows events" || record.action!=="Task process created" ||
       String(details.Provider).toLowerCase()!=="microsoft-windows-taskscheduler" || details["Event ID"]!==129) return;
    panel.hidden=false;
    const reason="The process record has no task instance GUID. Compare the host, child PID, path and time independently.";
    if(!details.ProcessID || !details.Computer || !record.time){
      panel.textContent="A comparison requires the original computer, process ID and timestamp. "+reason;
      return;
    }
    panel.textContent="Checking nearby process records…";
    try{
      const data=await api("task-process",{id:record.id});
      if(token!==revision) return;
      const a=data.anchor, n=data.candidates.length;
      const conflicts=data.conflicts||[];
      const clocks=r=>{
        const lines=["Logged UTC · "+r.time];
        if(r.system_time_raw) lines.push("SystemTime · "+r.system_time_raw);
        if(r.creation_filetime) lines.push("Creation FILETIME · "+r.creation_filetime);
        if(r.creation_status) lines.push(r.creation_status);
        if(r.event_time_raw) lines.push("Sysmon UtcTime · "+r.event_time_raw);
        if(r.event_time_status) lines.push(r.event_time_status);
        return lines.map(line=>'<small>'+esc(line)+'</small>').join("");
      };
      const source=r=>reviewSource({...r,observed:r.image,event:{
        Computer:r.computer,Channel:r.channel,Provider:r.provider,"Event ID":r.event_id,
        "Logged UTC":r.time,"PID field":r.pid_field,"Recorded PID":r.pid_raw,"Process GUID":r.guid_raw
      }});
      const link=(r,title)=>'<button data-source="'+esc(r.id)+'">'+esc(title)+clocks(r)+
        '<small>'+esc(r.locator)+' · Case row '+esc(r.id)+'</small></button>'+source(r);
      panel.innerHTML='<h3>Nearby process records · ±'+esc(data.window_seconds)+' seconds</h3>'+
        '<p><bdi>'+esc(a.computer)+'</bdi> · PID '+esc(a.pid)+' · '+esc(a.time)+'</p>'+
        '<p class="processPath"><bdi>'+esc(a.image||"Image path unavailable")+'</bdi></p>'+
        source(a)+(data.notice?'<p class="taskNotice">'+esc(data.notice)+'</p>':'')+
        (n?'<strong>'+num(n)+(n===1?' candidate':' candidates')+'</strong>':
          '<strong>No supported candidates in the records checked.</strong>')+
        data.candidates.map((r,i)=>'<button data-candidate="'+i+'"><span><b>'+esc(r.event_id===1?"Sysmon 1":"Security 4688")+
          '</b> · '+esc(r.delta_seconds)+' s · '+esc(pathLabels[r.path_status])+'</span><bdi>'+esc(r.image||"Image path unavailable")+
          '</bdi>'+clocks(r)+'<small>'+esc(r.locator)+' · Case row '+esc(r.id)+'</small></button>'+source(r)).join("")+
        (conflicts.length?'<details class="taskBoundaries"><summary>Conflicts and unresolved order · '+num(conflicts.length)+'</summary>'+
          conflicts.map(({record:r,boundary,reason})=>'<div class="taskConflict"><strong>'+esc(reason)+'</strong>'+
            link(r,"Process creation · "+r.delta_seconds+" s")+
            link(boundary,"Check boundary · "+boundary.provider+" "+boundary.event_id)+'</div>').join("")+'</details>':"")+
        '<p class="comparisonNote">Event 129 has no instance GUID. '+esc(data.limitation)+'</p>';
      const buttons=Array.from(panel.querySelectorAll("[data-candidate],[data-source]"));
      const rowId=btn=>btn.dataset.source ?? String(data.candidates[Number(btn.dataset.candidate)].id);
      const restore=context?.restore, previous=buttons[restore?.index];
      if(previous && rowId(previous)===restore.id && document.activeElement===panel){
        const group=previous.closest(".taskBoundaries");
        if(group) group.open=true;
        previous.focus();
      }
      panel.onclick=async e=>{
        const btn=e.target.closest("[data-candidate],[data-source]");
        if(!btn || token!==revision) return;
        btn.disabled=true;
        try{
          const id=rowId(btn);
          const candidate=await api("record",{id});
          if(token===revision && $("record").open){
            show(candidate,{anchor:record,restore:{index:buttons.indexOf(btn),id}});
            panel.querySelector("button").focus();
          }
        }catch{
          if(token===revision){
            const note=panel.querySelector(".comparisonNote");
            note.setAttribute("role","alert");
            note.textContent="The record could not be opened. Check the case connection. "+data.limitation;
            btn.disabled=false;
            btn.focus();
          }
        }finally{btn.disabled=false;}
      };
    }catch{
      if(token===revision) panel.textContent="Could not compare the process records. Verify the channel, computer, process ID and timestamp. "+reason;
    }
  };
})();
