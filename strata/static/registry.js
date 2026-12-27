"use strict";

// Registry observations are undated. Use the timeline query and export paths so
// the same filters, source locators and case row IDs survive the review.
(() => {
  const root=$("registryView");
  const views=[
    {kind:"Registry startup", title:"Startup", cols:["Entry and program","Scope"],
     placeholder:"Value name, program, user folder or key…", field:"Scope", options:["Machine","User"],
     note:"Run and RunOnce entries show what was configured at sign-in. Check process records for execution.",
     missing:"Include SOFTWARE or a user’s NTUSER.DAT to examine startup entries."},
    {kind:"Registry services", title:"Services & drivers", cols:["Service and program","Start mode"],
     placeholder:"Service name, image path, DLL or account…", field:"Start mode", options:["Automatic","Manual","Disabled","Boot","System"],
     note:"These settings come from the selected SYSTEM control set. A start mode cannot establish whether a service ran.",
     missing:"Include SYSTEM to review the selected control set."},
    {kind:"Registry profiles", title:"Profiles", cols:["Profile directory","Security identifier"],
     placeholder:"Profile directory, SID or key…", field:"", options:[],
     note:"ProfileList associates a security identifier with a directory. Verify sign-ins using separate logon records.",
     missing:"Include SOFTWARE to review the ProfileList mappings."}
  ];
  root.innerHTML='<div class="heading"><h1>Registry</h1><div class="exports" id="regExports" hidden>'+
    '<a id="regCsv" download="registry.csv">Export CSV</a><a id="regJson" download="registry.json">Export JSON</a></div></div>'+
    '<div class="regViews" role="group" aria-label="Registry artifacts" id="regViews"></div>'+
    '<p id="regNote"></p>'+
    '<form id="regFilters" autocomplete="off">'+
      '<label class="regFind">Search records<input type="search" maxlength="512" id="regQuery" spellcheck="false"></label>'+
      '<label id="regFilterLabel"><span id="regField"></span><select id="regSubset" aria-label="Filter records"></select></label>'+
      '<label>Order by<select id="regSort"><option value="name">Name</option><option value="modified">Latest key change</option></select></label>'+
      '<button type="button" id="regReset">Reset</button></form>'+
    '<div id="regRecovery" hidden></div><div id="regIssues" hidden></div><div id="regCount" role="status" tabindex="-1"></div>'+
    '<div id="regRows"></div><div id="regPages" class="pager" hidden>'+
      '<button id="regBack">Previous</button><span id="regRange"></span><button id="regNext">Next</button></div>'+
    '<p class="regFoot">The last write applies to the whole key. It cannot date an individual value or a launch. '+
    'Program arguments are omitted.</p>';
  let view, result, request=0, timer;
  const sources=v=>info.sources.filter(s=>s.kind===v.kind);
  const total=v=>sources(v).reduce((a,s)=>a+(Number.isSafeInteger(s.n)?s.n:0),0);
  const field=value=>'<bdi>'+esc(value)+'</bdi>';
  const sequence=n=>Number.isSafeInteger(n)?String(n):"unavailable";
  const quantity=(n,one,many=one+"s")=>Number.isSafeInteger(n)?num(n)+" "+(n===1?one:many):"Unavailable";
  const logs=r=>Array.isArray(r?.logs)?r.logs:[];
  const recovered=r=>r?.state==="replayed" || r?.state==="partial";
  const metrics=[
    ["changed","Fields differ"],["key_time_only","Key timestamp only"],
    ["main_only","Main only"],["replay_only","Replay only"],["unchanged","Unchanged"]
  ];
  const compared=c=>c?.state==="compared" && metrics.every(([key])=>Number.isSafeInteger(c[key]) && c[key]>=0);

  function counts(c,title,brief=false){
    const values=metrics.filter(([key])=>!brief || (key!=="unchanged" && c[key]>0));
    if(!values.length) return "";
    return '<div class="regComparison"><strong>'+esc(title)+'</strong>'+
      values.map(([key,name])=>'<span>'+name+' <b>'+num(c[key])+'</b></span>').join("")+'</div>';
  }
  function comparison(c){
    if(!c) return "";
    if(!compared(c)) return '<p><strong>Comparison unavailable</strong>'+
      (c.reason?' · '+field(c.reason):'')+'</p>';
    const summary=counts(c,"Main vs replay");
    const locators=Array.isArray(c.main_only_locators)?c.main_only_locators.slice(0,Math.min(20,c.main_only)):[];
    if(!locators.length) return summary;
    const shown=locators.length<c.main_only ? "First "+num(locators.length)+" of "+num(c.main_only) : num(c.main_only);
    return summary+'<details class="regLocators"><summary>Main-only record locators · '+shown+'</summary>'+
      '<ol>'+locators.map(path=>'<li><code>'+field(path)+'</code></li>').join("")+'</ol></details>';
  }
  function differences(comparisons,n){
    if(!comparisons.length) return "";
    const totals={};
    for(const [key] of metrics) totals[key]=comparisons.reduce((sum,c)=>sum+c[key],0);
    const scope=comparisons.length===n ? "" : " · "+num(comparisons.length)+" of "+num(n)+" sources";
    return counts(totals,"Main vs replay · Before filters"+scope,true);
  }

  function hash(label,value){
    return '<div class="regHash"><span>'+label+' SHA-256</span><code dir="ltr">'+esc(value || "Unavailable")+'</code></div>';
  }
  function logDetails(log){
    const state=["applied","ignored","rejected","unreadable"].includes(log.status)?
      log.status[0].toUpperCase()+log.status.slice(1):"Status unavailable";
    const facts=[state];
    if(log.status==="ignored" && log.size==null && !log.sha256) facts.push("Not read");
    else{
      facts.push(log.size==null?"Size unavailable":quantity(log.size,"byte"));
      facts.push(quantity(log.entries,"entry","entries")+" applied");
      if(log.first!=null || log.last!=null)
        facts.push("First sequence "+sequence(log.first),"Last sequence "+sequence(log.last));
    }
    return '<div class="regLog"><div><strong>'+field(log.name)+'</strong> · '+esc(facts.join(" · "))+'</div>'+
      (log.reason?'<p>'+field(log.reason)+'</p>':"")+hash("Log",log.sha256)+'</div>';
  }
  function hiveDetails(s){
    const r=s.registry;
    let label="Main hive only";
    if(!r) label+=" · No recovery data in this index";
    else if(r.state==="clean") label+=" · Clean";
    else if(r.state==="skipped") label+=" · Replay skipped";
    else if(r.state==="replayed") label="Replayed";
    else if(r.state==="partial") label="Partial replay";
    const range=recovered(r) && r.first!=null && r.last!=null ?
      ' · First '+sequence(r.first)+' · Last '+sequence(r.last) : "";
    return '<article class="regHive"><div class="regHiveHead"><strong>'+field(s.path)+'</strong>'+
      '<span>'+label+' · '+quantity(s.n,"record")+(s.bytes!=null?' · '+quantity(s.bytes,"byte"):"")+'</span></div>'+
      comparison(r?.comparison)+
      (r?.reason?'<p>'+field(r.reason)+'</p>':"")+
      (r?'<div class="regSequences">Hive sequences · Primary '+sequence(r.primary)+
        ' · Secondary '+sequence(r.secondary)+' · '+quantity(r.applied,"entry","entries")+' applied'+range+'</div>':"")+
      hash("Original hive",s.sha256)+
      (recovered(r) || r?.derived_sha256 ? hash("Recovered hive",r.derived_sha256) : "")+
      logs(r).map(logDetails).join("")+'</article>';
  }
  window.registryHiveDetails=hiveDetails;
  function recovery(inputs){
    const area=$("regRecovery"), n=inputs.length;
    area.hidden=!n;
    area.replaceChildren();
    if(!n) return;
    const main=n===1?"Main hive only":"Main hives only";
    if(inputs.every(s=>s.registry?.state==="clean" && !s.registry.comparison && !logs(s.registry).length)){
      area.textContent=main+" · "+quantity(n,"clean source");
      return;
    }
    const count=state=>inputs.filter(s=>s.registry?.state===state).length;
    const replay=count("replayed"), partial=count("partial"), skipped=count("skipped"), original=n-replay-partial;
    const older=inputs.filter(s=>!s.registry).length;
    const parts=[];
    if(older===n) parts.push("Main hives only • No recovery data in this index");
    else if(original===n) parts.push(main);
    else if(replay===n) parts.push("Replayed");
    else if(partial===n) parts.push("Partial replay");
    else{
      parts.push("Mixed views");
      if(original) parts.push(quantity(original,"main hive")+" only");
      if(replay) parts.push(num(replay)+" replayed");
      if(partial) parts.push(quantity(partial,"partial replay"));
    }
    if(older && older!==n) parts.push(quantity(older,"source")+" without recovery data");
    if(skipped) parts.push(skipped===n ? "Replay skipped" : "Replay skipped for "+quantity(skipped,"source"));
    const comparisons=inputs.map(s=>s.registry?.comparison).filter(compared);
    const hives=inputs.map(hiveDetails).join("");
    area.innerHTML='<details><summary><span><strong>'+esc(parts.shift())+'</strong> · '+
      esc([quantity(n,"source"),...parts].join(" · "))+'</span><span>Recovery details</span></summary>'+
      (comparisons.length ? '<p>Counts compare records before filtering. A row without a difference label may be unchanged or unavailable for comparison.</p>' :
        replay || partial ? '<p>Row labels identify the hive view. They do not show which values changed during replay.</p>' : "")+
      (n>2 ? '<div class="regSourceList" role="region" aria-label="Registry sources" tabindex="0">'+hives+'</div>' : hives)+
      '</details>'+differences(comparisons,n);
  }
  function row(record, i){
    const a=JSON.parse(record.details);
    let primary, secondary, detail, sub;
    if(view===views[0]){
      primary=a["Value name"];
      secondary=a["Image path"] || "Program path unavailable";
      detail=a.Scope;
      sub=record.action.replace(" entry","");
    }else if(view===views[1]){
      primary=a["Service name"];
      secondary=a["Image path"] || (a["Service DLL"] ? "Service DLL only" : "Program path unavailable");
      detail=a["Start mode"];
      sub=a["Service type"];
    }else{
      primary=a["Profile path"];
      detail=a["Profile SID"];
    }
    const time=a["Key last write (UTC)"];
    const issue=a["Key last write FILETIME status"];
    const extra=view===views[0] ? record.source : a["Service DLL"];
    const more=extra?'<small class="regExtra">'+(view===views[0]?"Hive ":"DLL ")+field(extra)+'</small>':"";
    const label=a["Registry view"], difference=a["Hive comparison"];
    const labels=[];
    if(label==="Replayed" || label==="Partial replay") labels.push(esc(label));
    if(["Fields differ","Key timestamp differs","Replay only"].includes(difference))
      labels.push('<b class="regRowDiff">'+esc(difference)+'</b>');
    const marker=labels.length ? '<span class="regRowView'+(label==="Partial replay"?' regPartial':'')+'">'+
      labels.join(" · ")+'</span>' : "";
    return '<button type="button" data-reg="'+i+'" class="regRow">'+
      '<span><strong>'+field(primary)+'</strong>'+marker+(secondary?'<small>'+field(secondary)+'</small>':"")+more+'</span>'+
      '<span class="regDetail">'+field(detail)+(sub?'<small>'+field(sub)+'</small>':"")+'</span>'+
      '<span class="regTime" title="'+esc(time || issue || "No key timestamp")+'"><span>Key write · UTC </span>'+
      (time?reviewTime(time):issue?esc(issue):"Unavailable")+'</span><span class="regArrow" aria-hidden="true">›</span></button>';
  }
  function invalidate(){
    clearTimeout(timer);
    ++request;
    result=null;
    $("regExports").hidden=$("regPages").hidden=true;
    $("regRows").replaceChildren();
    $("regCount").textContent="Searching…";
  }
  async function search(offset=0){
    invalidate();
    const id=request;
    const args={kind:view.kind,registry_sort:$("regSort").value};
    const query=$("regQuery").value.trim();
    if(query) args.registry_q=query;
    if(view.field && $("regSubset").value) args.registry_filter=$("regSubset").value;
    try{
      const data=await api("timeline",{...args,offset});
      if(id!==request) return;
      result=data;
      const n=data.total;
      if(n===0){
        const inputs=sources(view), missing=!inputs.length;
        const mainOnly=!total(view) && inputs.some(s=>compared(s.registry?.comparison) && s.registry.comparison.main_only);
        $("regCount").textContent=missing ? "No indexed source for this view" :
          total(view) ? "No matching records" : "No entries indexed in this view";
        $("regRows").innerHTML='<p class="regEmpty">'+esc(missing?view.missing+
          " Older cases need a fresh import into a new case.":total(view)?"Clear the filters or try another value.":
          mainOnly?"Open Recovery details to review records found only in the main hive.":
          "Check Evidence coverage for read errors or missing keys before drawing a conclusion.")+'</p>';
        return;
      }
      $("regCount").textContent=num(n)+(n===1?" record":" records")+" · Exports include all matches";
      $("regRows").innerHTML='<div class="regRow regHeader"><span>'+esc(view.cols[0])+'</span><span>'+
        esc(view.cols[1])+'</span><span>Key last write · UTC</span></div>'+data.records.map(row).join("");
      const params=new URLSearchParams(args);
      $("regCsv").href="timeline.csv?"+params;
      $("regJson").href="timeline.json?"+params;
      $("regExports").hidden=false;
      $("regPages").hidden=n<=data.page_size;
      $("regRange").textContent=num(offset+1)+"–"+num(offset+data.records.length)+" of "+num(n);
      $("regBack").disabled=offset===0;
      $("regNext").disabled=offset+data.records.length>=n;
    }catch{
      if(id===request) $("regCount").textContent="Registry search failed. Check the case and try again.";
    }
  }
  function choose(index){
    view=views[index];
    $("regRows").classList.toggle("regProfiles",view===views[2]);
    for(const [i,button] of [...$("regViews").children].entries()){
      button.setAttribute("aria-pressed",String(i===index));
    }
    $("regNote").textContent=view.note;
    $("regQuery").value="";
    $("regQuery").placeholder=view.placeholder;
    $("regFilterLabel").hidden=!view.field;
    $("regField").textContent=view.field;
    $("regSubset").setAttribute("aria-label",view.field || "Filter records");
    $("regSubset").replaceChildren(new Option("All",""),...view.options.map(o=>new Option(o,o)));
    const inputs=sources(view);
    recovery(inputs);
    const issues=inputs.reduce((a,s)=>a+(Number.isSafeInteger(s.issues)?s.issues:0),0);
    const pending=inputs.some(s=>!recovered(s.registry) && s.issues && String(s.warnings).includes("pending transactions"));
    const notices=[];
    if(inputs.some(s=>s.registry?.state==="partial"))
      notices.push("Partial replay · The logs start beyond the hive counter. Check the main hive before drawing conclusions.");
    if(pending) notices.push("Pending transactions may leave recent changes out of the main hive.");
    if(issues) notices.push("Check "+quantity(issues,"source warning")+" in Evidence coverage.");
    $("regIssues").hidden=!notices.length;
    $("regIssues").textContent=notices.join(" ");
    search();
  }
  $("registry").onclick=async()=>{
    page("registry");
    if(view) return;
    if(!info) info=await api("summary");
    if(view) return;
    $("regViews").innerHTML=views.map((v,i)=>'<button type="button" data-view="'+i+'">'+esc(v.title)+
        ' <span>'+num(total(v))+'</span></button>').join("");
    choose(Math.max(0,views.findIndex(v=>total(v)>0)));
  };
  $("regViews").onclick=e=>{
    const b=e.target.closest("button");
    if(b) choose(Number(b.dataset.view));
  };
  $("regFilters").onsubmit=e=>{e.preventDefault();search();};
  $("regReset").onclick=()=>{$("regSort").value="name";choose(views.indexOf(view));};
  $("regQuery").oninput=()=>{invalidate();timer=setTimeout(()=>search(),240);};
  $("regSort").onchange=$("regSubset").onchange=()=>search();
  $("regRows").onclick=e=>{
    const b=e.target.closest("button");
    if(b && result) show(result.records[Number(b.dataset.reg)]);
  };
  function move(step){
    if(!result) return;
    focusReviewPage($("regCount"),search(result.offset+step*result.page_size));
  }
  $("regBack").onclick=()=>move(-1);
  $("regNext").onclick=()=>move(1);
})();
