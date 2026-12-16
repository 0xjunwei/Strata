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
    '<div id="regIssues" hidden></div><div id="regCount" role="status"></div>'+
    '<div id="regRows"></div><div id="regPages" class="pager" hidden>'+
      '<button id="regBack">Previous</button><span id="regRange"></span><button id="regNext">Next</button></div>'+
    '<p class="regFoot">The last write applies to the whole key. It cannot date an individual value or a launch. '+
    'STRATA reads the main hives without replaying transaction logs. Program arguments are omitted.</p>';
  let view, result, request=0, timer;
  const sources=v=>info.sources.filter(s=>s.kind===v.kind);
  const total=v=>sources(v).reduce((a,s)=>a+s.n,0);
  const field=value=>'<bdi>'+esc(value)+'</bdi>';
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
    const extra=view===views[0] ? record.source : a["Service DLL"];
    const more=extra?'<small class="regExtra">'+(view===views[0]?"Hive ":"DLL ")+field(extra)+'</small>':"";
    return '<button type="button" data-reg="'+i+'" class="regRow">'+
      '<span><strong>'+field(primary)+'</strong>'+(secondary?'<small>'+field(secondary)+'</small>':"")+more+'</span>'+
      '<span class="regDetail">'+field(detail)+(sub?'<small>'+field(sub)+'</small>':"")+'</span>'+
      '<span class="regTime" title="'+esc(time || "No key timestamp")+'"><span>Key write · UTC </span>'+
      (time?esc(stamp(time)):"Unavailable")+'</span><span class="regArrow" aria-hidden="true">›</span></button>';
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
        const missing=!sources(view).length;
        $("regCount").textContent=missing ? "No indexed source for this view" :
          total(view) ? "No matching records" : "No entries indexed in the supplied hives";
        $("regRows").innerHTML='<p class="regEmpty">'+esc(missing?view.missing+
          " Older cases need a fresh import into a new case.":total(view)?"Clear the filters or try another value.":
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
    const issues=inputs.reduce((a,s)=>a+s.issues,0);
    const pending=inputs.some(s=>s.issues && s.warnings.includes("pending transactions"));
    $("regIssues").hidden=!issues;
    $("regIssues").textContent=(pending?"Pending hive transactions may leave recent changes out of this view. ":"")+
      "Check "+num(issues)+(issues===1?" source warning":" source warnings")+" in Evidence coverage.";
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
    search(result.offset+step*result.page_size);
    $("regCount").scrollIntoView({block:"center"});
  }
  $("regBack").onclick=()=>move(-1);
  $("regNext").onclick=()=>move(1);
})();
