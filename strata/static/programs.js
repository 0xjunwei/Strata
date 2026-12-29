"use strict";

(() => {
  const root=$("programView");
  const categories=["Process creation","Memory","Launch trace","Activity","Inventory","Configuration","Metadata"];
  const sources=["Sysmon","Security","Scheduler 129","Memory","Prefetch","PCA","BAM","DAM","UserAssist","Amcache","Startup","Services","Task XML"];
  const allLocations="All locations";
  root.innerHTML=
    '<div class="heading"><h1>Programs</h1><div class="exports" id="programExports" hidden>'+
      '<a id="programCsv" download="program-observations.csv">Export CSV</a>'+
      '<a id="programJson" download="program-observations.json">Export JSON</a></div></div>'+
    '<p id="programIntro">A name can match different files or computers. Several observations can describe one launch.</p>'+
    '<div id="programFocus" hidden><button type="button" id="programBack">← Program names</button>'+
      '<h2 id="programName" tabindex="-1" dir="auto"></h2></div>'+
    '<form id="programFilters" autocomplete="off">'+
      '<label class="programSearch"><span id="programSearchLabel">Search programs</span>'+
        '<input id="programQuery" type="search" spellcheck="false" maxlength="512" placeholder="Name, path, user, SID, host, SHA-1"></label>'+
      '<label>Evidence class<select id="programClass"></select></label>'+
      '<label>Source<select id="programSource"></select></label>'+
      '<label id="programOrder">Order by<select id="programSort"><option value="latest">Latest UTC</option>'+
        '<option value="name">Name A–Z</option><option value="count">Most observations</option></select></label>'+
      '<label id="programLocationLabel" hidden>Recorded location<select id="programLocation"></select></label>'+
      '<button type="button" id="programReset">Reset</button>'+
      '<details id="programDates"><summary>UTC range<span id="programDatesLabel"></span></summary>'+
        '<div><label>From (UTC)<input type="datetime-local" id="programStart" step="1"></label>'+
        '<label>To (UTC)<input type="datetime-local" id="programEnd" step="1"></label>'+
        '<button type="button" id="programClearDates">Clear dates</button></div>'+
        '<p>A time range excludes undated observations. Both endpoints include the full second.</p></details>'+
    '</form>'+
    '<div class="programStats"><strong role="status" id="programStatus" tabindex="-1"></strong>'+
      '<button id="programCoverageToggle" type="button" hidden aria-expanded="false" aria-controls="programCoverage"></button></div>'+
    '<div id="programCoverage" hidden></div>'+
    '<p role="alert" id="programError"></p>'+
    '<div id="programRows"></div>'+
    '<div id="programPages" class="pager" hidden><button id="programPrev" type="button">Previous</button>'+
      '<span id="programRange"></span><button id="programNext" type="button">Next</button></div>'+
    '<p class="programFoot" id="programFoot" hidden>Exports include all matching observations across pages. Open an observation to inspect its source record.</p>';

  const query=$("programQuery"), category=$("programClass"), source=$("programSource"), sort=$("programSort");
  const location=$("programLocation"), start=$("programStart"), end=$("programEnd"), rows=$("programRows");
  const status=$("programStatus"), coverage=$("programCoverage"), toggle=$("programCoverageToggle");
  category.replaceChildren(new Option("All classes",""),...categories.map(c=>new Option(c,c)));
  source.replaceChildren(new Option("All sources",""),...sources.map(s=>new Option(s,s)));
  let data=null, focus=null, request=0, timer, lookup=0, loaded=false;
  const field=value=>'<bdi>'+esc(value)+'</bdi>';
  const count=n=>Number.isSafeInteger(n) ? num(n) : "—";
  const amount=(n,label)=>count(n)+" "+label+(n===1?"":"s");
  const pathText=value=>esc(value).replace(/[\\/]/g,"$&<wbr>");
  const when=t=>'<time>'+reviewTime(t)+'</time>';
  function coverageInfo(result){
    const items=result.coverage;
    if(!items?.length || !toggle.hidden) return;
    toggle.hidden=false;
    toggle.textContent="Coverage · "+count(items.filter(c=>c.n).length)+" of "+count(items.length)+" sources"+
      (result.omitted?" · "+amount(result.omitted,"record")+" omitted":"");
    coverage.innerHTML='<p>Coverage includes the whole case before filtering. Sources can share an input family, so input and warning counts can repeat.</p>'+
      '<div class="programTable" role="region" aria-label="Program source coverage" tabindex="0"><table>'+
      '<thead><tr><th>Source</th><th>Evidence class</th><th>Input family</th><th>Inputs</th>'+
      '<th>Warnings</th><th>Partial replays</th><th>Observations</th></tr></thead><tbody>'+
      items.map(c=>'<tr><th scope="row">'+field(c.source)+'</th><td>'+field(c.category)+'</td><td>'+field(c.kind)+'</td>'+
        '<td>'+count(c.inputs)+'</td><td>'+count(c.issues)+'</td><td>'+count(c.partial)+'</td><td>'+count(c.n)+'</td></tr>').join("")+
      '</tbody></table></div>'+
      (result.channel_conflicts?'<p class="programWarning">'+amount(result.channel_conflicts,"record")+
        ' omitted because the log channel conflicts with the process provider. Check the original records in Case timeline.</p>':'')+
      (result.omitted>result.channel_conflicts?'<p>'+amount(result.omitted-result.channel_conflicts,"record")+
        ' omitted without a usable program field. This includes task definitions with only COM handlers.</p>':'')+
      '<p>Inventory and configuration alone cannot establish execution. Prefetch metadata includes undated slots and count-only records. Check candidate paths against process records.</p>'+
      '<p>Path counts distinguish exact spellings. Drive letters and device paths can refer to the same file. Multiple service or task targets can share a case row ID.</p>';
  }
  toggle.onclick=()=>{
    coverage.hidden=!coverage.hidden;
    toggle.setAttribute("aria-expanded",String(!coverage.hidden));
  };

  function program(item,i){
    const places=[];
    if(item.paths) places.push(amount(item.paths,"recorded path"));
    if(item.identifiers) places.push(amount(item.identifiers,"identifier observation"));
    if(item.bare) places.push(amount(item.bare,"name-only observation"));
    const bySource=sources.filter(s=>item.sources[s]).map(s=>
      '<span>'+esc(s)+' <b>'+count(item.sources[s])+'</b></span>').join("");
    return '<button class="programLine" type="button" data-item="'+i+'">'+
      '<span><strong>'+field(item.name)+'</strong><small>'+esc(places.join(" · ")||"Location unavailable")+'</small></span>'+
      '<span class="programSources">'+bySource+'</span>'+when(item.latest)+
      '<span class="programTotal">'+count(item.n)+'<span>'+(item.n===1?' observation':' observations')+'</span></span>'+
      '<span class="programArrow" aria-hidden="true">›</span></button>';
  }
  function observation(r,i){
    const identity=[r.role,r.identity].filter(Boolean).map(field).join(" · ");
    const host=[r.host,r.pid==null?null:"PID "+r.pid].filter(Boolean).map(field).join(" · ");
    const hive=r.artifact_path && (r.source==="UserAssist" ||
      (r.source==="Startup" && /ntuser\.dat$/i.test(r.artifact_path)))?
      '<span>Profile hive</span><small><bdi>'+pathText(r.artifact_path)+'</bdi></small>':"";
    const event={"Case record":r.id,"Time (UTC)":r.time,Computer:r.host,PID:r.pid,...r.event};
    const citation=reviewSource({observed:r.program,event,source:r.artifact_path,locator:r.locator,sha256:r.sha256,
      kind:r.source==="Services"?"Registry services":undefined,service:r.service});
    return '<article class="programObservation"><button type="button" class="programLine" data-observation="'+i+'">'+
      '<span><strong>'+field(r.source)+'</strong>'+when(r.time)+'</span>'+
      '<span><bdi class="programPath">'+pathText(r.program)+'</bdi><small>'+field(r.target_role || r.location_type)+
        (r.view?" · "+field(r.view):"")+'</small>'+
        (r.sha1?'<small>Amcache SHA-1 · '+field(r.sha1)+'</small>':'')+'</span>'+
      '<span>'+identity+(host && identity?'<small>'+host+'</small>':host||hive||(!identity?"—":""))+'</span>'+
      '<span><strong>'+field(r.category)+'</strong><small>'+field(r.meaning)+'</small></span>'+
      '<span class="programArrow" aria-hidden="true">›</span></button>'+citation+'</article>';
  }
  function render(result,args){
    const {total,offset,page_size:size}=result;
    const pageRows=focus?result.records:result.items;
    coverageInfo(result);
    if(focus){
      const choices=(result.locations||[]).map(l=>
        new Option(l.path+" · "+l.location_type+" · "+amount(l.n,"observation"),l.path));
      if(args.location && !choices.some(o=>o.value===args.location))
        choices.push(new Option(args.location+" · 0 observations",args.location));
      location.replaceChildren(new Option(allLocations,""),...choices);
      location.value=args.location || "";
      location.disabled=!choices.length;
    }
    status.textContent=focus?amount(total,"observation"):
      amount(total,"program name")+" · "+amount(result.observations,"observation");
    if(!total){
      const missing=result.coverage?.length && !result.coverage.some(c=>c.n);
      rows.innerHTML='<p class="programEmpty">'+(missing?
        'No program observations were indexed. Check coverage for missing sources or import warnings.':
        'No observations match these filters. Clear a filter or reset the search.')+'</p>';
      return;
    }
    const headers=focus?["Source · UTC","Reported target","Identity and context","Interpretation"]:
      ["Program and locations","Observations by source","Latest · UTC","Total"];
    rows.innerHTML='<div class="programLine programHead">'+headers.map(h=>'<span>'+esc(h)+'</span>').join("")+'</div>'+
      pageRows.map(focus?observation:program).join("");
    const endAt=offset+pageRows.length;
    $("programRange").textContent=count(offset+1)+"–"+count(endAt)+" of "+count(total);
    if(total>size) status.textContent+=" · Page "+count(Math.floor(offset/size)+1)+" of "+count(Math.ceil(total/size));
    $("programPrev").disabled=offset===0;
    $("programNext").disabled=endAt>=total;
    $("programPages").hidden=total<=size;
    const params=new URLSearchParams(args);
    $("programCsv").href="programs.csv?"+params;
    $("programJson").href="programs.json?"+params;
    $("programExports").hidden=$("programFoot").hidden=false;
  }
  function invalidate(){
    clearTimeout(timer);
    ++request;
    data=null;
    $("programError").textContent="";
    $("programExports").hidden=$("programPages").hidden=$("programFoot").hidden=true;
    rows.replaceChildren();
    rows.setAttribute("aria-busy","true");
    status.textContent="Searching…";
  }
  async function search(offset=0,restore){
    invalidate();
    const id=request, args={};
    if(query.value.trim()) args.q=query.value.trim();
    if(category.value) args.category=category.value;
    if(source.value) args.source=source.value;
    if(start.value) args.start=start.value;
    if(end.value) args.end=end.value;
    if(focus){
      args.program=focus.key;
      if(location.value) args.location=location.value;
    }else args.sort=sort.value;
    try{
      if(!start.validity.valid || !end.validity.valid ||
         (args.start && args.end && Date.parse(args.start+"Z")>Date.parse(args.end+"Z"))){
        $("programDates").open=true;
        status.textContent="Use whole UTC seconds and an end time at or after the start.";
        return;
      }
      const result=await api("programs",{...args,offset});
      if(id!==request) return;
      render(result,args);
      data=result;
      loaded=true;
      if(restore && !root.hidden){
        const index=result.items.findIndex(item=>item.key===restore);
        rows.querySelector('[data-item="'+index+'"]')?.focus();
      }
    }catch{
      if(id===request) status.textContent="Could not load program observations. Check the filters and try again.";
    }finally{
      if(id===request) rows.removeAttribute("aria-busy");
    }
  }

  function scope(item){
    focus=item?{key:item.key,restore:item.key,offset:data.offset,
      filters:[query.value,category.value,source.value,sort.value,start.value,end.value],
      dates:$("programDates").open}:null;
    $("programFocus").hidden=$("programLocationLabel").hidden=!focus;
    $("programOrder").hidden=!!focus;
    $("programSearchLabel").textContent=focus?"Search within this name":"Search programs";
    $("programReset").textContent=focus?"Clear filters":"Reset";
    $("programName").textContent=item?.name || "";
    location.replaceChildren(new Option(allLocations,""));
    location.disabled=true;
    rows.classList.toggle("programDetail",!!focus);
  }
  rows.onclick=async event=>{
    const button=event.target.closest("button");
    if(!button || !data) return;
    if(!focus){
      scope(data.items[Number(button.dataset.item)]);
      $("programName").focus({preventScroll:true});
      $("programFocus").scrollIntoView({block:"start"});
      search();
      return;
    }
    const record=data.records[Number(button.dataset.observation)], token=++lookup;
    $("programError").textContent="";
    button.setAttribute("aria-busy","true");
    try{
      const entry=await api("record",{id:record.id});
      if(token===lookup && button.isConnected && !root.hidden) show(entry);
    }catch{
      if(token===lookup && button.isConnected) $("programError").textContent="Could not open this source record. Try again.";
    }finally{button.removeAttribute("aria-busy");}
  };
  $("programBack").onclick=()=>{
    const {offset,restore,filters,dates}=focus;
    scope(null);
    [query.value,category.value,source.value,sort.value,start.value,end.value]=filters;
    $("programDates").open=dates;
    dateLabel();
    search(offset,restore);
  };
  function dateLabel(){
    const times=[];
    if(start.value) times.push("From "+stamp(start.value));
    if(end.value) times.push("To "+stamp(end.value));
    $("programDatesLabel").textContent=times.length?" · "+times.join(" · "):"";
  }
  function change(wait=0){
    dateLabel();
    if(wait){
      invalidate();
      timer=setTimeout(()=>search(),wait);
    }else search();
  }
  $("programFilters").onsubmit=e=>{e.preventDefault();change();};
  query.oninput=()=>change(300);
  category.onchange=source.onchange=sort.onchange=()=>change();
  location.onchange=()=>search();
  start.oninput=end.oninput=()=>change(400);
  $("programClearDates").onclick=()=>{start.value=end.value="";change();};
  function reset(name=""){
    query.value=name;
    category.value=source.value=location.value=start.value=end.value="";
    sort.value="latest";
    $("programDates").open=false;
    change();
  }
  $("programReset").onclick=()=>reset();
  function move(step){
    if(!data) return;
    focusReviewPage(status,search(data.offset+step*data.page_size));
  }
  $("programPrev").onclick=()=>move(-1);
  $("programNext").onclick=()=>move(1);
  $("programs").onclick=()=>{
    page("programs");
    if(!loaded) search();
  };
  window.openPrograms=name=>{
    if($("record")?.open) $("record").close();
    page("programs");
    scope(null);
    reset(String(name || ""));
  };
})();
