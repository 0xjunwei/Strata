"use strict";
(() => {
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return;
  const tab=$("leads"), panel=$("leadReview"), pageSize=12;
  let started=false, running=false, stopping=false, report=null, filter=-1, offset=0;
  let selected=[], pending=0;
  panel.innerHTML=
    '<div class="heading"><h1>Leads</h1><div class="exports" id="leadExports" hidden>'+
      '<a id="leadHtml" download="STRATA-leads.html">HTML report</a>'+
      '<a id="leadJson" download="STRATA-leads.json">Export JSON</a></div></div>'+
    '<div class="leadBar"><div><strong id="leadStatus" role="status"></strong>'+
      '<p>These leads are prompts for review. Verify each one against its source records. '+
      'The local scan covers only indexed evidence in this case.</p></div>'+
      '<button type="button" id="leadRun">Run scan</button></div>'+
    '<div id="leadResults" hidden>'+
      '<details id="leadWarnings" hidden><summary></summary><ul></ul></details>'+
      '<details id="leadTelemetry"><summary>Event coverage · selected providers and IDs</summary>'+
        '<p>Case-wide observations in UTC. Zero rows can reflect collection, retention or parser limits. The first and last timestamps do not establish continuous coverage.</p>'+
        '<div><table><thead><tr><th>Provider</th><th>ID</th><th>Activity</th><th>Records</th><th>First · UTC</th><th>Last · UTC</th></tr></thead><tbody></tbody></table></div></details>'+
      '<div class="leadLayout">'+
        '<div class="leadSide"><div class="leadStrip"><h2 id="leadGroupTitle">Groups</h2><span>Found</span></div>'+
          '<div id="leadGroups" role="group" aria-labelledby="leadGroupTitle"></div></div>'+
        '<div class="leadMain"><div class="leadStrip">'+
          '<h2 id="leadCount" aria-live="polite" aria-atomic="true"></h2>'+
          '<div id="leadPages" hidden><button type="button" id="leadPrev">Previous</button>'+
            '<button type="button" id="leadNext">Next</button></div></div>'+
          '<p id="leadCap" hidden></p><div id="leadList"></div></div>'+
      '</div></div>';
  tab.hidden=false;
  const run=$("leadRun"), groups=$("leadGroups"), list=$("leadList");
  const status=text=>{$("leadStatus").textContent=text;};
  const when=t=>esc(stamp(String(t||"")));
  const text=value=>'<bdi>'+esc(value)+'</bdi>';

  function evidence(r){
    const where=[r.kind, r.locator || (r.record ? "Record "+r.record : ""), r.source].filter(Boolean);
    const target=r.path || r.name;
    return '<button type="button" class="leadEvidence" data-record="'+esc(r.id)+'" title="Open source record">'+
      '<time>'+when(r.time)+'</time><span><strong>'+text(r.action)+'</strong>'+
      (target ? ' · '+text(target) : '')+'<small title="'+esc(where.join(" · "))+'">'+where.map(text).join(" · ")+'</small></span>'+
      '<span aria-hidden="true">›</span></button>';
  }
  function item(lead,i){
    const n=lead.records.length;
    return '<article class="leadItem"><div class="leadMeta"><span title="'+esc(lead.rule)+'">'+text(lead.group)+
      '</span><time>'+when(lead.time)+'</time></div>'+
      '<h3>'+text(lead.title)+'</h3><p>'+text(lead.summary)+'</p>'+
      (lead.limit ? '<p class="leadLimit"><strong>Limit</strong> '+text(lead.limit)+'</p>' : '')+
      (n ? '<details'+(i===0?' open':'')+'><summary>Evidence sample · '+num(n)+
        (n===1?' record':' records')+'</summary>'+lead.records.map(evidence).join("")+
        '<p class="leadError" role="alert"></p></details>' : '')+'</article>';
  }
  function render(){
    const group=report.groups[filter], total=group ? group.count : report.total;
    const end=Math.min(offset+pageSize, selected.length);
    const count=selected.length>pageSize ? num(offset+1)+"–"+num(end)+" of "+num(selected.length) :
      num(selected.length)+(selected.length===1?" lead":" leads");
    $("leadCount").textContent=(group ? group.name : "All leads")+" · "+count;
    $("leadPages").hidden=selected.length<=pageSize;
    $("leadPrev").setAttribute("aria-disabled",String(offset===0));
    $("leadNext").setAttribute("aria-disabled",String(end>=selected.length));
    $("leadCap").hidden=total<=selected.length;
    $("leadCap").textContent="Showing "+num(selected.length)+" of "+num(total)+
      " leads found. Results include up to 80 leads per group.";
    list.innerHTML=selected.length ? selected.slice(offset,end).map(item).join("") :
      '<p class="leadEmpty">No leads in this selection. Check Evidence coverage for missing sources and gaps before ruling out activity.</p>';
  }
  function choose(index){
    filter=index;
    offset=0;
    for(const button of groups.children){
      button.setAttribute("aria-pressed",String(Number(button.dataset.group)===index));
    }
    selected=index<0 ? report.leads : report.leads.filter(l=>l.group===report.groups[index].name);
    render();
  }
  function display(result,job){
    report=result;
    groups.innerHTML=[{name:"All leads",count:result.total},...result.groups].map((g,i)=>
      '<button type="button" data-group="'+(i-1)+'" aria-controls="leadList">'+text(g.name)+
      '<span>'+(g.skipped?"Skipped":esc(num(g.count)))+'</span></button>').join("");
    $("leadTelemetry").querySelector("tbody").innerHTML=result.telemetry.map(r=>
      '<tr><th scope="row">'+text(r.provider)+'</th><td>'+esc(r.code)+'</td><td>'+text(r.action)+'</td>'+
      '<td>'+num(r.count)+'</td><td>'+(r.first?when(r.first):"—")+'</td><td>'+(r.last?when(r.last):"—")+'</td></tr>').join("");
    const warnings=$("leadWarnings");
    warnings.hidden=!result.warnings.length;
    warnings.open=result.warnings.length<=2;
    warnings.querySelector("summary").textContent="Scan warnings ("+num(result.warnings.length)+")";
    warnings.querySelector("ul").innerHTML=result.warnings.map(w=>'<li>'+text(w)+'</li>').join("");
    choose(-1);
    for(const format of ["html","json"]){
      $(format==="html"?"leadHtml":"leadJson").href="leads."+format+"?"+new URLSearchParams({job});
    }
    $("leadExports").hidden=$("leadResults").hidden=false;
    status(num(result.total)+(result.total===1?" lead found":" leads found")+
      (result.generated ? " · Scanned "+stamp(String(result.generated))+" UTC" : ""));
  }

  async function post(action,job){
    const response=await fetch("leads",{method:"POST",
      headers:{"Content-Type":"application/json","X-STRATA":"1"},body:JSON.stringify({action,job})});
    const data=await response.json();
    if(!response.ok || data.status==="error") throw Error(data.error || "The scan could not finish.");
    return data;
  }
  async function scan(){
    started=running=true;
    stopping=false;
    run.textContent="Cancel scan";
    $("leadExports").hidden=$("leadResults").hidden=true;
    report=null;
    selected=[];
    list.replaceChildren();
    status("Starting local scan…");
    try{
      let state=await post("start"), sent=false;
      const job=state.job;
      while(state.status==="running" || state.status==="cancelling"){
        if(!job) throw Error("The scan did not return a job ID.");
        if(!stopping) status(state.phase ? "Scanning · "+state.phase : "Scanning indexed evidence…");
        await new Promise(resolve=>setTimeout(resolve,500));
        if(stopping && !sent){
          sent=true;
          state=await post("cancel",job);
        }else state=await post("status",job);
      }
      if(state.status==="complete") display(state.result,job);
      else if(state.status==="cancelled" || state.status==="cleared") status("Scan cancelled.");
      else throw Error(state.error || "The scan ended without a result.");
    }catch(error){
      status(error.message || "Could not scan this case.");
    }finally{
      running=false;
      run.removeAttribute("aria-disabled");
      run.textContent="Run again";
    }
  }
  tab.onclick=()=>{
    page("leads");
    if(!started) scan();
  };
  run.onclick=()=>{
    if(!running) return scan();
    stopping=true;
    run.setAttribute("aria-disabled","true");
    status("Cancelling scan…");
  };
  groups.onclick=e=>{
    const button=e.target.closest("button");
    if(!button) return;
    choose(Number(button.dataset.group));
    const top=list.parentElement.getBoundingClientRect().top;
    if(top<0 || top>window.innerHeight-60) list.parentElement.scrollIntoView({block:"start"});
  };
  groups.onkeydown=e=>{
    if(e.altKey || e.ctrlKey || e.metaKey) return;
    const buttons=groups.children;
    const index=Array.from(buttons).indexOf(e.target);
    const next={ArrowDown:index+1,ArrowUp:index-1,Home:0,End:buttons.length-1}[e.key];
    if(next===undefined) return;
    e.preventDefault();
    buttons[Math.max(0,Math.min(next,buttons.length-1))].focus();
  };
  function move(delta){
    if(offset+delta<0 || offset+delta>=selected.length) return;
    offset+=delta;
    render();
    if(list.parentElement.getBoundingClientRect().top<0) list.parentElement.scrollIntoView({block:"start"});
  }
  $("leadPrev").onclick=()=>move(-pageSize);
  $("leadNext").onclick=()=>move(pageSize);
  list.onclick=async e=>{
    const button=e.target.closest("button[data-record]");
    if(!button || button.hasAttribute("aria-busy")) return;
    const id=Number(button.dataset.record), token=++pending;
    const error=button.parentElement.querySelector(".leadError");
    error.textContent="";
    button.setAttribute("aria-busy","true");
    try{
      if(!Number.isSafeInteger(id)) throw Error();
      const record=await api("record",{id});
      if(button.isConnected && !panel.hidden && token===pending) show(record);
    }catch{
      error.textContent="Could not open this source record. Try opening it again.";
    }finally{
      button.removeAttribute("aria-busy");
    }
  };
})();
