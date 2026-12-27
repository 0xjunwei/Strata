"use strict";
(() => {
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return;
  const tab=$("leads"), panel=$("leadReview"), pageSize=12;
  let started=false, running=false, stopping=false, report=null, filter=-1, offset=0;
  let selected=[], pending=0;
  const coverageColumns=["Provider","ID","Activity","Records","Undated","First · UTC","Last · UTC"];
  function coverageRow(r){
    const values=[text(r.provider),esc(r.code),text(r.action),num(r.count),num(r.undated),
      r.first?when(r.first):"—",r.last?when(r.last):"—"];
    return '<tr role="row">'+values.map((value,index)=>{
      if(index===0) return '<th scope="row" role="rowheader">'+value+'</th>';
      const label=index===2?"":'<span aria-hidden="true">'+coverageColumns[index]+'</span>';
      return '<td role="cell">'+label+value+'</td>';
    }).join("")+'</tr>';
  }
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
        '<p>Logged times are UTC. Undated records count toward the total. Zero rows can reflect collection, retention or parser limits. The first and last timestamps do not establish continuous coverage.</p>'+
        '<div tabindex="0" role="region" aria-label="Event coverage by provider and event ID"><table role="table" aria-label="Event coverage"><thead role="rowgroup"><tr role="row">'+
          coverageColumns.map(label=>'<th role="columnheader" scope="col">'+label+'</th>').join("")+
          '</tr></thead><tbody role="rowgroup"></table></div></details>'+
      '<div class="leadLayout">'+
        '<div class="leadSide"><div class="leadStrip"><h2 id="leadGroupTitle">Groups</h2><span>Found</span></div>'+
          '<div id="leadGroups" role="group" aria-labelledby="leadGroupTitle"></div></div>'+
        '<div class="leadMain"><div class="leadStrip">'+
          '<h2 id="leadCount" tabindex="-1" aria-live="polite" aria-atomic="true"></h2>'+
          '<div id="leadPages" hidden><button type="button" id="leadPrev">Previous</button>'+
            '<button type="button" id="leadNext">Next</button></div></div>'+
          '<p id="leadCap" hidden></p><div id="leadList"></div></div>'+
      '</div></div>';
  tab.hidden=false;
  const run=$("leadRun"), groups=$("leadGroups"), list=$("leadList");
  const status=text=>{$("leadStatus").textContent=text;};
  const when=t=>t?esc(t).replace("T","T<wbr>"):"Undated";
  const text=value=>'<bdi>'+esc(value)+'</bdi>';

  function evidence(r){
    const where=[r.kind, r.locator || (r.record ? "Record "+r.record : ""), r.source].filter(Boolean);
    const context=[r.computer,r.provider,r.channel].filter(Boolean);
    const clocks=[r.indexed_time && "Indexed time "+r.indexed_time,
      r.system_time_raw && "SystemTime "+r.system_time_raw,
      r.detection_time_raw && "Defender Detection Time "+r.detection_time_raw,
      r.creation_filetime && "FILETIME "+r.creation_filetime,
      r.event_time_raw && "Sysmon UtcTime "+r.event_time_raw].filter(Boolean);
    const warnings=[r.indexed_time_status,r.creation_status,r.event_time_status,
      r.omitted_process_fields && "Sysmon fields omitted · "+r.omitted_process_fields].filter(Boolean);
    const roles=Object.entries({...r.rdp_fields,...r.task_fields,...r.service_fields,
      ...r.process_roles,...r.logon_fields,...r.defender_fields,...r.srum_fields}).map(([key,value])=>
      '<small class="leadRole'+(key==="Detection Time status"?" leadClockWarning":"")+'">'+
      text(key)+' · '+text(value)+'</small>').join("");
    const target=r.path || r.name;
    return '<button type="button" class="leadEvidence" data-record="'+esc(r.id)+'" title="Open source record">'+
      '<time>'+when(r.time)+'</time><span><strong>'+text(r.action)+'</strong>'+
      (target ? ' · '+text(target) : '')+
      (context.length?'<small class="leadContext">'+context.map(text).join(" · ")+'</small>':"")+
      (clocks.length?'<small>'+clocks.map(text).join(" · ")+'</small>':"")+
      roles+
      (warnings.length?'<small class="leadClockWarning">'+warnings.map(text).join(" · ")+'</small>':"")+
      '<small>'+where.map(text).join(" · ")+'</small>'+
      (r.sha256?'<small class="leadHash">Source SHA-256 · '+text(r.sha256)+'</small>':"")+'</span>'+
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
    $("leadTelemetry").querySelector("tbody").innerHTML=result.telemetry.map(coverageRow).join("");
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
    const data=parseEvidenceJSON(await response.text());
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
    const main=list.parentElement;
    const top=main.getBoundingClientRect().top;
    if(top<0 || top>window.innerHeight-60){
      // Stacked groups scroll away when the selection reveals its results.
      if(getComputedStyle(main.parentElement).display==="block"){
        $("leadCount").focus({preventScroll:true});
      }
      main.scrollIntoView({block:"start"});
    }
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
  // Native focus scrolling can center a long citation behind the sticky
  // headings. Keep its timestamp visible and fit the hash when space permits.
  list.addEventListener("focusin",event=>{
    const row=event.target;
    if(!row.matches(".leadEvidence:focus-visible")) return;
    requestAnimationFrame(()=>{
      if(row!==document.activeElement || !row.isConnected || panel.hidden) return;
      const strip=panel.querySelector(".leadMain .leadStrip");
      const top=Math.max(document.querySelector(".ftTop")?.getBoundingClientRect().bottom || 0,
        getComputedStyle(strip).position==="sticky" ? strip.getBoundingClientRect().bottom : 0);
      const rect=row.getBoundingClientRect(), bottom=document.documentElement.clientHeight;
      const spare=bottom-top-rect.height;
      const margin=spare<0 ? 6 : Math.min(6,spare/2);
      if(spare<0 || rect.top<top+margin) window.scrollBy(0,rect.top-top-margin);
      else if(rect.bottom>bottom-margin) window.scrollBy(0,rect.bottom-bottom+margin);
    });
  });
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
