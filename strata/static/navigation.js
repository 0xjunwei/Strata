"use strict";

$("families").addEventListener("click",event=>{
  const button=event.target.closest("button[data-history-source]");
  if(!button) return;
  const source=info.sources.find(s=>s.id===Number(button.dataset.historySource) && browserKind(s.kind));
  if(source) focusHistory({source_id:source.id,source:source.path});
});

// The case server receives local record IDs only. Never fetch a recorded URL.
async function browserContext(anchor, origin, details, originContext){
  const trail=anchor.kind==="Browser visits";
  const view=details["History view"];
  const label=[view,details["History comparison"]].filter(Boolean).join(" · ");
  const panel=document.createElement("section");
  panel.className="visitContext";
  panel.innerHTML='<div class="visitHead"><h3>'+(trail?"Visit trail":"Visits matching this download")+'</h3></div>'+
    (label?'<p class="historyState">Selected record · '+esc(label)+'</p>':"")+
    '<p class="visitGuide">'+(trail?"Selected visit first. Each step follows the recorded from_visit ID within the same History view.":
      "Exact URL matches in this History view, nearest to download start first. A match alone cannot establish what triggered the download.")+'</p>'+
    '<div class="visitOutput" role="status">Reading browser records…</div>';
  $("content").querySelector(".notice").after(panel);
  if(origin){
    const back=document.createElement("button");
    back.type="button";
    back.textContent=origin.kind==="Browser downloads"?"← Back to download":"← Back to first visit";
    back.dataset.visitBack="";
    back.onclick=()=>{
      show(origin,null,null,originContext);
      // Keep a keyboard target while the original comparison reloads.
      const heading=$("content").querySelector(".visitHead h3");
      heading.tabIndex=-1;
      heading.focus();
    };
    panel.firstElementChild.append(back);
  }
  const output=panel.querySelector(".visitOutput");
  try{
    const data=await api("navigation",{record:anchor.id});
    if(!panel.isConnected) return;
    if(data.mode!==(trail?"trail":"matches")) throw new Error();
    const profile=document.createElement("button");
    profile.type="button";
    profile.textContent="Profile timeline";
    profile.onclick=()=>focusHistory(data);
    panel.firstElementChild.append(profile);
    const rows=data.records.map((r,i)=>{
      const current=r.id===anchor.id;
      const role=trail?(current?"Selected":"Referrer for "+data.records[i-1].visit_id):r.roles.join(" · ");
      const delta=r.delta_seconds;
      const interval=delta==null?"":Number(delta)===0?"Same recorded time":
        delta.slice(1).replace(/0+$/,"").replace(/\.$/,"")+" s "+(delta.startsWith("-")?"before":"after");
      const meta=[r.transition,r.visit_source].filter(Boolean).join(" · ");
      const url=String(r.url);
      const shortened=url.length>180?url.slice(0,179)+"…":url;
      const label=r.title || "Untitled page";
      const tag=current?"div":"button";
      const attr=current?' aria-current="true"':' type="button" data-visit="'+i+'"';
      return '<li><'+tag+' class="visitStep"'+attr+'>'+
        '<span class="visitWhen"><time>'+reviewTime(r.time)+'</time><span>'+esc(role)+'</span>'+
        (interval?'<strong>'+esc(interval)+'</strong>':'')+'</span>'+
        '<span class="visitPage"><bdi>'+esc(label)+'</bdi><bdi class="visitURL">'+esc(shortened)+'</bdi>'+
        '<span>Visit '+esc(r.visit_id)+(meta?' · '+esc(meta):'')+'</span></span>'+
        (current?"":'<span class="visitArrow" aria-hidden="true">›</span>')+
        '</'+tag+'></li>';
    }).join("");
    const warnings=data.warnings.map(w=>'<p class="visitWarning">'+esc(w)+'</p>').join("");
    output.innerHTML=warnings+(rows?'<ol>'+rows+'</ol>':
      '<p>'+(trail?"No verified visit trail.":data.warnings.length?"No verified matches to show.":"No exact URL matches among indexed visits.")+'</p>')+
      '<p class="visitSource"><bdi>'+esc(data.source)+'</bdi></p>';
    if(!origin && document.activeElement===panel.querySelector("h3")){
      const index=data.records.findIndex(r=>r.id===originContext.visitReturn);
      output.querySelector('[data-visit="'+index+'"]')?.focus();
    }
    output.onclick=async event=>{
      const target=event.target.closest("button[data-visit]");
      if(!target || target.disabled) return;
      target.disabled=true;
      try{
        const next=await api("record",{id:data.records[Number(target.dataset.visit)].id});
        if(panel.isConnected && $("record").open){
          // A deeper trail still returns to the first visit or download.
          const context=origin?originContext:{...originContext,visitReturn:next.id};
          show(next,null,origin||anchor,context);
          $("content").querySelector("[data-visit-back]")?.focus();
        }
      }catch{
        target.disabled=false;
        target.insertAdjacentHTML("afterend",'<p class="visitWarning">Could not open this record.</p>');
      }
    };
  }catch{
    output.textContent="The browser comparison is unavailable. Check the source and record details below.";
  }
}

function shortcutContext(anchor,context){
  const panel=document.createElement("section");
  panel.className="originContext";
  panel.innerHTML='<div class="originTop"><h3>Shell Link target</h3></div>'+
    '<div class="originAnchor"><bdi>'+esc(anchor.path)+'</bdi></div>';
  $("content").querySelector(".notice").after(panel);
  relatedRecords(anchor,panel,context);
}

// Keep sensitive values (URLs, paths and tracker IDs) out of the request
// and the export link. The case resolves a record ID and a fixed field role.
function relatedRecords(anchor,panel,context){
  const link=shortcutKind(anchor.kind);
  const type=link?"link":"zone", noun=link?"links":"streams";
  const labels=link?linkGroupFields:zoneGroupFields;
  const toggle=document.createElement("button");
  toggle.type="button";
  toggle.dataset[type+"Compare"]="";
  toggle.textContent="Find related "+noun+" ›";
  toggle.setAttribute("aria-expanded","false");
  const output=document.createElement("div");
  output.className="zoneMatches";
  output.hidden=true;
  output.setAttribute("role","status");
  output.id=type+"Matches";
  toggle.setAttribute("aria-controls",output.id);
  panel.querySelector(".originTop").append(toggle);
  panel.querySelector(".originAnchor").after(output);

  function render(data){
    if(data.record!==anchor.id || !Array.isArray(data.groups) || (!link && !data.groups.length)) throw new Error();
    const rows=data.groups.map(group=>{
      const label=labels.get(group.key);
      if(!label || !Number.isSafeInteger(group.count) || group.count<1) throw new Error();
      const note=group.type==="local"?" · Local path":group.type==="web"?" · Web URL":"";
      const value=group.count===1?'<span>This '+(link?"link":"stream")+' only</span>':
        '<button type="button" data-'+type+'-key="'+group.key+'" aria-label="Review '+num(group.count)+
        ' '+noun+' with the same '+label+'">'+num(group.count)+' '+noun+' ›</button>';
      return '<li><span><strong>'+label+'</strong>'+note+'</span>'+value+'</li>';
    }).join("");
    const warnings=data.warnings.map(w=>'<p class="originWarning">'+esc(w)+'</p>').join("");
    const shared=data.groups.some(g=>g.count>1);
    const help=link?"Counts include this link, other shortcuts and links in Jump Lists.":"Counts include this stream.";
    const pair=link && data.groups.some(g=>g.key==="tracker" || g.key==="birth");
    const caution=link?(pair?"Tracker and birth matches require both volume and file IDs. ":"")+
      "Matching metadata alone cannot identify a user or prove execution.":
      "A shared stream hash does not identify the file contents.";
    output.innerHTML=rows?'<p>'+help+
      (shared?' Select a count to review matches in the timeline.':'')+'</p><ul>'+rows+'</ul>'+warnings+
      '<p>'+caution+'</p>':warnings || '<p>No comparison fields on this link.</p>';
    output.onclick=event=>{
      const button=event.target.closest("button[data-"+type+"-key]");
      if(button) focusRecordGroup(anchor,button.dataset[type+"Key"],context);
    };
    context[type+"Groups"]=data;
    output.hidden=false;
    output.removeAttribute("aria-busy");
    toggle.removeAttribute("aria-disabled");
    toggle.textContent="Hide related "+noun;
    toggle.setAttribute("aria-expanded","true");
    toggle.onclick=()=>{
      output.hidden=!output.hidden;
      toggle.setAttribute("aria-expanded",String(!output.hidden));
      toggle.textContent=(output.hidden?"Show":"Hide")+" related "+noun;
    };
  }
  if(context[type+"Groups"]) return render(context[type+"Groups"]);
  toggle.onclick=async ()=>{
    // Keep keyboard focus in place while the comparison is loading.
    if(toggle.hasAttribute("aria-disabled")) return;
    toggle.setAttribute("aria-disabled","true");
    output.hidden=false;
    output.setAttribute("aria-busy","true");
    output.textContent="Checking "+(link?"Shell Links":"zone streams")+" in this case…";
    try{
      const data=await api(type+"-groups",{record:anchor.id});
      if(panel.isConnected && $("record").open) render(data);
    }catch{
      output.removeAttribute("aria-busy");
      toggle.removeAttribute("aria-disabled");
      output.textContent="Related "+noun+" unavailable. Check this record and Evidence coverage.";
    }
  };
}

// This comparison can scan many profiles. Run it only when requested and
// keep the result for one return trip, scoped to the current inspector.
function downloadOrigin(anchor,details,context){
  const zone=anchor.kind==="Zone.Identifier";
  const other=zone?"Browser downloads":"Zone.Identifier";
  const target=zone?"browser downloads":"zone streams";
  const panel=document.createElement("section");
  panel.className="originContext";
  const tag=zone?"Zone "+details.ZoneId+" · "+details.Zone:
    "Browser download · "+(details["Download state"] || "State unavailable");
  const cautions=zone?[]:[details["Redirect chain status"],details["Download time status"]].filter(Boolean);
  const path=zone?details["Target path"] || anchor.name:anchor.path;
  panel.innerHTML='<div class="originTop"><h3>Download origin</h3>'+
    '<button type="button" data-origin-compare aria-expanded="false">Compare '+target+' ›</button></div>'+
    '<div class="originAnchor"><bdi>'+esc(path)+'</bdi> · '+esc(tag)+'</div>'+
    cautions.map(message=>'<p class="originWarning">'+esc(message)+'</p>').join("")+
    '<div class="originOutput"></div>';
  $("content").querySelector(".notice").after(panel);
  const output=panel.querySelector(".originOutput");
  const compare=panel.querySelector("[data-origin-compare]");
  if(context.parent){
    const back=document.createElement("button");
    back.type="button";
    back.dataset.originBack="";
    back.textContent=zone?"← Back to download":"← Back to zone stream";
    back.onclick=()=>{
      show(context.parent,null,null,{results:context.previous});
      const target=$("content").querySelector('[data-origin-index="'+context.index+'"]');
      if(target){
        if(context.expanded) target.parentElement.querySelector("details").open=true;
        target.focus();
        target.scrollIntoView({block:"center"});
      }
    };
    compare.before(back);
  }
  if(zone) relatedRecords(anchor,panel,context);
  function render(data){
    if(data.kind!==anchor.kind || data.target_kind!==other) throw new Error();
    const warnings=data.warnings.map(w=>'<p class="originWarning">'+esc(w)+'</p>').join("");
    const rows=data.records.map((r,i)=>{
      const state=zone?["Browser state · "+(r.state || "Unavailable"),r.view].filter(Boolean).join(" · "):
        "Zone "+r.zone_id+" · "+r.zone;
      const times=zone?'<span>Start · '+reviewTime(r.time)+'</span>'+
        (r.end_time?'<span>End · '+reviewTime(r.end_time)+'</span>':""):"<span>Undated stream</span>";
      const role=r.local_reference?'<span class="originReference">Local path reference</span>':
        r.weak?'<span class="originWarning">Weak lead</span>':"";
      const differences=[r.redirect_status,r.time_status,...r.differences].filter(Boolean)
        .map(d=>'<span class="originWarning">'+esc(d)+'</span>').join("");
      return '<li><button type="button" data-origin-index="'+i+'">'+
        '<span class="originIdentity"><bdi>'+esc(r.name)+'</bdi><span>'+esc(state)+'</span>'+
        times+'<span>Case row '+esc(r.id)+'</span></span>'+
        '<span class="originEvidence">'+role+'<strong>'+r.reasons.map(reason=>'<bdi>'+esc(reason)+'</bdi>').join(" · ")+'</strong>'+
        differences+'<span><bdi>'+esc(r.locator)+'</bdi></span></span>'+
        '<span class="visitArrow" aria-hidden="true">›</span></button>'+
        reviewSource({...r,observed:r.path})+'</li>';
    }).join("");
    const count=(data.total>data.records.length?num(data.records.length)+" of ":"")+num(data.total)+
      (data.total===1?" candidate":" candidates")+" · "+num(data.scanned)+" examined"+
      (data.skipped?" · "+num(data.skipped)+" skipped":"");
    const local=data.records.some(r=>r.local_reference);
    output.innerHTML='<p role="status">'+count+'</p>'+warnings+(rows?'<ol>'+rows+'</ol>'+
      '<p>Snapshot paths omit the drive letter. '+(local?"Local ReferrerUrl matches require the exact drive path. ":"")+
      'Matching fields alone cannot establish file identity.</p>':
      data.scanned>data.skipped?'<p>No candidates among the '+target+' examined. Check Evidence coverage for gaps.</p>':"");
    output.onclick=async event=>{
      const button=event.target.closest("[data-origin-index]");
      if(!button || button.disabled) return;
      button.disabled=true;
      try{
        const index=Number(button.dataset.originIndex);
        const expanded=button.parentElement.querySelector("details").open;
        const next=await api("record",{id:data.records[index].id});
        if(panel.isConnected && $("record").open){
          show(next,null,null,{parent:anchor,previous:data,index,expanded});
          $("content").querySelector("[data-origin-back]")?.focus();
        }
      }catch{
        button.disabled=false;
        button.insertAdjacentHTML("afterend",'<p class="originWarning">Could not open this record.</p>');
      }
    };
    context.results=data;
    compare.removeAttribute("aria-disabled");
    compare.textContent="Hide comparison";
    compare.setAttribute("aria-expanded","true");
    compare.onclick=()=>{
      output.hidden=!output.hidden;
      compare.setAttribute("aria-expanded",String(!output.hidden));
      compare.textContent=output.hidden?"Show comparison":"Hide comparison";
    };
  }
  if(context.results) return render(context.results);
  if(!info.sources.some(s=>s.kind===other)){
    compare.hidden=true;
    output.textContent="No "+target+" in this case. Check Evidence coverage.";
    return;
  }
  compare.onclick=async ()=>{
    if(compare.hasAttribute("aria-disabled")) return;
    compare.setAttribute("aria-disabled","true");
    output.textContent="Checking "+target+" in this case…";
    try{
      const data=await api("origins",{record:anchor.id});
      if(panel.isConnected && $("record").open) render(data);
    }catch{
      compare.removeAttribute("aria-disabled");
      output.textContent="Comparison unavailable. Check the source and record details below.";
    }
  };
}
