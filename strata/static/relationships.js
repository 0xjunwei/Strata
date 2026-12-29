"use strict";
(() => {
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return;
  const tab=$("relationships"), panel=$("relationshipReview");
  tab.hidden=false;
  panel.innerHTML=
    '<div class="heading"><h1>Relationships</h1><div class="exports" id="relExports" hidden>'+
    '<a id="relHtml" download="STRATA-path.html">Path report</a><a id="relJson" download="STRATA-path.json">Export JSON</a>'+
    '<button class="relBtn" id="relReset">New path</button></div></div>'+
    '<p id="relError" role="alert" hidden></p>'+
    '<div id="relStart"><form class="relBar" id="relForm" autocomplete="off">'+
    '<label>Case row ID <input id="relID" inputmode="numeric" pattern="[1-9][0-9]*" required placeholder="Row number"></label>'+
    '<button class="relBtn" type="submit">Open row</button><button class="relText" type="button" id="relTimeline">Find in timeline ↗</button></form>'+
    '<p>Start with a row below or choose <strong>Explore links</strong> in any case record. Select a field to find other records that share its value.</p>'+
    '<div class="relBox"><div class="relTitle">Beginning of case timeline · UTC</div><div id="relSeeds"></div></div></div>'+
    '<div id="relView" hidden><div id="relTrail" aria-label="Selected records in review order"></div>'+
    '<div id="relFocus" role="group" tabindex="-1"></div><div id="relLink"></div>'+
    '<div class="relGrid"><div class="relBox relSide"><div class="relTitle">Fields on this record <span id="relCount"></span></div>'+
    '<div id="relKeys"></div></div>'+
    '<div class="relBox relResults"><div class="relTitle"><span>Related records</span><button class="relText" id="relAdd">Compare another case</button></div>'+
    '<form id="relPartner" class="relBar" hidden autocomplete="off"><label>Case B <select id="relRecent"></select></label>'+
    '<button class="relBtn" type="button" id="relBrowse">Browse…</button>'+
    '<input id="relPath" hidden placeholder="Path to a STRATA .sqlite case" aria-label="Case B path" spellcheck="false">'+
    '<button id="relAttach" class="relBtn">Attach</button></form>'+
    '<div id="relTargets"></div><div id="relWhy"></div>'+
    '<div id="relRun"><p id="relStatus" role="status" tabindex="-1"></p><button class="relBtn" id="relStop" hidden>Cancel</button></div>'+
    '<div id="relMatches" hidden><div id="relFilters" class="relBar"><label>Artifact<select id="relKind"></select></label>'+
    '<label>Matching field<select id="relRole"></select></label></div><div id="relRows"></div>'+
    '<div id="relPages"><button class="relBtn" id="relPrev">Previous</button><span id="relRange"></span>'+
    '<button class="relBtn" id="relNext">Next</button></div></div></div></div></div>'+
    '<dialog id="relInspect"><div class="modalhead"><h2 id="relDetailTitle"></h2>'+
    '<button aria-label="Close" id="relClose">✕</button></div><div id="relDetail"></div></dialog>';

  let review, field, target, job, results, busy=false;
  const focus=()=>review.records[review.records.length-1];
  const caseName=n=>"Case "+"AB"[n]+" · "+review.cases[n].title;
  const button=(action,value,label)=>'<button class="relText" data-'+action+'="'+value+'">'+label+'</button>';
  const message=msg=>{$("relError").textContent=msg; $("relError").hidden=!msg;};
  async function post(data,route="relationships"){
    const res=await fetch(route,{method:"POST",headers:{"Content-Type":"application/json","X-STRATA":"1"},
      body:JSON.stringify(data)});
    const out=parseEvidenceJSON(await res.text());
    if(!res.ok) throw Error(out.error || "Unable to read that case.");
    return out;
  }
  const send=(action,extra={})=>post({action,reviewed:review?.reviewed,...extra});
  async function run(fn){
    if(busy) return;
    busy=true;
    message("");
    panel.setAttribute("aria-busy","true");
    try{await fn();}
    catch(error){message(error.message);}
    finally{
      busy=false;
      $("relStop").hidden=true;
      panel.removeAttribute("aria-busy");
    }
  }
  function row(r,seed=false){
    const visit=seed?button("open",r.id,"Explore →"):button("follow",r.id,"Follow →");
    return '<div class="relRow"><div><time title="'+esc(r.time)+'">'+reviewTime(r.time)+'</time>'+
      '<small>'+esc(r.kind)+'</small></div><div>'+
      button("inspect",r.id,esc(r.action)+' · #'+esc(r.id))+
      '<small><bdi>'+esc(r.name || r.path)+'</bdi></small>'+wallClockSummary(r)+
      (seed?"":'<small class="relRoles">'+esc(r.fields.join(", "))+'</small>')+'</div>'+
      (seed || review.records.length<24?visit:"")+'</div>';
  }
  async function start(){
    review=job=results=null;
    $("relView").hidden=$("relExports").hidden=true;
    $("relStart").hidden=false;
    $("relSeeds").textContent="Reading timeline…";
    $("relID").value="";
    // Opening a row while the initial request is busy would silently drop Enter.
    const submit=$("relForm").querySelector('[type="submit"]');
    $("relID").disabled=submit.disabled=true;
    try{
      const data=await api("timeline");
      $("relSeeds").innerHTML=data.records.slice(0,12).map(r=>row(r,true)).join("") || '<p>No indexed records.</p>';
    }catch(error){
      $("relSeeds").textContent="Enter a case row ID to try opening a row directly.";
      throw error;
    }finally{
      $("relID").disabled=submit.disabled=false;
    }
  }
  function display(out){
    review=out;
    field=null;
    target=focus().case;
    job=results=null;
    $("relPartner").hidden=$("relMatches").hidden=$("relStart").hidden=true;
    $("relView").hidden=$("relExports").hidden=false;
    $("relHtml").href="relationships.html?reviewed="+out.reviewed;
    $("relJson").href="relationships.json?reviewed="+out.reviewed;
    const canAttach=!out.cases[0].demo && !out.records.some(r=>r.case===1);
    $("relAdd").hidden=!canAttach;
    $("relAdd").textContent=out.cases[1]?"Change case B":"Compare another case";
    const last=focus(), n=out.records.length;
    $("relTrail").innerHTML='<span>Review path</span>'+out.records.map((r,i)=>{
      const label="AB"[r.case]+" · #"+r.id;
      const link=out.links[i-1];
      return (link?'<span class="relBridge" title="'+esc(link.value)+'">'+esc(link.label)+'</span>':"")+
        (i===n-1?'<strong>'+label+'</strong>':'<button title="Return to '+esc(r.action)+'" data-back="'+i+'">'+label+'</button>');
    }).join("")+'<small>'+n+' / 24</small>';
    $("relTrail").scrollLeft=$("relTrail").scrollWidth;
    $("relFocus").innerHTML='<div><bdi>'+esc(caseName(last.case))+'</bdi> &nbsp;·&nbsp; '+esc(last.kind)+' &nbsp;·&nbsp; '+
      esc(last.time || "Undated")+'</div><div><strong>'+esc(last.action)+'</strong> &nbsp; <bdi>'+
      esc(last.name || last.path)+'</bdi> &nbsp; '+button("focus",last.id,"Inspect #"+last.id)+'</div>'+wallClockSummary(last)+reviewSource(last);
    $("relFocus").setAttribute("aria-label","Selected record "+last.id+" · "+last.action);
    const edge=out.links[n-2];
    $("relLink").hidden=!edge;
    if(edge) $("relLink").innerHTML='<b>Linked by '+esc(edge.label)+'</b> &nbsp; <bdi>'+esc(edge.value)+'</bdi>'+(edge.to_value===edge.value?'':' → <bdi>'+esc(edge.to_value)+'</bdi>')+' · '+
      esc(edge.from_fields.join(", "))+' → '+esc(edge.to_fields.join(", "))+
      (edge.scope?' · '+esc(edge.scope):"")+'<p>'+esc(edge.caution)+'</p>';
    $("relKeys").innerHTML=out.keys.map((k,i)=>
      '<button data-field="'+i+'" aria-pressed="false"><strong>'+esc(k.label)+'</strong>'+
      '<bdi>'+esc(k.value)+'</bdi><small>'+esc(k.fields.join(", "))+'</small></button>').join("") ||
      '<p>No supported identifiers in this record. Inspect the source or choose another row.</p>';
    $("relCount").textContent=out.keys.length;
    $("relTargets").replaceChildren();
    $("relWhy").replaceChildren();
    $("relStatus").textContent=n===24?"Path limit reached. Export or return to an earlier step.":
      "Choose a field to search the index. Shared values alone cannot establish causation or a file transfer.";
    if(!panel.hidden){
      window.scrollTo(0,0);
      $("relFocus").focus({preventScroll:true});
    }
  }
  async function open(id){
    if(!Number.isSafeInteger(id) || id<1) throw Error("Enter a valid case row ID.");
    display(await send("open",{id}));
  }
  window.relationshipTools=id=>{
    const pivot=$("relationshipPivot");
    pivot.hidden=false;
    pivot.textContent=review?.links.length?"Start new path":"Explore links";
    pivot.onclick=()=>{
      $("record").close();
      page("relationships");
      if(busy){message("Finish or cancel the active search first.");return;}
      run(()=>open(id));
    };
  };
  tab.onclick=()=>{
    page("relationships");
    if(!review) run(start);
  };
  $("relReset").onclick=()=>run(async()=>{
    await start();
    if(!panel.hidden && document.activeElement===document.body) $("relID").focus();
  });
  $("relForm").onsubmit=e=>{e.preventDefault();run(()=>open(Number($("relID").value)));};
  $("relTimeline").onclick=()=>$("timeline").click();

  async function choosePartner(){
    if(!$("relPartner").hidden){$("relPartner").hidden=true;return;}
    const recent=await api("partners");
    $("relRecent").replaceChildren(...recent.map(r=>new Option(r.title+" · "+r.path,r.path)),new Option("Enter path…",""));
    $("relPath").value="";
    $("relPath").hidden=!!$("relRecent").value;
    $("relPartner").hidden=false;
  }
  $("relAdd").onclick=()=>run(choosePartner);
  $("relRecent").onchange=()=>{$("relPath").hidden=!!$("relRecent").value;};
  $("relBrowse").onclick=()=>run(async()=>{
    const native=window.webkit?.messageHandlers?.pick;
    const path=native ? await native.postMessage("case") : (await post({mode:"case"},"../../api/pick")).path;
    if(path){
      $("relRecent").value="";
      $("relPath").value=path;
      $("relPath").hidden=false;
    }
  });
  $("relPartner").onsubmit=e=>{
    e.preventDefault();
    run(async()=>{
      const path=$("relRecent").value || $("relPath").value;
      if(!path) throw Error("Choose a second case.");
      const url=(await post({path},"../../api/peer")).url;
      const previous=field;
      display(await send("attach",{peer:url.split("/")[1]}));
      if(previous!==null) await search(previous,review.keys[previous].portable?1:0);
      else $("relStatus").textContent=caseName(1)+" attached. Choose a field to search.";
    });
  };
  function filters(id,all,counts){
    $(id).replaceChildren(new Option(all,""),
      ...Object.entries(counts).sort(([a],[b])=>a.localeCompare(b)).map(([label,n])=>new Option(label+" ("+num(n)+")",label)));
  }
  async function matches(offset,first=false){
    const role=first?"":$("relRole").value, kind=first?"":$("relKind").value;
    results=await send("page",{job,offset,role,kind});
    const r=results;
    if(first){
      filters("relKind","All artifacts",r.kinds);
      filters("relRole","All roles",r.roles);
    }
    $("relMatches").hidden=false;
    const process=review.keys[field].kind==="process";
    $("relFilters").hidden=Object.keys(r.kinds).length<2 && Object.keys(r.roles).length<2;
    $("relStatus").textContent=num(r.total)+(r.all!==r.total?" of "+num(r.all):"")+
      (target===focus().case?" other":"")+" matching "+(r.total===1?"record":"records")+
      (r.first?" · "+r.first+(r.last!==r.first?" – "+r.last:"")+" UTC":"")+
      (r.undated?" · "+num(r.undated)+" undated":"")+
      (r.missing_host?" · Name matches excluded for missing or invalid computer names · "+num(r.missing_host):"")+
      (r.other_host?" · Name matches excluded on other computers · "+num(r.other_host):"")+
      (r.boot_anchor_undated?" · The selected record lacks a valid time. "+
        (process?"Startup times":"Startup and session end times")+" could not be checked.":"")+
      (r.boot_excluded?" · Startup markers excluded "+num(r.boot_excluded)+
        (process?" process GUID":" logon ID")+(r.boot_excluded===1?" match":" matches")+" across all field roles.":"")+
      (r.end_excluded?" · Security 4634 session ends excluded "+num(r.end_excluded)+
        (r.end_excluded===1?" logon ID match":" logon ID matches")+" across all field roles.":"")+
      (r.undated_ends?" · Undated session ends for this logon ID · "+num(r.undated_ends)+
        ". The full session interval cannot be checked.":"")+
      (r.issues?" · "+num(r.issues)+" import issues in this index. Check Evidence coverage.":"");
    for(const message of [r.undated_startup,r.logon_warning]){
      if(!message) continue;
      const warning=document.createElement("strong");
      warning.className="relWarning";
      warning.textContent=message;
      $("relStatus").append(warning);
    }
    const empty=r.all?"No matches with those filters.":r.missing_host || r.other_host?
      "No eligible name matches. Use Indicators to review the individual records across computers.":
      r.end_excluded?
      "No matches remain within the checked session boundaries. Compare account names or inspect the logs.":
      r.boot_excluded?
      "All other matches cross a recorded startup. Check Boot activity and compare the original records.":
      "No other indexed rows share this value in the permitted fields and scope. Verify source coverage before ruling out activity.";
    $("relRows").innerHTML=r.rows.map(item=>row(item)).join("") || '<p>'+empty+'</p>';
    const end=offset+r.rows.length;
    $("relPages").hidden=!offset && end>=r.total;
    $("relRange").textContent=num(offset+1)+"–"+num(end)+" of "+num(r.total);
    $("relPrev").disabled=!offset;
    $("relNext").disabled=end>=r.total;
    if(!panel.hidden && !first && !$("relFilters").contains(document.activeElement)){
      $("relStatus").focus({preventScroll:true});
      $("relRun").scrollIntoView({block:"start"});
    }
  }
  async function search(index,side){
    const trigger=document.activeElement;
    field=index;
    const key=review.keys[field];
    target=key.portable?side:focus().case;
    $("relPartner").hidden=true;
    for(const b of $("relKeys").querySelectorAll("button")) b.setAttribute("aria-pressed",Number(b.dataset.field)===index);
    $("relWhy").innerHTML='<div><b>'+esc(key.label)+'</b> · <bdi>'+esc(key.value)+'</bdi></div>'+
      '<p>'+esc(key.fields.join(", "))+(key.scope?" · "+esc(key.scope):"")+
      (!key.portable?" · Local case only":"")+'</p><p>'+esc(key.caution)+'</p>';
    $("relTargets").innerHTML=review.cases.map((c,i)=>
      '<button data-target="'+i+'" aria-pressed="'+(i===target)+'"'+(!key.portable && i!==target?" disabled":"")+
      '>'+esc(caseName(i))+'</button>').join("");
    $("relMatches").hidden=true;
    $("relStatus").textContent="Checking case fields…";
    job=results=null;
    try{
      let state=await send("search",{field,target});
      job=state.job;
      $("relStop").hidden=false;
      $("relStop").disabled=false;
      while(state.status==="running" || state.status==="cancelling"){
        $("relStatus").textContent=state.status==="cancelling"?"Cancelling…":state.phase+" · "+num(state.candidates)+" rows checked";
        await new Promise(resolve=>setTimeout(resolve,180));
        state=await send("status",{job});
      }
      $("relStop").hidden=true;
      if(state.status==="cancelled"){$("relStatus").textContent="Cancelled. Choose a field to search again.";return;}
      if(state.status!=="complete") throw Error(state.error || "Search failed.");
      await matches(0,true);
      if(!panel.hidden && (document.activeElement===trigger ||
         (!trigger.isConnected && document.activeElement===document.body))){
        $("relStatus").focus({preventScroll:true});
        $("relRun").scrollIntoView({block:"nearest"});
      }
    }catch(error){
      $("relStatus").textContent="Search incomplete.";
      throw error;
    }
  }
  $("relStop").onclick=async()=>{
    $("relStop").disabled=true;
    try{await send("cancel",{job});}catch(error){message(error.message);}
  };
  $("relPrev").onclick=()=>run(()=>matches(Math.max(0,results.offset-30)));
  $("relNext").onclick=()=>run(()=>matches(results.offset+results.rows.length));
  $("relKind").onchange=$("relRole").onchange=()=>run(()=>matches(0));
  $("relClose").onclick=()=>$("relInspect").close();
  async function inspect(id,side){
    if(!review){show(await api("record",{id}));return;}
    const r=await send("inspect",{id,target:side});
    $("relDetailTitle").textContent="Case "+"AB"[side]+" · Row #"+id;
    evidenceDetails($("relDetail"),r,r.details,caseName(side));
    $("relInspect").showModal();
    $("relInspect").scrollTop=0;
  }
  panel.addEventListener("click",e=>{
    const b=e.target.closest("button");
    if(!b || b.disabled) return;
    const d=b.dataset;
    if(d.open) run(()=>open(+d.open));
    if(d.back) run(async()=>display(await send("back",{index:+d.back})));
    if(d.field) run(()=>search(+d.field,target));
    if(d.target) run(()=>search(field,+d.target));
    if(d.focus) run(()=>inspect(+d.focus,focus().case));
    if(d.inspect) run(()=>inspect(+d.inspect,target));
    if(d.follow) run(async()=>display(await send("follow",{field,target,id:+d.follow})));
  });
})();
