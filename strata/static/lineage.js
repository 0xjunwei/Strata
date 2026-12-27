"use strict";

const openProcess = (() => {
  const root=$("ancestry");
  let request=0, state=null, query={};
  root.innerHTML=`
    <div class="heading"><h1>Process tree</h1><button class="pidLink" id="comparePid">PID history ›</button></div>
    <form class="panel treeFilters" id="treeFilters" autocomplete="off">
      <label>Computer<select id="treeHost" aria-label="Computer"></select></label>
      <label>Process or linked endpoint<input type="search" id="treeQuery" maxlength="512"
        placeholder="Executable, PID, GUID, account or IP…" spellcheck="false"></label>
      <label class="treeCheck"><input type="checkbox" id="treeConnected"> With connections</label>
      <button type="submit">Search</button><button type="button" id="treeReset">Reset</button>
    </form>
    <p role="status" id="treeStatus"></p><div id="treeContent"></div>
    <p class="note">Links are leads based on a unique process GUID on the same computer. Check the source records for clock differences, log gaps and PID reuse. A network record alone cannot establish a transfer.</p>`;

  $("comparePid").onclick=()=>window.openPidHistory();
  const when=p=>esc(p.time || "Undated");
  function payloadClock(row){
    const fields=[row.event_time_raw?"Sysmon UtcTime · "+row.event_time_raw:"",row.event_time_status];
    return fields.some(Boolean)?'<small class="treeClock">'+esc(fields.filter(Boolean).join(" · "))+'</small>':"";
  }
  function imageReview(warning,role,path){
    if(!warning) return "";
    const value=path?'<bdi class="event-path">'+esc(path)+'</bdi>':"";
    return '<small class="treeImageWarning"><strong>'+role+'</strong> · '+esc(warning)+value+'</small>';
  }
  const title=p=>esc(p.name || "Image unavailable");
  const pid=p=>"PID "+esc(p.pid || "unknown");
  const hint=s=>'<div class="treeHint">'+esc(s)+'</div>';
  const branch=p=>`<button type="button" data-focus="${p.id}" class="branchNode">
    <strong><bdi>${title(p)}</bdi></strong><span>${pid(p)}</span>
    <span class="treeTime">${when(p)}</span><span aria-hidden="true">›</span>
    ${imageReview(p.parent_image_warning,"Reported parent image",p.parent_image)}
    ${payloadClock(p)}${p.lifetime_warning?'<small class="treeClock">'+esc(p.lifetime_warning)+'</small>':""}</button>`;
  const endpoint=(ip,port)=>esc(networkEndpoint(ip,port));

  function pager(key,total){
    const at=state[key], size=state.page_size;
    if(total<=size) return "";
    return `<div class="treePager">
      <button type="button" data-page="${key}" data-step="-1" ${at?"":"disabled"}>← Prev</button>
      <span>${num(at+1)}–${num(Math.min(total,at+size))} of ${num(total)}</span>
      <button type="button" data-page="${key}" data-step="1" ${at+size>=total?"disabled":""}>Next →</button></div>`;
  }

  function results(){
    return `<div class="panel treeResults"><h2>${num(state.total)} matching process${state.total===1?"":"es"}</h2>
      ${state.matches.length?state.matches.map(p=>`<button class="treePick" data-focus="${p.id}"
      aria-pressed="${p.id===state.selected.id}"><strong><bdi>${title(p)}</bdi></strong>
      <span>${pid(p)}</span><small>${when(p)}${p.network_count?" · "+num(p.network_count)+" connection"+(p.network_count===1?"":"s"):""}</small>
      ${p.user?"<small><bdi>"+esc(p.user)+"</bdi></small>":""}</button>`).join(""):
        '<p class="empty">No matching process creations. Adjust your search or reset the filters.</p>'}
      ${pager("offset",state.total)}</div>`;
  }

  const conflictLink=id=>id?`<button class="treeConflict" data-record="${id}">Inspect conflicting record #${id} ›</button>`:"";

  function network(rows){
    return rows.map(n=>`<button class="treeConnection" data-record="${n.id}">
      <span class="treeTime">${when(n)}</span><span>
        <strong>${networkDirection(n.initiated)} · ${esc(n.protocol || "Network")} · ${endpoint(n.source_ip,n.source_port)} → ${endpoint(n.destination_ip,n.destination_port)}</strong>
        <small>${n.destination_host?esc(n.destination_host)+" · ":""}${title(n)} · ${pid(n)} · Record ${esc(n.record_id||"unknown")}</small>
        <small>Computer · <bdi>${esc(n.computer)}</bdi> · Case row ${esc(n.id)}</small>
        ${payloadClock(n)}
        ${imageReview(n.image_warning,"Network event image",n.image)}
        ${n.omitted?"<small>Omitted · "+esc(n.omitted)+"</small>":""}
        ${n.lifetime_warning?"<small>"+esc(n.lifetime_warning)+"</small>":""}
        ${n.reason?"<small>Unlinked · "+esc(n.reason)+"</small>":""}
      </span><span aria-hidden="true">›</span></button>
      ${conflictLink(n.conflict_id)}`).join("");
  }

  function detail(){
    const p=state.selected;
    if(!p) return "";
    const earliest=state.ancestors[0]||p;
    const reported=[earliest.parent_image,earliest.parent_pid?"PID "+earliest.parent_pid:"",earliest.parent_guid].filter(Boolean);
    return `<div class="treeDetail">
      <section class="panel">
        <div class="treeHead"><h2>${title(p)}</h2>
          <button type="button" data-record="${p.id}">Open event 1 · Record ${esc(p.record_id || "unknown")} ›</button>
        </div>
        <div class="treeFacts">
          <strong>${pid(p)} · ${when(p)}</strong>
          <span>Computer · <bdi>${esc(p.computer)}</bdi> · Case row ${esc(p.id)}</span>
          <span>${esc(p.user || "Account unavailable")}</span>
          ${payloadClock(p)}
          <bdi class="event-path">${esc(p.image||"Image unavailable")}</bdi>
          <span class="event-path">GUID · ${esc(p.guid||"Unavailable")}</span>
        </div>
        ${state.host_usable && Number(p.pid)>0 && Number(p.pid)<=4294967295?'<button class="pidLink" id="treeComparePid">Compare PID '+esc(p.pid)+' across logs ›</button>':""}
        ${state.host_usable && p.identity_warning?hint("Process identity · "+p.identity_warning):""}
        ${conflictLink(p.identity_conflict_id)}
        <h3>Ancestor chain · ${num(state.ancestors.length)}</h3>
        ${state.gap?hint(state.gap+(reported.length?" · Reported parent "+reported.join(" · "):"")):""}
        ${conflictLink(earliest.parent_conflict_id)}
        ${p.lifetime_warning?hint("Parent link · "+p.lifetime_warning):""}
        ${imageReview(p.parent_image_warning,"Reported parent image",p.parent_image)}
        <div class="treeChain">
          ${state.ancestors.map(branch).join("")}
          <div class="treeFocus"><strong>${title(p)}</strong><span>${pid(p)}</span><span>Selected</span></div>
        </div>
        <h3>Direct children · ${num(p.child_count)}</h3>
        ${p.child_count?'<div class="treeChildren">'+state.children.map(branch).join("")+'</div>':
          '<p class="treeNone">No linked child creation records.</p>'}
        ${pager("child_offset",p.child_count)}
      </section>
      <section class="panel" id="treeNetwork">
        <div class="treeHead"><h2>Network activity · ${num(p.network_count)}</h2><span>Event 3</span></div>
        ${p.network_count?network(state.network):'<p class="treeNone">No linked connections in the available records.</p>'}
        ${pager("network_offset",p.network_count)}
      </section></div>`;
  }

  function render(unlinkedOpen){
    $("treeHost").replaceChildren(...state.hosts.map(host=>new Option(host,host,false,host===state.host)));
    $("treeHost").disabled=state.hosts.length<2;
    const unlinked=state.unlinked_count?`<details class="panel" id="treeUnlinked" ${unlinkedOpen?"open":""}>
      <summary>Unlinked network records ${state.host_usable?"on this computer":"under this label"} · ${num(state.unlinked_count)}</summary>
      <p class="treeNone">Select a row to inspect its source. Compare recorded UTC times with process creation, termination and PID reuse. Clock changes can affect the order.</p>
      ${network(state.unlinked)}${pager("unlinked_offset",state.unlinked_count)}</details>`:"";
    $("treeContent").innerHTML=state.warnings.map(hint).join("")+(state.host?
      `<div class="treeNumbers"><strong>${esc(state.host)}</strong>
        <span>Logged UTC</span><span>${num(state.process_count)} process creations</span><span>${num(state.gap_count)} unresolved parents</span>
        <span>${num(state.connection_count-state.unlinked_count)} of ${num(state.connection_count)} network records linked</span></div>
      <div class="treeLayout">${results()}${detail()}</div>${unlinked}`:
      '<div class="panel empty"><strong>No usable Sysmon process or connection records</strong>'+
      '<p>Check Evidence coverage for Windows events. This view uses Sysmon event IDs 1 and 3 with a recorded computer name and checks event 5 for conflicting termination times.</p></div>');
  }

  async function load(args,anchor){
    const ticket=++request;
    const origin=document.activeElement;
    const unlinkedOpen=$("treeUnlinked")?.open && args.host===state?.host;
    const status=$("treeStatus");
    status.textContent="Checking Sysmon records…";
    root.setAttribute("aria-busy","true");
    try {
      const data=await api("lineage",args);
      if(ticket!==request) return;
      state=data;
      query={...args,host:state.host};
      status.textContent="";
      const moveFocus=document.activeElement===origin && $("treeContent").contains(origin);
      render(unlinkedOpen);
      if(anchor && !root.hidden){
        const active=root.querySelector(".treePick[aria-pressed=true]");
        const list=root.querySelector(".treeResults");
        if(active && list && active.offsetTop+active.offsetHeight>list.clientHeight){
          list.scrollTop=active.offsetTop-list.clientHeight/2;
        }
        const destination=root.querySelector(anchor);
        if(moveFocus && destination){
          const control=destination.querySelector("button") || destination;
          if(control.tabIndex<0) control.tabIndex=-1;
          control.focus({preventScroll:true});
        }
        destination?.scrollIntoView({block:"nearest"});
      }
    } catch {
      if(ticket!==request) return;
      state=null;
      $("treeContent").replaceChildren();
      status.textContent="Could not read the process tree. Reset the search or reopen this case.";
    } finally {
      if(ticket===request) root.removeAttribute("aria-busy");
    }
  }

  function search(){
    load({host:$("treeHost").value,q:$("treeQuery").value.trim(),connected:$("treeConnected").checked?1:0});
  }
  $("processes").onclick=()=>{page("processes");if(!state) search();};
  $("treeFilters").onsubmit=e=>{e.preventDefault();search();};
  $("treeHost").onchange=$("treeConnected").onchange=search;
  $("treeReset").onclick=()=>{$("treeQuery").value="";$("treeConnected").checked=false;search();};
  $("treeContent").onclick=async e=>{
    const button=e.target.closest("button");
    if(!button || !state || root.hasAttribute("aria-busy")) return;
    if(button.id==="treeComparePid") return window.openPidHistory(state.selected.id);
    const {focus,record,page:key,step}=button.dataset;
    if(record){
      const ticket=++request;
      try {
        const row=await api("record",{id:record});
        if(ticket===request && !root.hidden) show(row);
      } catch {
        if(ticket===request) $("treeStatus").textContent="Unable to open the source record. Reopen the case and try again.";
      }
    } else if(focus){
      load({...query,id:focus,child_offset:0,network_offset:0},".treeHead");
    } else if(key){
      const args={...query,[key]:state[key]+Number(step)*state.page_size};
      if(key==="offset"){
        delete args.id;
        args.child_offset=args.network_offset=0;
      }
      const anchor={offset:".treeResults h2",child_offset:".treeChildren",
                    network_offset:"#treeNetwork h2",unlinked_offset:"#treeUnlinked summary"};
      load(args,anchor[key]);
    }
  };
  return (id,details)=>{
    $("record").close();
    page("processes");
    $("treeConnected").checked=false;
    $("treeQuery").value=details.ProcessGuid || "";
    load({host:details.Computer,q:$("treeQuery").value,id});
  };
})();
