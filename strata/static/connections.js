"use strict";
(() => {
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return;
  const tab=$("connections"), panel=$("comparison");
  tab.hidden=false;
  panel.innerHTML=
    '<div class="heading"><h1>Connections</h1><div class="exports" id="pairExports" hidden>'+
    '<a download="STRATA-connections.html" id="pairHtml">HTML report</a>'+
    '<a download="STRATA-connections.json" id="pairJson">Export JSON</a></div></div>'+
    '<form id="pairForm" class="panel" autocomplete="off">'+
      '<div class="pairClient"><span class="label">Client · current case</span><strong id="pairSource"></strong></div>'+
      '<span class="pairArrow" aria-hidden="true">→</span>'+
      '<div class="pairTarget"><label for="pairRecent" class="label">Server · second case</label>'+
      '<div class="pairInputs"><select id="pairRecent"></select><button type="button" id="pairPick">Browse…</button></div>'+
      '<input id="pairPath" aria-label="Server case path" placeholder="Path to a STRATA .sqlite case" spellcheck="false" hidden></div>'+
      '<label class="pairWindow"><span class="label">Tolerance</span><select id="pairWindow">'+
      [1,2,3,5,10,15,30,60].map(s=>'<option value="'+s+'"'+(s===3?' selected':'')+'>± '+s+' s</option>').join("")+
      '</select></label><button type="submit" id="pairRun">Compare cases</button>'+
      '<p>Compare RDP connections and WinRM shells locally. Both cases stay read-only. Open the other case first to reverse direction.</p>'+
    '</form><p id="pairStatus" role="status"></p><div id="pairOutput"></div>';
  let loaded=false, busy=false, peer="", dataset=null, filter="All", visible=0, results=[];
  async function action(name,args){
    const res=await fetch("../../api/"+name,{method:"POST",headers:{"Content-Type":"application/json","X-STRATA":"1"},
      body:JSON.stringify(args)});
    const data=await res.json();
    if(!res.ok) throw new Error(data.error || "Unable to open this case.");
    return data;
  }
  function reset(){
    $("pairExports").hidden=true;
    $("pairOutput").replaceChildren();
    $("pairStatus").textContent="";
    $("pairPath").hidden=!!$("pairRecent").value;
    dataset=null;
  }
  tab.onclick=async()=>{
    page("connections");
    if(!info) info=await api("summary");
    $("pairSource").textContent=info.title;
    if(info.demo){
      $("pairForm").hidden=true;
      $("pairStatus").textContent="Open two evidence cases to compare sessions. The demo is excluded.";
      return;
    }
    if(loaded) return;
    try{
      const recent=await api("partners");
      $("pairRecent").replaceChildren(...recent.map(r=>new Option(r.title+" · "+r.path,r.path)),
        new Option("Enter a case path…",""));
      loaded=true;
      reset();
    }catch{
      $("pairStatus").textContent="Could not list recent cases. Browse to a case or paste its path.";
      $("pairPath").hidden=false;
    }
  };
  $("pairRecent").onchange=$("pairWindow").onchange=$("pairPath").oninput=reset;
  $("pairPick").onclick=async()=>{
    try{
      const native=window.webkit?.messageHandlers?.pick;
      const path=native ? await native.postMessage("case") : (await action("pick",{mode:"case"})).path;
      if(path && !busy){
        $("pairRecent").value="";
        $("pairPath").value=path;
        reset();
      }
    }catch(error){
      $("pairRecent").value="";
      reset();
      $("pairStatus").textContent=error.message;
    }
  };
  function cite(e,side){
    const fields=Object.entries(e.fields).map(([k,v])=>'<div><b>'+esc(k)+'</b> '+esc(v)+'</div>').join("");
    return '<div class="pairRef"><div><strong>'+esc(e.role)+'</strong><time>'+esc(e.time)+'</time></div>'+
      '<button type="button" data-side="'+side+'" data-observation="'+esc(e.id)+'">Event '+esc(e.event)+' · Record '+esc(e.record)+' ↗</button>'+
      (fields?'<div class="pairFields">'+fields+'</div>':'')+'</div>';
  }
  function sideBody(m,side,label){
    return '<div class="pairSide"><span class="label">'+label+'</span><strong>'+esc(m[side+"_host"])+'</strong>'+
      m[side].map(e=>cite(e,side)).join("")+'</div>';
  }
  function row(m){
    return '<details class="pairRow"><summary><span class="pairProtocol">'+esc(m.protocol)+'</span>'+
      '<time>'+esc(stamp(m.client_time))+'</time><bdi>'+esc(m.account)+'</bdi><span>'+esc(m.outcome)+'</span>'+
      '<span class="pairDelta">'+(m.delta_ms>0?"+":"")+esc(m.delta_ms)+' ms</span></summary>'+
      '<div class="pairWhy"><strong>'+esc(m.source_ip)+' → '+esc(m.target_ip||m.server_host)+'</strong>'+
      '<p>'+esc(m.basis)+'</p></div><div class="pairSides">'+sideBody(m,"client","Client")+
      sideBody(m,"server","Server")+'</div><p class="pairHelp">Open a client record here. Opening a server record switches to its case so notes stay with the right evidence.</p></details>';
  }
  function next(){
    const end=Math.min(visible+25,results.length);
    $("pairRows").insertAdjacentHTML("beforeend",results.slice(visible,end).map(row).join(""));
    visible=end;
    $("pairMore").hidden=visible>=results.length;
  }
  function refresh(){
    const query=$("pairSearch").value.trim().toLowerCase();
    results=dataset.matches.filter(m=>(filter==="All" || m.protocol===filter) &&
      (!query || [m.account,m.client_host,m.server_host,m.source_ip,m.target_ip].some(v=>v?.toLowerCase().includes(query))));
    for(const b of $("pairFilters").querySelectorAll("button")) b.setAttribute("aria-pressed",String(b.dataset.filter===filter));
    $("pairRows").replaceChildren();
    $("pairSummary").textContent=results.length+" of "+dataset.matches.length+" matches · Client UTC · Difference is server minus client. Exports include all matches.";
    visible=0;
    next();
    if(!results.length) $("pairRows").innerHTML='<p class="empty">'+(dataset.matches.length?
      "No pairs match these filters.":"No unique matches. Check the host direction, log coverage and time tolerance.")+'</p>';
  }
  function render(){
    const d=dataset, c=d.client.counts, s=d.server.counts;
    filter="All";
    $("pairOutput").innerHTML='<div class="pairCaption"><h2>'+esc(d.client.title)+' → '+esc(d.server.title)+'</h2>'+
      '<div class="pairTools"><div id="pairFilters">'+["All","RDP","WinRM"].map(k=>
        '<button type="button" data-filter="'+k+'">'+k+' '+d.matches.filter(m=>k==="All"||m.protocol===k).length+'</button>').join("")+'</div>'+
      '<input type="search" id="pairSearch" aria-label="Filter session matches" placeholder="Account, host or IP…"></div></div>'+
      '<p id="pairSummary" role="status"></p><div class="panel"><div id="pairRows"></div>'+
      '<button class="more" id="pairMore">Show more sessions ↓</button></div>'+
      '<details class="panel pairLimits"'+(d.matches.length?"":" open")+'><summary>Evidence checks · '+d.unmatched.length+' unmatched client events</summary>'+
      '<div><p>Client observations include '+c[1025]+' RDP connections, '+c[6]+' WinRM initializations and '+c[3]+' outbound Sysmon events.</p>'+
      '<p>Server observations include '+s[21]+' session logons, '+s[25]+' reconnections, '+s[91]+' WinRM shells and '+s[3]+' outbound Sysmon events.</p>'+
      '<p>'+esc(d.limits)+'</p><p>'+num(d.client.invalid+d.server.invalid)+' invalid observations skipped. Only unique pairs within ±'+d.window+' seconds are counted.</p>'+
      d.unmatched.map(u=>'<div class="pairGap"><strong>'+esc(u.reason)+'</strong>'+cite(u.anchor,"client")+'</div>').join("")+
      '</div></details>';
    $("pairMore").onclick=next;
    $("pairSearch").oninput=refresh;
    $("pairFilters").onclick=e=>{if(e.target.dataset.filter){filter=e.target.dataset.filter;refresh();}};
    refresh();
  }
  $("pairOutput").addEventListener("click",async e=>{
    const b=e.target.closest("[data-observation]");
    if(!b) return;
    const id=b.dataset.observation;
    if(!/^\d+$/.test(id)) return;
    if(b.dataset.side==="server") location.assign("../../"+peer+"#record="+id);
    else show(await api("record",{id}));
  });
  $("pairForm").onsubmit=async event=>{
    event.preventDefault();
    if(busy) return;
    reset();
    const path=$("pairRecent").value||$("pairPath").value.trim();
    if(!path){$("pairStatus").textContent="Select the server case or enter its path.";return;}
    busy=true;
    for(const x of $("pairForm").elements) x.disabled=true;
    $("pairStatus").textContent="Checking client events and server sessions…";
    try{
      peer=(await action("peer",{path})).url;
      const key=/^view\/([\w-]+)\/$/.exec(peer);
      if(!key) throw new Error("Invalid local case link.");
      const query="?"+new URLSearchParams({peer:key[1],window:$("pairWindow").value});
      const response=await fetch("connections"+query);
      const data=await response.json();
      if(!response.ok) throw new Error(data.error || "Comparison failed. Verify both cases are available.");
      dataset=data;
      $("pairStatus").textContent="";
      render();
      const reviewed=query+"&reviewed="+encodeURIComponent(data.fingerprint);
      $("pairHtml").href="connections.html"+reviewed;
      $("pairJson").href="connections.json"+reviewed;
      $("pairExports").hidden=false;
    }catch(error){
      $("pairStatus").textContent=error.message;
    }finally{
      busy=false;
      for(const x of $("pairForm").elements) x.disabled=false;
    }
  };
})();
