"use strict";
(() => {
  // The read-only 'view' command does not expose POST routes.
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return;
  const root=$("indicatorReview"), tab=$("indicators");
  const types={ip:"IP address",tcp:"TCP endpoint",filename:"File name",sha256:"SHA-256",
    account:"Account",service:"Service",task:"Task",path:"Path",domain:"Domain",registry:"Registry key"};
  const letters=["A","B"];
  const label=(i,name)=>'<span class="iocLetter">'+letters[i]+'</span><bdi>'+esc(name)+'</bdi>';
  let loaded=false, job="", peer="", report=null, busy=false, selected=0, side=0, generation=0;
  tab.hidden=false;
  root.innerHTML=
    '<div class="heading"><h1>Indicators</h1><div id="iocExports" class="exports" hidden>'+
      '<a download="STRATA-indicators.html" id="iocHtml">HTML report</a>'+
      '<a download="STRATA-indicators.json" id="iocJson">Export JSON</a></div></div>'+
    '<form id="iocForm" class="panel" autocomplete="off">'+
      '<div class="iocEntry"><div class="iocRow"><label for="iocText">Indicator list</label>'+
      '<input type="file" id="iocFile" accept=".csv,.txt" hidden><button id="iocImport" type="button">Import CSV or text…</button></div>'+
      '<textarea id="iocText" spellcheck="false" required maxlength="131072" autocapitalize="off" autocorrect="off" '+
      'placeholder="192.0.2.10:443&#10;Budget Q1.xlsx&#10;domain,example.org"></textarea>'+
      '<div class="iocRow"><span>Up to 128 entries · UTF-8 · 128 KiB</span><button type="button" id="iocExample">Use example</button></div></div>'+
      '<div class="iocCases"><div id="iocCurrent"></div><div class="iocRow"><label for="iocPeer">Second case · optional</label>'+
        '<button type="button" id="iocPick">Browse…</button></div>'+
      '<select id="iocPeer"><option value="">Current case only</option></select>'+
      '<input type="text" id="iocPath" aria-label="Second case path" placeholder="Path to a STRATA .sqlite case" spellcheck="false" hidden>'+
      '<div class="iocCommands"><button type="button" id="iocReset">Clear</button><button type="submit" class="primary">Search indicators</button></div></div>'+
      '<details id="iocGuide"><summary>Supported formats and matching rules</summary>'+
      '<p>Paste one value per line or use <code>type,value</code>. Import a CSV with <code>Type,Observable</code> headers and an optional <code>Label</code> or <code>Assessment</code> column. Matching uses complete structured values. Windows names ignore case without expanding single letters into multiple characters or equating non-ASCII lookalikes with ASCII. Duplicates share a row.</p>'+
      '<p>Use <code>ip</code>, <code>tcp</code>, <code>sha256</code>, <code>filename</code>, <code>account</code>, <code>path</code>, <code>domain</code>, <code>task</code>, <code>service</code> or <code>registry</code>. Specify types for domains, tasks, services and accounts without a domain. Use an explicit Registry hive such as HKLM or HKCU. HKCU checks every indexed user hive. A plain name is treated as a filename.</p>'+
      '<p>Searches use local indexed fields. No DNS lookup or file upload. A drive-qualified path and a volume-relative NTFS path are separate values. An address in a hostname or shared path can be a reference without a connection.</p></details>'+
    '</form>'+
    '<div class="iocRow" id="iocProgress"><span id="iocNotice" role="status"></span>'+
      '<button id="iocStop" type="button" hidden>Cancel search</button></div>'+
    '<div id="iocReview" hidden><div class="iocRow iocTools"><strong id="iocCount"></strong>'+
      '<label><input type="checkbox" id="iocHits"> Matches only</label>'+
      '<button id="iocEdit" type="button">Edit search</button><button id="iocForget" type="button">Clear</button></div>'+
    '<div id="iocLegend"></div><div class="iocSplit"><div id="iocGrid"></div>'+
      '<section id="iocInspector" aria-label="Indicator details"></section></div>'+
      '<details id="iocCoverage"><summary>Search coverage and limitations</summary><div></div></details></div>';

  const notice=text=>{$("iocNotice").textContent=text;};
  async function post(path,body){
    const response=await fetch(path,{method:"POST",headers:{"Content-Type":"application/json","X-STRATA":"1"},
      body:JSON.stringify(body)});
    const data=parseEvidenceJSON(await response.text());
    if(!response.ok) throw Error(data.error || "Unable to access this search.");
    return data;
  }
  function working(value){
    busy=value;
    for(const el of $("iocForm").elements) el.disabled=value;
    $("iocStop").hidden=!value;
    $("iocStop").disabled=!job;
    $("iocForm").setAttribute("aria-busy",String(value));
  }
  function pathState(){
    $("iocPath").hidden=$("iocPeer").value!=="path";
    $("iocPath").required=!$("iocPath").hidden;
  }
  function edit(){
    $("iocReview").hidden=$("iocExports").hidden=true;
    $("iocForm").hidden=false;
    $("iocGrid").replaceChildren();
    $("iocInspector").replaceChildren();
    $("iocLegend").replaceChildren();
    $("iocCoverage").querySelector("div").replaceChildren();
    $("iocHits").checked=false;
    report=null;
    notice("");
  }
  async function clear(){
    if(busy)return;
    ++generation;
    const previous=job;
    job=peer="";
    edit();
    $("iocForm").reset();
    $("iocPeer").value="";
    pathState();
    $("iocText").focus();
    if(previous) await post("indicators",{action:"clear",job:previous}).catch(()=>{});
  }
  tab.onclick=async()=>{
    page("indicators");
    if(loaded){
      if(report) revealSelection();
      return;
    }
    try{
      if(!info) info=await api("summary");
      $("iocCurrent").innerHTML=label(0,info.title);
      const recent=await api("partners");
      $("iocPeer").replaceChildren(new Option("Current case only",""),
          ...recent.map(r=>new Option(r.title+" · "+r.path,r.path)),new Option("Enter a case path…","path"));
      loaded=true;
      pathState();
    }catch{
      notice("Unable to load the case list. Please reopen this case.");
    }
  };
  $("iocPeer").onchange=pathState;
  $("iocPick").onclick=async()=>{
    try{
      const native=window.webkit?.messageHandlers?.pick;
      const path=native ? await native.postMessage("case") : (await post("../../api/pick",{mode:"case"})).path;
      if(path && !busy){
        $("iocPeer").value="path";
        $("iocPath").value=path;
        pathState();
      }
    }catch{
      $("iocPeer").value="path";
      pathState();
      notice("Enter the second case path below the list.");
    }
  };
  $("iocImport").onclick=()=>$("iocFile").click();
  $("iocFile").onchange=async()=>{
    const file=$("iocFile").files[0];
    if(!file) return;
    const g=++generation;
    $("iocFile").value="";
    try{
      if(file.size>131072) throw Error("Choose a list of 128 KiB or less.");
      const text=new TextDecoder("utf-8",{fatal:true}).decode(await file.arrayBuffer());
      if(g!==generation || busy) return;
      $("iocText").value=text;
      notice(file.name+" · Ready to search");
    }catch(error){notice(error instanceof TypeError ? "Use a UTF-8 CSV or text file." : error.message);}
  };
  $("iocExample").onclick=()=>{
    $("iocText").value="Budget Q1.xlsx\nTravel.pdf\n192.0.2.10:443\ndomain,example.org";
    notice("Example list loaded. Replace it with indicators from your investigation.");
  };
  $("iocText").oninput=()=>{++generation;notice("");};
  $("iocEdit").onclick=()=>{edit();$("iocText").focus();};
  $("iocForget").onclick=$("iocReset").onclick=clear;


  const hasMatches=i=>report.cases.some(c=>c.results[i].count);
  function preview(value){
    // Preserve both ends of a path and avoid splitting a surrogate pair.
    if(value.length<=96) return esc(value);
    const chars=Array.from(value);
    if(chars.length<=68) return esc(value);
    return esc(chars.slice(0,24).join("")+"…"+chars.slice(-44).join(""));
  }
  function selectedValue(value){
    if(value.length<=96) return '<bdi>'+esc(value)+'</bdi>';
    return '<bdi>'+preview(value)+'</bdi><details class="iocFull"><summary>Full indicator</summary>'+
      '<bdi>'+esc(value)+'</bdi></details>';
  }
  function inspect(){
    const entry=report.indicators[selected], c=report.cases[side], r=c.results[selected];
    const active=$("iocGrid").querySelector('[data-index="'+selected+'"]');
    $("iocGrid").querySelectorAll("[data-index]").forEach(row=>row.setAttribute("aria-pressed",String(row===active)));
    $("iocInspector").innerHTML=
      '<div class="iocFocus"><span>'+types[entry.kind]+'</span>'+selectedValue(entry.value)+
      (entry.label?'<p>'+esc(entry.label)+'</p>':'')+'</div>'+
      '<div class="iocSides">'+report.cases.map((v,i)=>
        '<button data-side="'+i+'" aria-pressed="'+(side===i)+'">'+label(i,v.title)+'</button>').join("")+'</div>'+
      '<div class="iocStats"><strong>'+num(r.count)+' matching record'+(r.count===1?'':'s')+'</strong>'+
      (r.first?'<span>'+reviewTime(r.first)+(r.last!==r.first?' – '+reviewTime(r.last):'')+' UTC</span>':'')+
      (r.undated?'<span>'+num(r.undated)+' undated</span>':'')+'</div>'+
      (r.count?'<div class="iocBreakdown">'+Object.entries(r.by_source).map(([kind,n])=>esc(kind)+' <strong>'+num(n)+'</strong>').join(' · ')+'</div>':'')+
      (r.count?'<div class="iocBreakdown" title="Each record counts under its first matching field">Fields · '+
        Object.entries(r.by_field).map(([field,n])=>esc(field)+' <strong>'+num(n)+'</strong>').join(' · ')+'</div>':'')+
      (r.sample_limited?'<p class="iocBreakdown">Large examples reached the text limit. The count includes every match.</p>':"")+
      (r.samples.length?
      '<div class="iocListLabel">Source records · '+num(r.samples.length)+' of '+num(r.count)+' shown'+(side?' · Opens the second case':'')+'</div>'+
      '<div class="iocSamples">'+r.samples.map(s=>'<div class="iocSample"><button type="button" data-source="'+Number(s.id)+'">'+
      '<span class="iocTime">'+reviewTime(s.time)+'</span><span><strong>'+esc(s.action)+'</strong>'+
      '<small>'+esc(s.kind)+(s.record?' · Record '+esc(s.record):' · Row '+num(s.id))+'</small>'+wallClockSummary(s)+
      '<code>'+esc(s.field)+' = <bdi>'+preview(s.observed)+'</bdi></code></span><span aria-hidden="true">'+(side?'↗':'›')+'</span></button>'+reviewSource(s)+'</div>').join("")+'</div>':
      r.count?'<p class="iocEmpty">Inspect the matching records in the case timeline.</p>':
      '<p class="iocEmpty">No matching indexed fields. Review the available evidence before ruling out activity.</p>');
  }

  // Keep the selected row below the sticky header without scrolling the
  // whole workbench or stealing focus from the Matches only checkbox.
  function revealSelection(){
    const grid=$("iocGrid"), active=grid.querySelector('[aria-pressed=true]');
    if(!active || !grid.clientHeight) return;
    const top=active.offsetTop-grid.firstElementChild.offsetHeight;
    if(top<grid.scrollTop || active.offsetTop+active.offsetHeight>grid.scrollTop+grid.clientHeight)
      grid.scrollTop=top;
    return active;
  }

  function grid(){
    const rows=report.indicators.map((entry,i)=>({entry,i})).filter(({i})=>!$("iocHits").checked||hasMatches(i));
    const matches=report.indicators.filter((_,i)=>hasMatches(i)).length;
    $("iocCount").textContent=num(matches)+" of "+num(report.indicators.length)+" indicators matched";
    $("iocGrid").style.setProperty("--iocCases",report.cases.length);
    $("iocGrid").innerHTML='<div class="iocHead"><span>Indicator</span>'+
      report.cases.map((c,i)=>'<span title="'+esc(c.title)+'">'+letters[i]+'</span>').join("")+'</div>'+
      rows.map(({entry,i})=>'<button data-index="'+i+'" class="iocLine"><span><small>'+types[entry.kind]+'</small>'+
        '<bdi title="'+esc(entry.value)+'">'+preview(entry.value)+'</bdi></span>'+
        report.cases.map((c,k)=>'<span aria-label="Case '+letters[k]+' · '+num(c.results[i].count)+' records" class="'+
          (c.results[i].count?'iocMatch':'')+'">'+num(c.results[i].count)+'</span>').join("")+'</button>').join("");
    if(!rows.length){
      $("iocInspector").innerHTML='<p class="iocEmpty">Clear Matches only to review the unmatched indicators.</p>';
      return;
    }
    if(!rows.some(r=>r.i===selected)){
      selected=rows[0].i;
      side=Math.max(0,report.cases.findIndex(c=>c.results[selected].count));
    }
    inspect();
    return revealSelection();
  }

  function display(data){
    report=data;
    $("iocForm").hidden=true;
    $("iocReview").hidden=$("iocExports").hidden=false;
    $("iocHtml").href="indicators.html?job="+encodeURIComponent(job);
    $("iocJson").href="indicators.json?job="+encodeURIComponent(job);
    $("iocLegend").innerHTML=report.cases.map((c,i)=>'<span>'+label(i,c.title)+'</span>').join("");
    $("iocCoverage").querySelector("div").innerHTML=
      '<p>Each record counts once per indicator, under the first matching field. One record can match several indicators. A reference alone does not establish a connection, execution or compromise.</p>'+
      '<p>Only indexed fields are searched. The reports contain full counts and up to '+report.limit+' examples per indicator per case, including source locations and hashes. The examples are a selection, not a timeline.</p>'+
      report.cases.map((c,i)=>'<h3>'+label(i,c.title)+'</h3><p>'+num(c.total)+' records indexed · '+
        Object.entries(c.coverage).map(([k,n])=>esc(k)+' '+num(n)).join(' · ')+'</p>'+
        c.warnings.map(w=>'<p>'+esc(w)+'</p>').join('')).join("");
    notice("");
    selected=Math.max(0,report.indicators.findIndex((_,i)=>hasMatches(i)));
    side=Math.max(0,report.cases.findIndex(c=>c.results[selected].count));
    const active=grid();
    if(active && (document.activeElement===document.body || document.activeElement===$("iocStop")))
      active.focus();
  }
  $("iocHits").onchange=grid;
  $("iocGrid").onclick=e=>{
    const row=e.target.closest("[data-index]");
    if(!row)return;
    selected=Number(row.dataset.index);
    side=Math.max(0,report.cases.findIndex(c=>c.results[selected].count));
    inspect();
    revealSelection();
  };
  $("iocInspector").onclick=async e=>{
    const button=e.target.closest("button");
    if(!button)return;
    if(button.hasAttribute("data-side")){
      side=Number(button.dataset.side);
      inspect();
      $("iocInspector").querySelector('[data-side="'+side+'"]').focus({preventScroll:true});
    }else if(button.dataset.source){
      const id=button.dataset.source;
      if(!/^\d+$/.test(id))return;
      if(side)location.assign("../../"+peer+"#record="+id);
      else try{show(await api("record",{id}));}catch{notice("Unable to open this source record.");}
    }
  };
  $("iocStop").onclick=async()=>{
    $("iocStop").disabled=true;
    try{
      const data=await post("indicators",{action:"cancel",job});
      if(data.status==="cleared"){job="";notice("Search cleared.");}
    }catch(error){notice(error.message);}
  };
  $("iocForm").onsubmit=async e=>{
    e.preventDefault();
    if(busy)return;
    ++generation;
    const mode=$("iocPeer").value, path=mode==="path"?$("iocPath").value.trim():mode;
    if(mode==="path"&&!path){notice("Enter a second case path or select Current case only.");return;}
    const text=$("iocText").value;
    working(true);
    $("iocStop").disabled=true;
    notice("Checking indicators…");
    try{
      peer=path?(await post("../../api/peer",{path})).url:"";
      const key=/^view\/([\w-]+)\/$/.exec(peer);
      if(path&&!key)throw Error("Invalid case link.");
      let data=await post("indicators",{action:"start",text,peer:key?key[1]:""});
      job=data.job;
      $("iocStop").disabled=false;
      while(job && ["running","cancelling"].includes(data.status)){
        notice(data.status==="cancelling"?"Cancelling…":
          "Case "+data.case+" of "+data.cases+" · "+data.phase+" · "+num(data.candidates)+" candidate records checked");
        await new Promise(r=>setTimeout(r,350));
        if(!job)return;
        data=await post("indicators",{action:"status",job});
      }
      if(data.status==="complete") display(data.result);
      else notice(data.error||"Search cancelled. No partial results were kept.");
    }catch(error){notice(error.message);}
    finally{working(false);}
  };
})();
