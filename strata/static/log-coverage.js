"use strict";

(() => {
  const list=$("logWindows"), view=$("logExplorer");
  view.innerHTML=
    '<div class="logActions"><button id="logBack">← All Windows logs</button>'+
    '<div class="exports" id="logExports" hidden><a id="logCSV" download="log-coverage.csv">Export CSV</a>'+
    '<a id="logJSON" download="log-coverage.json">Export JSON</a></div></div>'+
    '<h2 id="logTitle" tabindex="-1"></h2><p id="logSummary"></p>'+
    '<details id="logCitation"><summary>Source and verification</summary><div id="logSource"></div></details>'+
    '<div role="status" id="logNotice" hidden></div>'+
    '<form id="logFilter"><label>Provider<input type="search" maxlength="256" id="logProvider" placeholder="Name contains…" spellcheck="false"></label>'+
    '<label>Event ID<input type="search" id="logCode" maxlength="5" inputmode="numeric" placeholder="Any ID"></label>'+
    '<label>Show<select id="logSubset"><option value="">All event IDs</option><option value="omitted">Outside timeline</option>'+
    '<option value="indexed">Indexed</option></select></label>'+
    '<label>Order by<select id="logOrder"><option value="omitted">Most omitted</option><option value="count">Most records</option>'+
    '<option value="id">Event ID</option></select></label><button type="reset">Reset</button></form>'+
    '<p id="logStatus" tabindex="-1" role="status"></p><div id="logResults"></div>'+
    '<div class="pager" id="logPager" hidden><button id="logPrev">Previous</button><span id="logRange"></span><button id="logNext">Next</button></div>'+
    '<p id="logLimits">Counts cover the entire log. Use the timeline for time filters. Exports include all matching event IDs across pages.</p>';
  const source=$("logSource"), form=$("logFilter"), subset=$("logSubset"), order=$("logOrder");
  const results=$("logResults"), status=$("logStatus"), pager=$("logPager"), downloads=$("logExports");
  let sid, version=0, timer, result, selected;
  const count=n=>n==null?"—":num(n);
  const when=t=>t?'<time>'+reviewTime(t)+'</time>':"—";
  function row(r,i){
    const record=r.sample_record_id?'<small>Sample record '+esc(r.sample_record_id)+'</small>':"";
    const code=r.indexed?'<button data-open="'+i+'" aria-label="Open '+esc(r.provider)+' event '+esc(r.event_id)+' in timeline">'+esc(r.event_id)+' ›</button>':esc(r.event_id);
    return '<tr><th scope="row">'+code+'</th><td><bdi>'+esc(r.provider)+'</bdi><small>'+esc(r.action||"Outside timeline")+'</small>'+record+'</td>'+
      '<td data-label="Decoded">'+count(r.decoded)+'</td><td data-label="Indexed">'+count(r.indexed)+'</td>'+
      '<td data-label="Omitted" class="'+(r.omitted?'logGap':'')+'">'+count(r.omitted)+'</td>'+
      '<td data-label="Observed UTC">'+when(r.first)+(r.last&&r.first!==r.last?'<br>'+when(r.last):"")+'</td></tr>';
  }
  function render(data,params){
    const s=data.source, legacy=data.mode==="indexed_only";
    const outside=s.decoded==null?null:s.decoded-s.indexed;
    $("logTitle").textContent=s.path.split(/[\\/]/).pop().replace(/%4/g," / ");
    $("logSummary").textContent="Source "+s.id+"   ·   "+count(s.decoded)+" decoded   ·   "+count(s.indexed)+" indexed"+
      (outside!=null?"   ·   "+count(outside)+" outside timeline":"");
    source.innerHTML='<bdi>'+esc(s.path)+'</bdi><br>SHA-256 <code>'+esc(s.sha256)+'</code><br>Imported with STRATA '+esc(s.import_version||"version unavailable")+
      (s.warnings.length?'<ul>'+s.warnings.map(w=>'<li>'+esc(w)+'</li>').join("")+'</ul>':"");
    const notices=[];
    if(legacy) notices.push("Only indexed event IDs are available. Reimport the original log into a new case for decoded counts by ID.");
    if(s.unclassified) notices.push(num(s.unclassified)+" records are outside the breakdown. Provider or ID metadata was invalid or the grouping limit was reached.");
    if(s.issues){
      const count=num(s.issues)+" source warning"+(s.issues===1?"":"s");
      notices.push(count+". "+(s.warnings.length<s.issues?
        "Source and verification shows "+num(s.warnings.length)+" retained messages.":
        "See Source and verification for details."));
    }
    $("logNotice").hidden=!notices.length;
    $("logNotice").textContent=notices.join(" ");
    subset.querySelector('[value="omitted"]').disabled=legacy;
    order.querySelector('[value="omitted"]').disabled=legacy;
    if(legacy && order.value==="omitted") order.value="count";
    const {total,offset,page_size:size}=data;
    status.textContent=num(total)+" of "+num(data.groups)+" provider and event ID pairs. "+
      (total?"Select a linked ID to view its indexed records.":"No matches for this selection.");
    results.innerHTML=total?'<table><thead><tr><th>ID</th><th>Provider and event</th><th>Decoded</th><th>Indexed</th><th>Omitted</th><th>Observed UTC</th></tr></thead>'+
      '<tbody>'+data.records.map(row).join("")+'</tbody></table>':"";
    pager.hidden=total<=size;
    $("logPrev").disabled=offset===0;
    $("logNext").disabled=offset+size>=total;
    $("logRange").textContent=num(offset+1)+"–"+num(Math.min(total,offset+size))+" of "+num(total);
    $("logCSV").href="log-coverage.csv?"+new URLSearchParams(params);
    $("logJSON").href="log-coverage.json?"+new URLSearchParams(params);
    // An unreadable source can have warnings but no event ID rows.
    // JSON still carries the source, filters and coverage limitations.
    $("logCSV").hidden=!total;
    downloads.hidden=false;
  }
  function invalidate(){
    clearTimeout(timer);
    ++version;
    result=null;
    downloads.hidden=pager.hidden=true;
    results.replaceChildren();
    status.textContent="Reading event coverage…";
  }
  async function load(offset=0){
    invalidate();
    const seq=version;
    const params={log_source:sid,q:$("logProvider").value.trim(),event_id:$("logCode").value.trim(),
                  scope:subset.value,sort:order.value};
    if(params.event_id && (!/^[0-9]{1,5}$/.test(params.event_id)||Number(params.event_id)>65535)){
      status.textContent="Use one event ID from 0 to 65535.";return;
    }
    try{
      const data=await api("log-coverage",{...params,offset});
      if(seq!==version) return;
      render(data,params);
      result=data;
    }catch{
      if(seq===version) status.textContent="Coverage unavailable. Check the filters or reopen the case.";
    }
  }
  function reset(){
    $("logProvider").value=$("logCode").value=subset.value="";
    order.value=order.options[0].disabled?"count":"omitted";
    load();
  }
  list.onclick=e=>{
    const item=e.target.closest("button[data-log]");
    if(!item) return;
    sid=item.dataset.log;
    view.hidden=false;list.hidden=true;
    $("logTitle").textContent="Event IDs";
    $("logSummary").textContent=source.textContent="";
    $("logCitation").open=false;
    $("logNotice").hidden=true;
    subset.options[1].disabled=order.options[0].disabled=false;
    reset();
    $("logTitle").focus({preventScroll:true});
    view.scrollIntoView({block:"start"});
  };
  $("logBack").onclick=()=>{
    invalidate();
    view.hidden=true;list.hidden=false;
    list.querySelector('button[data-log="'+sid+'"]')?.focus();
  };
  form.onreset=e=>{e.preventDefault();reset();};
  form.onsubmit=e=>{e.preventDefault();load();};
  $("logProvider").oninput=$("logCode").oninput=()=>{invalidate();timer=setTimeout(()=>load(),220);};
  subset.onchange=order.onchange=()=>load();
  results.onclick=e=>{
    const item=e.target.closest("[data-open]");
    if(!item || !result) return;
    selected=item;
    focusLog(result.source,result.records[Number(item.dataset.open)]);
  };
  $("backToCoverage").onclick=()=>{
    page("coverage");
    if(selected?.isConnected && !view.hidden){selected.focus();selected.scrollIntoView({block:"center"});}
    else (view.hidden?list:view).scrollIntoView({block:"start"});
  };
  function move(step){
    if(!result) return;
    focusReviewPage(status,load(result.offset+step*result.page_size));
  }
  $("logPrev").onclick=()=>move(-1);
  $("logNext").onclick=()=>move(1);
})();
