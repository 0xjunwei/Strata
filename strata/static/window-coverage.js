"use strict";
(()=>{
  const from=$("from"), to=$("to"), run=$("countWindow"), status=$("windowStatus");
  const rows=$("windowRows"), results=$("windowResults"), size=10;
  let generation=0, offset=0, counts=null, sources=null;

  function clear(){
    generation++;
    results.hidden=true;
    rows.replaceChildren();
    counts=sources=null;
    status.textContent="";
    for(const id of ["windowCSV","windowJSON"]) $(id).removeAttribute("href");
    run.disabled=!from.value || !to.value || !from.validity.valid || !to.validity.valid ||
      $("viewWindow").disabled;
  }
  for(const field of [from,to]) field.addEventListener("input",clear);
  $("clear").addEventListener("click",clear);

  function display(index){
    offset=index;
    const stop=Math.min(offset+size,counts.sources.length);
    rows.innerHTML=counts.sources.slice(offset,stop).map(r=>{
      const source=sources.get(r.source_id);
      const name=source?'<bdi>'+esc(source.path)+'</bdi>':"";
      const count=num(r.count)+(r.count===1?" record":" records");
      const review=r.count && source && canReviewSource(source) && source.kind===r.kind?
        '<button data-window-source="'+esc(r.source_id)+'" aria-label="'+count+' in source '+esc(r.source_id)+
        ' · Review in timeline">'+count+' ›</button>':'<strong>'+count+'</strong>';
      const bounds=r.first?reviewTime(r.first)+'<br>'+reviewTime(r.last):"Unavailable";
      return '<article><div><strong>'+esc(r.kind)+'</strong> · Source '+esc(r.source_id)+name+
        (r.issues?'<span class="warning">Check source warnings</span>':'')+'</div>'+
        '<div><small>Source bounds · UTC</small>'+bounds+'</div>'+
        '<div><small>In window</small>'+review+
        (r.count && r.status==="Records in window"?"":'<span>'+esc(r.status)+'</span>')+
        (r.undated==null?'<span>Undated count unavailable</span>':r.undated?'<span>'+num(r.undated)+' undated</span>':'')+
        '</div></article>';
    }).join("");
    $("windowPages").hidden=counts.sources.length<=size;
    $("windowPrev").disabled=offset===0;
    $("windowNext").disabled=stop===counts.sources.length;
    const position="Sources "+num(offset+1)+"–"+num(stop)+" of "+num(counts.sources.length);
    $("windowPosition").textContent=position;
    status.textContent=num(counts.total)+(counts.total===1?" record":" records")+" in "+
      num(counts.matching_sources)+" of "+num(counts.sources.length)+" sources"+
      (counts.sources.length>size?" · Showing "+num(offset+1)+"–"+num(stop):"")+
      (counts.total?"":". Zero records cannot establish inactivity.");
  }
  for(const [id,step] of [["windowPrev",-size],["windowNext",size]]){
    $(id).onclick=()=>{
      display(offset+step);
      status.focus();
      status.scrollIntoView({block:"start"});
    };
  }
  rows.onclick=event=>{
    const button=event.target.closest("button[data-window-source]");
    if(button && counts) reviewTimelineSource(sources.get(button.dataset.windowSource),button,counts);
  };
  run.onclick=async()=>{
    if(!from.reportValidity() || !to.reportValidity()) return;
    clear();
    if(run.disabled) return;
    const request=generation, filters={start:from.value,end:to.value};
    run.disabled=true;
    status.textContent="Counting indexed records…";
    try{
      const data=await api("window-coverage",filters);
      if(generation!==request) return;
      counts=data;
      sources=new Map(info.sources.map(s=>[String(s.id),s]));
      if(data.sources.length!==sources.size || data.sources.some(row=>{
        const source=sources.get(row.source_id);
        return !source || (row.sha256 && source.sha256!==row.sha256) ||
          (row.indexed!=null && source.n!==row.indexed);
      })){
        status.textContent="The source inventory changed. Reopen the case before counting again.";
        return;
      }
      display(0);
      const query=new URLSearchParams({...filters,reviewed:data.fingerprint});
      $("windowCSV").href="window-coverage.csv?"+query;
      $("windowJSON").href="window-coverage.json?"+query;
      results.hidden=false;
    }catch{
      if(generation===request) status.textContent="Cannot count this window. Check both UTC bounds and the source inventory (up to 16,384 sources).";
    }finally{
      if(generation===request){
        run.disabled=false;
        if(document.activeElement===document.body && !$("inventory").hidden) status.focus();
      }
    }
  };
})();
