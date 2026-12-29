"use strict";
(() => {
  const grid=$("caseGrid"), inspector=$("caseInspector"), pane=$("libraryPane");
  const fmt=n=>n==null?"—":BigInt(n).toLocaleString("en-US").replaceAll(",",",<wbr>");
  const text=v=>String(v??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
  const stamp=t=>t?'<span class="libTime">'+text(t).replace("T","T<wbr>")+'</span>':"—";
  const badge='<svg class="uiIcon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 4h18v13H3zM8 21h8m-4-4v4M6 8h6m-6 4h3"/></svg>';
  let items=[], chosen=null, init=false, request=0;
  function mode(library){
    pane.hidden=!library;
    $("intake").hidden=library;
    document.body.classList.toggle("browsing",library);
    $("libTab").classList.toggle("active",library);
    $("newFocus").classList.toggle("active",!library);
    if(library) $("newFocus").removeAttribute("aria-current");
    else $("libTab").removeAttribute("aria-current");
    $(library?"libTab":"newFocus").setAttribute("aria-current","page");
    window.scrollTo(0,0);
  }
  function inspect(item){
    chosen=item;
    for(const row of grid.querySelectorAll("[data-inspect]")){
      row.setAttribute("aria-pressed",String(items[Number(row.dataset.inspect)]===chosen));
    }
    if(!item){inspector.replaceChildren();return;}
    const ready=item.status==="ready";
    const kinds=[...(item.kinds||[])].sort((a,b)=>Number(BigInt(b.n)-BigInt(a.n))||a.kind.localeCompare(b.kind));
    const timeline=k=>{
      if(!k.first&&!k.last)return '<span class="noTime">Undated</span>';
      if(!k.span)return '<span class="libWarn">UTC range unverified</span>';
      const [x,y]=k.span;
      if(!Number.isFinite(x)||!Number.isFinite(y))return "—";
      return '<svg class="rangeLine" viewBox="0 0 100 12" preserveAspectRatio="none" aria-hidden="true">'+
        '<path d="M0 6H100" stroke="#dfe6eb" stroke-width="1"/><path d="M'+x+' 6H'+y+'" stroke="currentColor" stroke-width="5"/>'+
        '<path d="M'+x+' 1v10M'+y+' 1v10" stroke="currentColor" vector-effect="non-scaling-stroke" stroke-width="2"/></svg>';
    };
    const meta=ready?[item.format||"Artifact folder",item.volume!=null?"Volume "+item.volume:null,
                    item.disk_size?bytes(item.disk_size):null,item.serial?"NTFS "+item.serial:null].filter(Boolean):[];
    const msg={external:"Open this case to review evidence stored outside the library.",
      limited:"The case preview reached its reading limit. No partial counts are shown. Use Refresh cases to retry, or open the case to review its inventory.",
      legacy:"Open this older case to load its full inventory.",unavailable:"Check the storage device or use Open existing case to locate the database."};
    inspector.innerHTML='<div class="inspectorHead"><div><h3>'+text(item.title)+'</h3><bdi>'+text(item.path)+'</bdi></div>'+
      '<button class="primary" id="inspectOpen">Open case <svg class="line"><use href="#arrow"/></svg></button></div>'+
      (!ready?'<p role="status" class="'+(item.status==="limited"?"libPreviewLimit":"libMissing")+'">'+
        text(msg[item.status]||"Open this case for details.")+'</p>':
      '<div class="libMeta">'+meta.map(s=>'<span>'+text(s)+'</span>').join("")+'</div>'+
      '<div class="libScroll"><table aria-label="Indexed artifact ranges"><thead><tr><th>Artifact</th>'+
      '<th>Records</th><th>First observed</th><th>Observed span</th><th>Last observed</th><th>Issues</th></tr></thead><tbody>'+
      kinds.map(k=>'<tr><th scope="row">'+text(k.kind)+'</th>'+
        '<td>'+fmt(k.n)+'</td>'+
        '<td>'+stamp(k.first)+'</td>'+
        '<td>'+timeline(k)+'</td>'+
        '<td>'+stamp(k.last)+'</td>'+
        '<td class="'+(k.issues?"libWarn":"")+'">'+fmt(k.issues)+'</td></tr>').join("")+
      '</tbody></table></div><p class="libCaption">Spans use verified UTC readings. Gaps may exist. Review parser issues in Evidence coverage.</p>');
    $("inspectOpen").onclick=()=>openCase(item.path);
  }
  function list(){
    const needle=$("libSearch").value.trim().toLowerCase();
    const rows=items.filter(c=>(c.title+" "+c.path).toLowerCase().includes(needle));
    $("libCount").textContent=rows.length+(rows.length===1?" recent case":" recent cases");
    if(!rows.length){
      grid.innerHTML='<p class="libMissing">'+(items.length?"No matching cases.":"Open an existing database or create a case to begin.")+'</p>';
      inspect(null);
      return;
    }
    grid.innerHTML='<div class="libRow libLabels"><span>Case name</span><span>Evidence</span><span>Records</span><span>Database</span><span></span></div>'+
      rows.map(c=>'<div class="libRow"><button data-inspect="'+items.indexOf(c)+'" title="'+text(c.path)+'">'+badge+'<bdi>'+text(c.title)+'</bdi></button>'+
        '<span>'+text(c.status==="ready"?(c.format||"Artifact folder"):({external:"Outside library",legacy:"Older index",limited:"Preview limit",unavailable:"Unavailable"})[c.status])+'</span>'+
        '<span>'+fmt(c.records)+(c.status==="limited"?'<span class="libLimitSmall"> · Preview limit</span>':"")+
        '</span><span>'+(c.bytes?bytes(c.bytes):"—")+'</span>'+
        '<button class="openRow" data-open="'+items.indexOf(c)+'" aria-label="Open '+text(c.title)+'">Open <svg class="line" aria-hidden="true"><use href="#arrow"/></svg></button></div>').join("");
    inspect(rows.find(c=>c.path===chosen?.path)||rows[0]);
  }
  async function load(){
    const n=++request;
    $("libCount").textContent="Reading case indexes…";
    try{
      const response=await fetch("library");
      if(!response.ok) throw Error();
      const data=await response.json();
      if(n!==request)return;
      items=data;
      list();
    }catch{
      if(n!==request) return;
      $("libCount").textContent="Unable to read the library. Use Open existing case.";
      grid.replaceChildren();
      inspect(null);
    }
  }
  grid.onclick=e=>{
    const row=e.target.closest(".libRow");
    if(!row||row.classList.contains("libLabels"))return;
    const item=items[Number(row.querySelector("[data-inspect]").dataset.inspect)];
    if(e.target.closest("[data-open]") || e.detail===2)openCase(item.path);
    else inspect(item);
  };
  grid.onkeydown=e=>{
    if(!e.target.matches("[data-inspect]"))return;
    if(e.key==="Enter"){e.preventDefault();openCase(items[Number(e.target.dataset.inspect)].path);}
    if(e.key==="ArrowDown" || e.key==="ArrowUp"){
      e.preventDefault();
      const rows=[...grid.querySelectorAll("[data-inspect]")];
      const next=rows[rows.indexOf(e.target)+(e.key==="ArrowDown"?1:-1)];
      if(next){next.click();next.focus();}
    }
  };
  $("libRefresh").onclick=load;
  $("libSearch").oninput=list;
  $("libTab").onclick=()=>{mode(true);load();};
  $("newFocus").onclick=()=>{mode(false);$("name").focus();};
  $("libOpen").onclick=()=>$("open").click();
  $("libNew").onclick=()=>$("newFocus").click();
  document.addEventListener("import-start",()=>{if(!pane.hidden)mode(false);});
  document.addEventListener("library-change",e=>{
    if(!init){mode(Boolean(e.detail.recent.length && !e.detail.job));init=true;}
    if(!pane.hidden) load();
  });
})();
