"use strict";

// Only retain the two cited readings in this page. Keep notes, targets, unrelated
// metadata and the wider timeline out of these local downloads.
function readingForComparison(row,clock){
  const valid=typeof row.sha256==="string" && /^[0-9a-f]{64}$/i.test(row.sha256);
  return {case:String.fromCharCode(65+row.case_index),case_title:row.case_title,id:row.id,
    kind:row.kind,action:row.action,time:row.time,unix_ns:clock.unix_ns,clock:clock.fields,
    source:row.source,locator:row.locator,hash_scope:clock.hash_scope,sha256:valid?row.sha256:null};
}

function compareReadings(first,second){
  const warnings=[];
  let difference_seconds=null;
  if([first,second].every(r=>r.time && typeof r.unix_ns==="string" && /^-?[0-9]{1,21}$/.test(r.unix_ns))){
    const delta=BigInt(second.unix_ns)-BigInt(first.unix_ns);
    const n=delta<0n?-delta:delta;
    difference_seconds=(delta<0n?"-":delta>0n?"+":"")+String(n/1000000000n)+"."+
      String(n%1000000000n).padStart(9,"0");
    if(!delta) warnings.push("Equal indexed times cannot establish event order.");
  }else{
    warnings.push("Both records need one indexed UTC time. Unresolved readings stay separate.");
  }
  if(!first.sha256 || !second.sha256) warnings.push("A source hash is missing or invalid. Verify the original evidence.");
  else if(first.sha256.toLowerCase()===second.sha256.toLowerCase())
    warnings.push("Matching source hashes. Check for repeated evidence.");
  if(!first.locator || !second.locator) warnings.push("A source locator is missing. Check the original record.");
  const limitation="Second minus first, using indexed UTC only. Check clock changes, precision and time basis. "+
    "The difference cannot establish elapsed time, host clock offset or causality.";
  return {difference_seconds,limitation,warnings,records:[first,second]};
}

function timeComparisonCSV(result){
  function cell([key,value]){
    // Preserve signed decimal strings exactly, even for pre-epoch clocks.
    if(key==="difference_seconds" && /^[+-]?[0-9]+\.[0-9]{9}$/.test(value)) return value;
    if(key==="unix_ns" && /^-?[0-9]{1,21}$/.test(value)) return value;
    return localCSVCell(value);
  }
  const rows=result.records.map((r,i)=>({position:i+1,...r,clock:JSON.stringify(r.clock),
    difference_seconds:result.difference_seconds,limitation:result.limitation,warnings:result.warnings.join(" ")}));
  return "\ufeff"+Object.keys(rows[0]).join(",")+"\r\n"+
    rows.map(row=>Object.entries(row).map(cell).join(",")).join("\r\n")+"\r\n";
}

function timeComparisonPanel(panel,container){
  let readings=[];
  const matches=(r,selected)=>selected.case===String.fromCharCode(65+r.case_index) && selected.id===r.id;
  function label(button,r){
    const selected=readings.some(s=>matches(r,s));
    button.setAttribute("aria-pressed",String(selected));
    button.disabled=!selected && readings.length>=2;
    button.textContent=selected?"Remove from comparison":readings.length===1?"Compare with first time":"Compare time";
  }
  function card(r,i){
    const status=r.clock["Local time status"] || r.clock["Time status"];
    const fields=[...Object.entries(r.clock),["Source",r.source],["Record locator",r.locator],
      [r.hash_scope,r.sha256 || "Unavailable"]];
    return '<article><div><strong>'+(i?"Second":"First")+' · Case '+r.case+' · R'+esc(r.id)+'</strong>'+
      '<button type="button" data-remove-time="'+i+'" aria-label="Remove '+(i?"second":"first")+' reading">Remove</button></div>'+
      '<bdi>'+esc(r.case_title)+'</bdi><p>'+esc(r.kind)+' · '+esc(r.action)+'</p>'+
      '<code>'+esc(r.time || (status?"Undated · "+status:"Undated"))+'</code><details><summary>Clock and source</summary><dl>'+
      fields.map(([key,v])=>'<dt>'+esc(key)+'</dt><dd><bdi>'+esc(v)+'</bdi></dd>').join("")+
      '</dl></details></article>';
  }
  function render(focus=false){
    panel.hidden=!readings.length;
    panel.replaceChildren();
    panel.onclick=null;
    for(const b of container.querySelectorAll("[data-compare-time]")) label(b,b.record);
    if(!readings.length) return;
    const result=readings.length===2?compareReadings(...readings):null;
    const summary=result?(result.difference_seconds===null?"Difference unavailable":
      result.difference_seconds+" s"):"Select another record on any page of this timeline.";
    panel.innerHTML='<div class="compareHeading"><h2 tabindex="-1">UTC comparison</h2>'+
      (result?'<button type="button" data-swap>Swap order</button>':"")+
      '<button type="button" data-clear>Clear comparison</button></div>'+
      '<div class="compareResult" role="status">'+(result?"Second minus first · ":"")+'<strong>'+esc(summary)+'</strong></div>'+
      (result?result.warnings.map(w=>'<p class="compareWarning">'+esc(w)+'</p>').join(""):"")+
      '<div class="compareCards">'+readings.map(card).join("")+'</div>'+
      (result?'<p>'+esc(result.limitation)+'</p><div class="compareExports">Export these readings'+
        '<button type="button" data-format="csv" aria-label="Export time comparison as CSV">CSV</button>'+
        '<button type="button" data-format="json" aria-label="Export time comparison as JSON">JSON</button></div>'+
        '<p>Includes case titles, source names and clock fields. Excludes notes and targets.</p>':"");
    panel.onclick=e=>{
      const b=e.target.closest("button");
      if(!b) return;
      const format=b.dataset.format;
      if(format && result){
        const text=format==="csv"?timeComparisonCSV(result):JSON.stringify(result,null,2)+"\n";
        downloadLocal("time-comparison",format,text,b.parentElement);
        return;
      }
      if(b.hasAttribute("data-swap")) readings.reverse();
      if(b.hasAttribute("data-clear")) readings=[];
      if(b.hasAttribute("data-remove-time")) readings.splice(Number(b.dataset.removeTime),1);
      render(true);
      if(!readings.length) $("combinedStatus").focus();
    };
    if(focus){
      panel.querySelector("h2").focus({preventScroll:true});
      panel.scrollIntoView({block:"start"});
    }
  }
  function control(row,clock){
    const b=document.createElement("button");
    b.type="button";
    b.dataset.compareTime="";
    b.record={case_index:row.case_index,id:row.id};
    if(!Number.isSafeInteger(row.id) || row.id<1 || !clock){
      b.disabled=true;
      b.textContent="Time comparison unavailable";
      delete b.dataset.compareTime;
      return b;
    }
    label(b,row);
    b.onclick=()=>{
      const at=readings.findIndex(s=>matches(row,s));
      if(at!==-1) readings.splice(at,1);
      else if(readings.length<2) readings.push(readingForComparison(row,clock));
      render(readings.length===2);
    };
    return b;
  }
  return {control,selected:()=>readings.slice(),restore:(items=[])=>{readings=items;render();}};
}
