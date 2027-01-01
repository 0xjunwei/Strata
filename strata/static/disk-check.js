"use strict";
(()=>{
  const dialog=$("diskCheck"), path=$("diskPath"), run=$("diskRun"), browse=$("diskBrowse");
  const cancel=$("diskCancel"), status=$("diskStatus"), results=$("diskResults");
  let job=null, revision=0, part, expected;

  async function post(body, url="disk-check"){
    const res=await fetch(url,{method:"POST",headers:{"X-STRATA":"1","Content-Type":"application/json"},
      body:JSON.stringify(body)});
    const data=await res.json();
    if(!res.ok) throw new Error(data.error || "Could not complete this comparison.");
    return data;
  }
  function busy(active){
    run.disabled=browse.disabled=path.disabled=active;
    cancel.hidden=!active;
  }
  function forget(){
    revision++;
    if(job) post({action:"clear",job}).catch(()=>{});
    job=null;
    busy(false);
    status.textContent="";
    status.className="";
    results.hidden=true;
    $("diskActual").textContent="";
    for(const id of ["diskCSV","diskJSON"]) $(id).removeAttribute("href");
  }
  $("provenance").addEventListener("click",event=>{
    const button=event.target.closest("[data-disk-input]");
    if(!button) return;
    forget();
    const member=button.dataset.diskInput==="member";
    const range=button.dataset.diskInput==="range";
    part=range || member?button.dataset.diskInput:Number(button.dataset.diskInput);
    const image=info.image, item=range?image.range_hash:member?image.member:image.parts[part-1];
    expected=typeof item?.sha256==="string"?item.sha256.toLowerCase():"";
    $("diskScope").textContent=range?item.basis:member?"Extracted ZIP member":"Physical input "+part+" of "+image.parts.length;
    $("diskLabel").textContent=range?"Offset "+item.offset+" bytes · "+item.bytes+" bytes":item?.name || "Name unavailable";
    $("diskHint").textContent=range?"Choose a raw file containing just these bytes. The copy must start at byte 0.":
      member?"Choose the already extracted disk file. The ZIP archive is checked separately.":
      "Choose one local copy of this input. STRATA reads the file without opening the disk or following other segments.";
    $("diskExpected").textContent=expected || "Unavailable";
    path.value="";
    dialog.showModal();
    dialog.scrollTop=0;
  });
  path.oninput=forget;
  $("diskClose").onclick=()=>dialog.close();
  dialog.onclose=()=>{forget(); path.value="";};
  browse.onclick=async()=>{
    forget();
    const current=revision;
    try{
      const native=window.webkit?.messageHandlers?.pick;
      const file=native?await native.postMessage("image"):(await post({mode:"image"},"../../api/pick")).path;
      if(current!==revision || !file) return;
      path.value=file;
      run.focus();
    }catch{
      if(current===revision) status.textContent="File picker unavailable. Enter a local file path.";
    }
  };
  cancel.onclick=()=>{
    forget();
    status.textContent="Check cancelled. No result retained.";
    path.focus();
  };
  $("diskForm").onsubmit=async event=>{
    event.preventDefault();
    if(run.disabled) return;
    forget();
    const current=revision;
    busy(true);
    status.textContent="Opening case…";
    try{
      let state=await post({action:"start",file:path.value,part,expected});
      if(current!==revision){
        post({action:"clear",job:state.job}).catch(()=>{});
        return;
      }
      job=state.job;
      while(state.status==="running" || state.status==="cancelling"){
        status.textContent=state.phase+(state.candidates?" · "+state.candidates+"%":"…");
        await new Promise(resolve=>setTimeout(resolve,250));
        if(current!==revision) return;
        state=await post({action:"status",job});
        if(current!==revision) return;
      }
      if(state.status!=="complete") throw new Error(state.error || "Check cancelled.");
      const r=state.result;
      status.textContent=r.result+" · "+r.checked_utc.replace("T"," ").replace("+00:00"," UTC");
      status.className=r.result==="Matched"?"matched":"warning";
      $("diskSize").textContent="Saved "+r.expected_bytes+" bytes · Selected "+r.observed_bytes+" bytes";
      $("diskActual").textContent=r.observed_sha256 || "Skipped because sizes differ";
      $("diskLimits").textContent=r.limits+" Exports omit file paths.";
      for(const fmt of ["csv","json"]) $("disk"+fmt.toUpperCase()).href="disk-check."+fmt+"?job="+encodeURIComponent(job);
      results.hidden=false;
    }catch(error){
      if(current!==revision) return;
      forget();
      status.textContent=error.message;
      status.className="warning";
    }
    busy(false);
    status.focus();
  };
})();
