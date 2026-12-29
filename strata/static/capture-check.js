"use strict";

function captureCheckControls(){
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return "";
  return '<section class="captureCheck" aria-label="Capture verification">'+
    '<button type="button" aria-expanded="false" aria-controls="captureForm">Verify capture…</button>'+
    '<form id="captureForm" hidden autocomplete="off">'+
    '<p>Choose the original capture or a copy on local storage. STRATA reads the entire file if the size matches, '+
    'then compares segment headers if SHA-256 matches. The case stays unchanged.</p>'+
    '<div class="capturePick"><label>Local capture path<input name="capture" required spellcheck="false" '+
    'autocomplete="off" placeholder="Full path to the file"></label>'+
    '<button type="button" name="browse">Browse…</button></div>'+
    '<div><button type="submit" name="run">Start verification</button>'+
    '<button type="button" name="cancel" hidden>Cancel</button>'+
    '<button type="button" name="clear">Clear</button></div>'+
    '<p role="status" aria-live="polite"></p><div class="captureResult" hidden></div></form></section>';
}

function captureCheckResult(data,job){
  const explanation={
    "Matched":"The selected bytes match the case SHA-256 and the saved segment fields agree with the decoded headers.",
    "Size differs":"The selected file has a different size. Hash and header checks were skipped.",
    "SHA-256 differs":"The file size matches but the hash differs. Check the acquisition and file selection.",
    "Map differs":"The hash matches but the saved map disagrees with the decoded headers. Verify the source independently.",
    "Layout unreadable":"The hash matches but the current decoder could not read the layout. Review the capture format."
  };
  const link=fmt=>'<a download href="capture-check.'+fmt+'?job='+encodeURIComponent(job)+
    '" aria-label="Export capture check as '+fmt.toUpperCase()+'">'+fmt.toUpperCase()+'</a>';
  return '<p>'+esc(explanation[data.result] || "Unable to confirm the capture.")+'</p>'+
    '<p>Checked '+esc(data.checked_utc)+' · '+esc(data.layout)+' · '+num(data.segments)+(data.segments===1?' segment':' segments')+'</p>'+
    '<p>Case size · '+esc(data.case_bytes)+' bytes</p><code>Case SHA-256 '+coverageValue(data.case_sha256)+'</code>'+
    '<p>Capture SHA-256 · '+esc(data.capture_sha256_check)+'<br>Segment headers · '+esc(data.segment_check)+'</p>'+
    '<p>This check cannot establish acquisition completeness or case authenticity.</p>'+
    '<div class="mapExports"><span>Export check</span>'+link("csv")+link("json")+'</div>'+
    '<p>Reports include case hashes. The selected path is omitted.</p>';
}

function setupCaptureCheck(){
  const form=$("captureForm");
  if(!form) return;
  const toggle=form.previousElementSibling, fields=form.elements, input=fields.capture;
  const status=form.querySelector('[role="status"]'), output=form.querySelector(".captureResult");
  let job=null, busy=false, cancelled=false;

  async function post(body,route="capture-check"){
    const response=await fetch(route,{method:"POST",headers:{"X-STRATA":"1","Content-Type":"application/json"},
      body:JSON.stringify(body)});
    const reply=await response.json();
    if(!response.ok) throw new Error("Check unavailable");
    return reply;
  }
  function clear(){
    if(job) post({action:"clear",job}).catch(()=>{});
    job=null;
    output.hidden=true;
    output.replaceChildren();
    status.textContent="";
    status.classList.remove("warning");
  }
  function working(value){
    busy=toggle.disabled=input.disabled=fields.run.disabled=fields.clear.disabled=fields.browse.disabled=value;
    fields.cancel.hidden=!value;
    fields.cancel.disabled=false;
  }
  toggle.onclick=()=>{
    form.hidden=!form.hidden;
    toggle.setAttribute("aria-expanded",String(!form.hidden));
    if(form.hidden){
      clear();
      input.value="";
    }else input.focus();
  };
  fields.clear.onclick=()=>{
    clear();
    input.value="";
    input.focus();
  };
  input.oninput=clear;
  fields.browse.onclick=async()=>{
    clear();
    fields.browse.disabled=fields.run.disabled=toggle.disabled=fields.clear.disabled=input.disabled=true;
    try{
      const native=window.webkit?.messageHandlers?.pick;
      const path=native?await native.postMessage("memory"):(await post({mode:"memory"},"../../api/pick")).path;
      if(path) input.value=path;
    }catch{
      status.textContent="File picker unavailable. Enter a full local path.";
    }finally{
      fields.browse.disabled=fields.run.disabled=toggle.disabled=fields.clear.disabled=input.disabled=false;
      input.focus();
    }
  };
  fields.cancel.onclick=()=>{
    cancelled=true;
    fields.cancel.disabled=true;
    status.textContent="Cancelling verification…";
    if(job) post({action:"cancel",job}).catch(()=>{});
  };
  form.onsubmit=async event=>{
    event.preventDefault();
    if(busy || fields.run.disabled) return;
    clear();
    working(true);
    cancelled=false;
    fields.cancel.focus();
    status.textContent="Opening saved map…";
    try{
      let state=await post({action:"start",capture:input.value});
      job=state.job;
      if(cancelled) await post({action:"cancel",job});
      while(state.status==="running" || state.status==="cancelling"){
        if(!cancelled) status.textContent=state.phase+(state.phase==="Hashing capture"?" · "+state.candidates+"%":"…");
        await new Promise(resolve=>setTimeout(resolve,300));
        state=await post({action:"status",job});
      }
      if(cancelled || state.status==="cancelled"){
        clear();
        status.textContent="Verification cancelled. No report saved.";
      }else if(state.status==="complete"){
        status.textContent=state.result.result==="Matched"?"Capture and map matched.":state.result.result+".";
        status.classList.toggle("warning",state.result.result!=="Matched");
        output.innerHTML=captureCheckResult(state.result,job);
        output.hidden=false;
      }else throw new Error("Incomplete");
    }catch{
      clear();
      status.classList.add("warning");
      status.textContent=cancelled?"Verification cancelled. No report saved.":
        "Verification unavailable. Check the local file, saved map and any active verification.";
    }finally{
      working(false);
      if(document.activeElement===fields.cancel || document.activeElement===document.body) fields.run.focus();
    }
  };
  window.addEventListener("pagehide",()=>{
    cancelled=true;
    if(job) fetch("capture-check",{method:"POST",keepalive:true,
      headers:{"X-STRATA":"1","Content-Type":"application/json"},body:JSON.stringify({action:"clear",job})}).catch(()=>{});
    input.value="";
    job=null;
    output.hidden=true;
    output.replaceChildren();
    status.textContent="";
  });
}
