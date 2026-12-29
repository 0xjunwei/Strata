"use strict";

// The CLI viewer is read-only. Only the manager can open a local notebook.
const findingTools = (() => {
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return ()=>{};
  const tools=$("noteTools"), tab=$("findings");
  let data=null, pending=null;
  const storage=()=>!info ? "Findings stay separate from the case." : info.demo
    ? "Demo findings are temporary and disappear when STRATA quits."
    : "Saved locally in .findings.sqlite in your case library. The case stays read-only.";
  const loading=() => data ? "Loading findings…" : "Checking the case SHA-256. Large cases may take a moment.";
  const current=id=>data?.findings.find(item=>item.record.id===id);
  const record=item=>({...item.record,details:JSON.stringify(item.record.details)});

  let exporting=false, stale=false;
  const picked=new Set();
  $("notebook").innerHTML=
    '<div class="heading"><h1>Findings</h1><strong id="findingCount" tabindex="-1"></strong></div>'+
    '<div id="findingStatus" role="status"></div>'+
    '<div id="findingBody" hidden>'+
      '<section id="findingExports" aria-label="Export findings" hidden>'+
        '<fieldset><legend>Export scope</legend>'+
          '<label><input type="radio" name="findingScope" value="all" checked> All saved findings</label>'+
          '<label><input type="radio" name="findingScope" value="selected" id="pickFindings"> Choose records</label>'+
        '</fieldset>'+
        '<div class="findingButtons">'+
          '<span id="pickedCount" role="status"></span>'+
          '<button type="button" id="pickAll" hidden>Select all</button>'+
          '<button type="button" id="pickNone" hidden>Clear selection</button>'+
          '<button type="button" data-fmt="html">HTML report</button>'+
          '<button type="button" data-fmt="csv">Export CSV</button>'+
          '<button type="button" data-fmt="json">Export JSON</button>'+
        '</div>'+
        '<p id="findingDisclosure"></p>'+
        '<div id="exportNotice" role="status"></div>'+
        '<button type="button" id="reloadFindings" hidden>Reload findings</button>'+
      '</section>'+
      '<p id="findingStorage"></p>'+
      '<div class="panel" id="findingList"></div>'+
      '<p class="note" id="findingFoot"></p>'+
    '</div>';

  const choosing=()=>$("pickFindings").checked;
  const formats=$("findingExports").querySelectorAll("[data-fmt]");
  function refreshScope(){
    const selected=choosing(), total=data.findings.length, count=selected?picked.size:total;
    $("pickedCount").textContent=num(count)+" of "+num(total)+" included";
    $("pickAll").hidden=$("pickNone").hidden=!selected;
    $("findingDisclosure").textContent=(selected?
      "Selected records and notes only. Case title and inventory omitted. This selection applies only to these downloads. ":
      "HTML and JSON include the case title and full evidence coverage. CSV includes records and notes only. ")+
      "Files may contain sensitive paths and parser details.";
    $("reloadFindings").hidden=!stale;
    for(const button of formats) button.disabled=!count || stale || exporting;
    for(const control of $("findingExports").querySelectorAll("input,#pickAll,#pickNone"))
      control.disabled=exporting;
    for(const input of $("findingList").querySelectorAll("[data-pick]")){
      input.disabled=exporting;
      input.parentElement.hidden=!selected;
      input.checked=picked.has(Number(input.dataset.pick));
    }
  }
  function changeScope(){
    if(!stale && !exporting) $("exportNotice").textContent="";
    refreshScope();
  }
  $("findingExports").onchange=changeScope;
  $("findingList").onchange=event=>{
    const input=event.target;
    if(input.dataset.pick==null) return;
    const i=Number(input.dataset.pick);
    if(input.checked) picked.add(i);
    else picked.delete(i);
    changeScope();
  };
  $("pickAll").onclick=()=>{
    data.findings.forEach((_,i)=>picked.add(i));
    changeScope();
  };
  $("pickNone").onclick=()=>{
    picked.clear();
    changeScope();
  };
  $("reloadFindings").onclick=async()=>{
    await tab.onclick();
    if(!$("notebook").hidden && !$("findingCount").hidden) $("findingCount").focus();
  };
  for(const button of formats) button.onclick=async()=>{
    if(pending || exporting || stale || (choosing() && !picked.size)) return;
    const format=button.dataset.fmt, reviewed=data.revision;
    const selection=choosing()?[...picked]:"all";
    exporting=true;
    refreshScope();
    $("exportNotice").textContent="Preparing download…";
    try {
      const response=await fetch("findings",{
        method:"POST",headers:{"Content-Type":"application/json","X-STRATA":"1"},
        body:JSON.stringify({action:"export",format,reviewed,selection})
      });
      if(response.status===409){
        stale=true;
        $("exportNotice").textContent="The case or findings changed. Reload and review the selection again.";
        return;
      }
      if(!response.ok) throw new Error();
      const file=await response.blob();
      if(data.revision!==reviewed || pending){
        $("exportNotice").textContent="Findings changed. Check your selection and export again.";
        return;
      }
      const link=document.createElement("a"), url=URL.createObjectURL(file);
      link.href=url;
      link.download="STRATA-findings."+format;
      link.click();
      setTimeout(()=>URL.revokeObjectURL(url),1000);
      const n=selection==="all"?data.findings.length:selection.length;
      $("exportNotice").textContent=format.toUpperCase()+" download started for "+num(n)+(n===1?" finding.":" findings.");
    }catch{
      $("exportNotice").textContent="Could not download findings. Check the case and try again.";
    }finally{
      exporting=false;
      refreshScope();
      if(document.activeElement===document.body && !$("notebook").hidden && !$("record").open)
        (stale?$("reloadFindings"):button).focus();
    }
  };

  function render(){
    const count=data.findings.length;
    stale=false;
    $("findingCount").hidden=false;
    $("findingStatus").textContent="";
    $("findingBody").hidden=false;
    $("findingExports").hidden=!count;
    $("findingCount").textContent=num(count)+" of 500 findings saved";
    $("findingStorage").textContent=storage();
    $("findingList").innerHTML=data.findings.map((item,i)=>{
      const e=record(item);
      return '<article class="findingRow"><div class="findingMeta">'+
        '<label class="pickFinding" hidden><input type="checkbox" data-pick="'+i+'" aria-label="Include record '+esc(e.id)+'">Include</label>'+
        '<span class="tag">'+esc(e.kind)+
        '</span>'+(e.time?'<time>'+reviewTime(e.time)+'</time>':'<span>Undated record</span>')+
        '<span>Record #'+esc(e.id)+'</span></div>'+
        '<button class="findingEvidence" data-open="'+i+'">'+eventLabel(e,true)+'</button>'+
        (item.note?'<p class="findingNote" dir="auto">'+esc(item.note)+'</p>':'')+
        '<div class="findingActions"><small>Saved '+esc(stamp(item.saved_utc))+' UTC</small>'+
        '<button data-edit="'+i+'">'+(item.note?"Edit note":"Add note")+'</button>'+
        '<button class="findingRemove" data-remove="'+i+'">Remove</button></div></article>';
    }).join("") || '<div class="empty"><strong>No saved findings</strong>'+
      '<p>Open any record in File history or Case timeline, then choose Bookmark or add note.</p></div>';
    $("findingFoot").textContent="Case SHA-256 · "+data.case_sha256;
    refreshScope();
  }

  async function post(change){
    const response=await fetch("findings",{
      method:"POST",headers:{"Content-Type":"application/json","X-STRATA":"1"},
      body:JSON.stringify(change)
    });
    const result=parseEvidenceJSON(await response.text());
    if(!response.ok) throw new Error(result.error || "Could not update findings.");
    return result;
  }

  // Reloads replace every row. Follow the record across reordering and choose
  // a non-destructive target if the finding disappeared while it was open.
  function returnFocus(button){
    const {open,edit,remove}=button.dataset;
    const index=Number(open??edit??remove), id=data.findings[index].record.id;
    const action=open!=null?"open":edit!=null?"edit":"remove";
    return ()=>{
      if($("notebook").hidden || $("record").open) return;
      const row=data.findings.findIndex(item=>item.record.id===id);
      if(!data.findings.length) return $("findingCount").focus();
      const target=row>=0 ? row : Math.min(index,data.findings.length-1);
      const attr=row>=0 ? action : "open";
      $("findingList").querySelector(`[data-${attr}="${target}"]`).focus();
    };
  }

  // A reopened dialog or tab can join an in-flight read or update.
  function load(change){
    if(pending) return pending;
    pending=(change?post(change):api("findings")).then(result=>{
      // Escape may already have returned focus while the request was pending.
      const active=$("findingList").querySelector("button:focus");
      const restore=active && returnFocus(active);
      const reset=data && result.revision!==data.revision;
      const lost=reset && choosing() && picked.size;
      if(reset) picked.clear();
      $("exportNotice").textContent=lost?"Findings changed. Choose the records to include again.":"";
      data=result;
      render();
      restore?.();
    }).finally(()=>{pending=null;});
    return pending;
  }

  tab.hidden=false;
  tab.onclick=async()=>{
    page("findings");
    $("findingCount").hidden=$("findingBody").hidden=$("findingExports").hidden=true;
    $("findingStatus").textContent=loading();
    try { await load(); }
    catch { $("findingStatus").textContent="Could not load the notebook. Check access to the case and library, then select Findings again."; }
  };

  $("findingList").onclick=event=>{
    const button=event.target.closest("button");
    if(!button) return;
    const {open,edit,remove}=button.dataset;
    const e=record(data.findings[Number(open??edit??remove)]);
    $("record").addEventListener("close",returnFocus(button),{once:true});
    show(e);
    if(open==null) editor(e,remove!=null);
  };

  function collapsed(e,message=""){
    tools.hidden=false;
    tools.innerHTML='<div class="findingActions"><button id="openNote">'+
      (current(e.id)?"Saved finding · Edit note":"Bookmark or add note")+'</button>'+
      (message?'<span role="status">'+esc(message)+'</span>':'')+'</div>';
    $("openNote").onclick=()=>editor(e);
  }

  async function editor(e,removing=false){
    const pane=document.createElement("div");
    tools.replaceChildren(pane);
    pane.setAttribute("role","status");
    pane.textContent=loading();
    try { await load(); }
    catch {
      if(pane.isConnected) collapsed(e,"Could not load notes. Check the case and try again.");
      return;
    }
    if(!pane.isConnected) return;
    pane.removeAttribute("role");
    const saved=current(e.id);
    if(!saved && removing) return collapsed(e,"Finding already removed.");
    if(!saved && data.findings.length>=500) return collapsed(e,"Remove a finding before adding another.");
    pane.innerHTML=
      '<div id="noteEditor"><div id="noteInput"><div class="noteHeading">'+
        '<label for="findingText">Investigator note <span>Optional</span></label><span id="noteLength"></span></div>'+
      '<textarea rows="3" aria-describedby="noteLength noteMessage" autocomplete="off" spellcheck="false" dir="auto" id="findingText" '+
        'placeholder="What does this record establish? What needs verification?"></textarea></div>'+
      '<div class="findingActions"><button id="saveFinding" class="saveFinding">'+(saved?"Save changes":"Save finding")+'</button>'+
      '<button id="dismissNote">Cancel</button>'+
      (saved?'<button id="removeFinding" class="findingRemove">Remove</button>':'')+
      '</div><small>'+esc(storage())+'</small></div>'+
      '<div id="confirmFinding" hidden><strong>Remove this finding and its note?</strong>'+
        (saved?.note?'<p class="findingNote" dir="auto">'+esc(saved.note)+'</p>':'')+
        '<p>The evidence record will stay in the case.</p>'+
        '<div class="findingActions"><button id="keepFinding">Keep finding</button>'+
        '<button class="findingRemove" id="deleteFinding">Remove finding</button></div></div>'+
      '<p role="status" id="noteMessage"></p>';
    const field=$("findingText"), status=$("noteMessage");
    field.value=saved?.note??"";
    // HTML maxlength counts UTF-16 units and silently truncates pasted
    // text. Keep the draft intact and count code points like Notebook.save.
    function validate(){
      if(status.nextElementSibling!==field) field.before(status);
      let length=0;
      for(const character of field.value) length++;
      const excess=length-4000;
      const showWarning=excess>0 && !$("saveFinding").disabled;
      $("noteLength").textContent=num(length)+" / 4,000";
      field.setAttribute("aria-invalid",String(excess>0));
      $("saveFinding").disabled=excess>0;
      status.textContent=excess>0 ?
        "Remove "+num(excess)+(excess===1?" character":" characters")+" to save.":"";
      if(showWarning) $("noteInput").scrollIntoView({block:"nearest"});
      return excess<=0;
    }
    field.oninput=validate;
    function confirmRemoval(on){
      $("noteEditor").hidden=on;
      $("confirmFinding").hidden=!on;
      status.textContent="";
      if(on){
        $("confirmFinding").append(status);
        $("keepFinding").focus();
      }else{
        validate();
        field.focus();
      }
    }
    async function commit(action){
      if(pending || (action==="save" && !validate())) return;
      const button=$(action==="save"?"saveFinding":"deleteFinding");
      const controls=pane.querySelectorAll("button,textarea");
      for(const control of controls) control.disabled=true;
      status.textContent=action==="save"?"Saving…":"Removing…";
      try {
        const change={id:e.id,action};
        if(action==="save") change.note=field.value;
        await load(change);
        if(pane.isConnected){
          collapsed(e,action==="save"?"Finding saved.":"Finding removed.");
          $("openNote").focus();
        }
      } catch(error){
        for(const control of controls) control.disabled=false;
        button.parentElement.before(status);
        status.textContent=error.message || "Could not update findings. Try again.";
        if(pane.isConnected && $("record").open && document.activeElement===document.body){
          button.focus();
          status.scrollIntoView({block:"nearest"});
        }
      }
    }
    $("saveFinding").onclick=()=>commit("save");
    $("dismissNote").onclick=()=>{collapsed(e);$("openNote").focus();};
    if(saved) $("removeFinding").onclick=()=>confirmRemoval(true);
    $("keepFinding").onclick=()=>confirmRemoval(false);
    $("deleteFinding").onclick=()=>commit("remove");
    confirmRemoval(removing);
  }
  return collapsed;
})();
