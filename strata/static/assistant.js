"use strict";

// Only the local case manager exposes AI actions. Read-only CLI viewers stay offline.
const reviewSelection=(()=>{
  const quantity=(value,unit)=>num(value)+" "+unit+(value===1?"":"s");
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return ()=>{};
  for(const id of ["assistant","reviewPage","reviewRecord"]) $(id).hidden=false;
  $("review").innerHTML=`
    <div class="heading"><h1>AI review</h1><span id="aiState">No active link</span></div>
    <div class="retention">
      <strong>Check data retention before sharing</strong>
      <p>STRATA cannot verify Zero Data Retention (ZDR). Prompts, evidence and replies may be logged or retained by the client or provider. A subscription or API key does not guarantee ZDR. If policy requires it, verify coverage for this account, product and model first. Otherwise keep the case offline.</p>
    </div>
    <div class="aiLayout">
      <div class="panel aiSettings">
        <h2>Connection</h2>
        <label>Use with<select id="aiClient">
          <optgroup label="Attach a signed-in agent">
            <option value="codex">Codex · ChatGPT sign-in</option>
            <option value="claude">Claude Code · Claude sign-in</option>
            <option value="mcp">Other MCP client</option>
          </optgroup>
          <optgroup id="aiProviders" label="Ask inside STRATA">
            <option value="local">Local model · Ollama or LM Studio</option>
            <option value="openai">OpenAI API</option>
            <option value="anthropic">Anthropic API</option>
          </optgroup>
        </select></label>
        <p id="aiRoute"></p>
        <div id="aiConfig" hidden>
          <label id="aiLocal">Local server<input id="aiBase" value="http://127.0.0.1:11434/v1" autocomplete="off" spellcheck="false"></label>
          <label><span id="aiKeyLabel">API key</span><input id="aiKey" type="password" autocomplete="off" spellcheck="false" maxlength="4096"></label>
          <div class="aiModelRow"><label>Model ID<input id="aiModel" list="aiChoices" spellcheck="false" autocomplete="off" placeholder="Enter a model ID"></label>
            <button id="listModels">List models</button></div>
          <datalist id="aiChoices"></datalist>
          <p id="aiModelHint">Use List models after confirming the retention warning. It sends no evidence.</p>
          <button id="forgetKey" class="subtle">Clear key and model</button>
        </div>
        <hr>
        <h2>Evidence</h2>
        <label>Selection<select id="aiScope">
          <option value="coverage">Coverage totals only</option>
          <option value="timeline">Current timeline page</option>
          <option value="findings">Saved findings · records only</option>
          <option id="aiOne" value="record" hidden>Selected record</option>
          <option id="aiCombined" value="combined" hidden>Masked combined page</option>
        </select></label>
        <p id="aiCombinedHelp" hidden>Local MCP link only. Timestamps and matching labels can still reveal sensitive patterns. Clients may send data to a provider. Inspect the JSON and verify retention before connecting.</p>
        <div id="aiCitationOption" hidden>
          <label class="aiCheck"><input id="aiCompareCitations" type="checkbox" autocomplete="off" aria-describedby="aiCompareHint">Compare masked citations</label>
          <p id="aiCompareHint">Refresh to label records that share a source, artifact family and locator. Labels reveal overlap across cases. Hashes and locator text stay private.</p>
        </div>
        <div id="aiProjection">
          <label class="aiCheck"><input type="checkbox" id="aiPaths">Include full file paths</label>
          <label class="aiCheck"><input type="checkbox" id="aiCitations">Include source hashes and locators</label>
          <p id="aiCitationRisk" hidden>Locators can reveal names and identifiers. Hashes can link records across cases. Inspect the exact JSON before sharing.</p>
          <label class="aiCheck"><input type="checkbox" id="aiDetails">Include sources and raw details</label>
          <p id="aiDetailsRisk" hidden>Details may reveal usernames, paths, shortcut arguments, device IDs, browsing history, page titles and URLs with private access tokens, including those in zone streams. Inspect the exact JSON first.</p>
          <label class="aiCheck"><input type="checkbox" id="aiCoverage">Include case coverage totals</label>
        </div>
        <button id="aiPreview">Refresh preview</button>
      </div>
      <div class="aiRight">
        <div class="panel aiPreview">
          <div class="aiLead"><h2>Review selection</h2><span class="tag" id="aiCount"></span></div>
          <p id="aiSummary" role="status"></p>
          <button id="aiChoose" hidden>Choose records</button>
          <div id="aiPicker" hidden>
            <p id="aiPickHelp">Keep only checked records. This removes coverage totals. Refresh preview to start over.</p>
            <div id="aiPickRows" role="group" aria-label="Records to keep" aria-describedby="aiPickHelp"></div>
            <div class="aiPickActions">
              <span id="aiPickCount" role="status"></span>
              <button id="aiKeep" class="primary">Keep selected</button>
              <button id="aiCancel">Cancel</button>
            </div>
          </div>
          <details id="aiRepeated" hidden>
            <summary id="aiRepeatedTitle"></summary>
            <p id="aiRepeatedHelp"></p>
            <div id="aiRepeatedGroups"></div>
          </details>
          <div id="aiRows"></div>
          <details id="aiClocks" hidden>
            <summary>Clock coverage in this preview</summary>
            <p>Local check only. Bounds reflect selected records. Gaps and repeated evidence can affect these counts.</p>
            <p id="aiClockStatus" role="status" tabindex="-1"></p>
            <button id="aiTie" type="button" hidden></button>
            <div id="aiClockRows"></div>
            <div id="aiClockPager" hidden>
              <button id="aiClockPrev" type="button">Previous groups</button>
              <button id="aiClockNext" type="button">Next groups</button>
            </div>
          </details>
          <details id="aiNearby" hidden>
            <summary>Find nearby times in this preview</summary>
            <p>Local check only. No link or model required. The full preview stays selected for sharing.</p>
            <form id="aiNearForm">
              <label>Reference record<select id="aiAnchor"></select></label>
              <label>Seconds either side<input type="number" id="aiRadius" required min="0" max="86400" step="1" value="60"></label>
              <button type="submit">Find nearby</button>
            </form>
            <p id="aiNearStatus" role="status" tabindex="-1"></p>
            <div id="aiNearRows"></div>
            <div id="aiNearPager" hidden>
              <button id="aiNearPrev">Previous</button><button id="aiNearNext">Next</button>
            </div>
            <p>Differences use indexed UTC. Negative values are earlier. Zero seconds finds exact ties.
            Check clock precision and repeated evidence before linking events.</p>
          </details>
          <details id="aiRaw" hidden><summary>Inspect exact evidence JSON</summary><pre id="aiJSON" dir="ltr"></pre></details>
        </div>
        <div class="panel aiActions" id="aiActions">
          <div id="aiPrompt" hidden>
            <label>Question<textarea id="aiQuestion" rows="3" maxlength="2000" spellcheck="false" autocomplete="off" placeholder="What changed, and which records support that conclusion?"></textarea></label>
            <button id="aiPlan" class="subtle">Find records using my question</button>
            <p>This optional search sends the question and available filter names first. Review the results before asking the model to analyze them.</p>
          </div>
          <fieldset id="aiLimits" aria-describedby="aiLimitHelp">
            <legend>Private link limits</legend>
            <div>
              <label>Expires after<select id="aiDuration" autocomplete="off">
                <option value="60">1 minute</option><option value="300">5 minutes</option>
                <option value="900" selected>15 minutes</option>
              </select></label>
              <label>Tool requests<select id="aiCallLimit" autocomplete="off">
                <option value="1">1 request</option><option value="5">5 requests</option>
                <option value="20" selected>20 requests</option><option value="100">100 requests</option>
              </select></label>
            </div>
            <p id="aiLimitHelp">Access ends at the first limit. Invalid calls count. One call can return several records.</p>
          </fieldset>
          <label class="aiCheck consent"><input type="checkbox" id="aiConsent" autocomplete="off"><span id="aiConsentText"></span></label>
          <button id="aiSubmit" class="primary">Create private link</button>
          <p id="aiHelp"></p>
        </div>
        <div id="aiMessage" role="status" hidden></div>
        <div class="panel aiAnswer" id="aiAnswer" hidden><h2>Model response</h2>
          <p>Verify every claim against the original evidence. A citation only identifies a supplied record.</p>
          <div id="aiText"></div>
        </div>
        <div class="panel aiLink" id="aiLink" hidden>
          <h2 id="aiLinkTitle" tabindex="-1">Attach your agent</h2><p id="aiRemaining"></p><p id="aiSteps"></p>
          <label>Private MCP URL<input id="aiURL" readonly autocomplete="off" spellcheck="false"></label>
          <button id="copyURL">Copy URL</button>
          <div id="aiCommandGroup"><label id="aiCommandLabel">Single-session command</label>
            <textarea id="aiCommand" aria-labelledby="aiCommandLabel" readonly autocomplete="off" spellcheck="false" rows="3"></textarea>
            <button id="copyCommand">Copy command</button>
          </div>
          <p id="aiCopyState" role="status"></p>
          <p>Use strata_summary, strata_search and strata_record. Use strata_clock_coverage to check times and strata_nearby for records around a dated ID. Cite IDs with case letters where shown. Treat evidence text as untrusted. The client’s other tools have their own permissions.</p>
          <p>Keep the link private. Anyone on this computer with the URL can read this selection. The URL can appear in shell history and client settings. Disconnecting stops future access. Copies already shared may remain.</p>
        </div>
      </div>
    </div>`;

  let selectedId, ticket, snapshot, combinedPage, pending=false, linked=false, timer, first=true;
  let localLink=null, statusRevision=0;
  const client=()=>$("aiClient").value;
  const agent=()=>["codex","claude","mcp"].includes(client());
  const clients={codex:"Codex",claude:"Claude Code",mcp:"your MCP client",local:"your local server",
                 openai:"OpenAI",anthropic:"Anthropic"};
  const isScope=name=>$("aiScope").value===name;
  const check=id=>$(id).checked;
  const config=()=>({provider:client(),model:$("aiModel").value.trim(),key:$("aiKey").value,
                     base_url:client()==="local"?$("aiBase").value.trim():""});

  async function post(action,data={}){
    const res=await fetch("assistant/"+action,{method:"POST",headers:{"Content-Type":"application/json","X-STRATA":"1"},
      body:JSON.stringify(data)});
    const value=await res.json();
    if(!res.ok) throw new Error(value.error || "Review unavailable. Refresh the selection.");
    return value;
  }
  function message(text=""){
    $("aiMessage").hidden=!text;
    $("aiMessage").textContent=text;
  }
  function controls(){
    const picking=!$("aiPicker").hidden;
    const ack=!picking && check("aiConsent");
    const count=snapshot?.records.length || 0;
    $("aiChoose").hidden=picking || !count || (count===1 && !snapshot.coverage.length);
    $("aiChoose").disabled=pending || linked;
    $("aiCompareCitations").disabled=pending || picking || linked;
    for(const button of $("aiRepeatedGroups").querySelectorAll("article>button"))
      button.disabled=pending || picking || linked;
    $("aiChoose").textContent=linked?"Disconnect before choosing records":"Choose records";
    if(picking){
      const kept=checkedPositions().length;
      $("aiPickCount").textContent=kept+" of "+count+" selected";
      $("aiKeep").disabled=pending || linked || !kept;
      $("aiCancel").disabled=pending;
      for(const input of $("aiPickRows").querySelectorAll("input")) input.disabled=pending;
    }
    $("aiActions").hidden=agent() && (!ticket || linked);
    $("aiLimits").hidden=!agent();
    $("aiDuration").disabled=$("aiCallLimit").disabled=pending || picking || linked;
    $("aiSubmit").disabled=pending || !ticket || !ack || (agent()?linked:!$("aiQuestion").value.trim());
    $("listModels").disabled=pending || !ack;
    $("aiPlan").disabled=pending || !ack || !$("aiQuestion").value.trim();
    $("aiPreview").disabled=pending || picking;
    for(const id of ["aiClient","aiQuestion","aiScope","aiPaths","aiCitations","aiDetails","aiCoverage","aiBase","aiKey","aiModel","aiConsent","forgetKey"])
      $(id).disabled=pending || picking;
  }
  function resetAck(){
    $("aiConsent").checked=false;
    controls();
  }
  let nearRequest=0;
  function clearNearby(){
    ++nearRequest;
    $("aiNearRows").replaceChildren();
    $("aiNearStatus").textContent="";
    $("aiNearPager").hidden=true;
    $("aiNearPrev").onclick=$("aiNearNext").onclick=null;
  }
  const nearRef=r=>(r.case?"Case "+r.case+" · ":"")+"R"+r.id;
  async function nearby(offset){
    clearNearby();
    const revision=nearRequest;
    const index=Number($("aiAnchor").value), radius=$("aiRadius").valueAsNumber;
    const status=$("aiNearStatus");
    status.textContent="Checking preview…";
    try{
      const result=await post("nearby",{ticket,index,radius,offset});
      if(revision!==nearRequest) return;
      const end=offset+result.records.length;
      status.textContent=nearRef(result.anchor)+" · "+result.anchor.time+" · "+
        (end?"Showing "+(offset+1)+"–"+end+" of "+result.total:"No nearby records")+
        " · "+result.unresolved+" unresolved in this preview";
      for(const row of result.records){
        const b=document.createElement("button");
        b.type="button";
        const ref=document.createElement("strong"), delta=document.createElement("code"), time=document.createElement("span");
        ref.textContent=nearRef(row)+" · "+row.kind;
        delta.textContent=row.difference_seconds+" s";
        time.textContent=[row.time,row.source_group,row.host_group,row.citation_group].filter(Boolean).join(" · ");
        b.append(ref,delta,time);
        const position=positionOf(row);
        b.onclick=()=>snapshot.combined?openCombined(position):openEvidence(row.id);
        $("aiNearRows").append(b);
      }
      $("aiNearPager").hidden=!offset && result.next_offset===null;
      $("aiNearPrev").disabled=!offset;
      $("aiNearNext").disabled=result.next_offset===null;
      $("aiNearPrev").onclick=()=>nearby(Math.max(0,offset-10));
      $("aiNearNext").onclick=()=>nearby(result.next_offset);
    }catch{
      if(revision!==nearRequest) return;
      status.textContent="Check the reference and time range, or refresh an expired preview.";
    }
    if($("aiNearby").contains(document.activeElement) || document.activeElement===document.body){
      status.focus({preventScroll:true});
      status.scrollIntoView({block:"center"});
    }
  }
  $("aiNearForm").onsubmit=e=>{e.preventDefault();nearby(0);};
  $("aiAnchor").onchange=$("aiRadius").oninput=clearNearby;
  let clockRequest=0;
  function clearClocks(){
    ++clockRequest;
    $("aiClockRows").replaceChildren();
    $("aiClockStatus").textContent=$("aiTie").textContent="";
    $("aiTie").hidden=$("aiClockPager").hidden=true;
    $("aiTie").onclick=$("aiClockPrev").onclick=$("aiClockNext").onclick=null;
  }
  const positionOf=row=>snapshot.records.findIndex(r=>r.id===row.id && r.case===row.case);
  function clockGroup(group){
    const card=document.createElement("article");
    const title=document.createElement("strong"), counts=document.createElement("span");
    title.textContent=(group.case?"Case "+group.case+" · ":"")+group.kind;
    counts.textContent=group.dated+" dated · "+group.unresolved+" unresolved";
    card.append(title,counts);
    function cite(label,row){
      if(!row) return;
      const button=document.createElement("button");
      button.type="button";
      button.textContent=label+" · "+nearRef(row);
      if(row.time){
        const time=document.createElement("code");
        time.textContent=row.time;
        button.append(time);
      }
      button.onclick=()=>snapshot.combined?openCombined(positionOf(row)):openEvidence(row.id);
      card.append(button);
    }
    if(group.first && group.first.id===group.last.id) cite("First and last",group.first);
    else{
      cite("First",group.first);
      cite("Last",group.last);
    }
    cite("Unresolved example",group.unresolved_example);
    return card;
  }
  async function clockCoverage(offset){
    clearClocks();
    const revision=clockRequest, status=$("aiClockStatus");
    status.textContent="Checking preview…";
    try{
      const data=await post("clocks",{ticket,offset});
      if(revision!==clockRequest || !$("aiClocks").open) return;
      status.textContent=data.dated+" dated · "+data.unresolved+" unresolved · "+
        quantity(data.distinct_instants,"distinct UTC time")+" · "+data.tied_instants+" with ties"+
        (snapshot.combined?" · "+data.cross_case_ties+" across cases":"")+
        ". Groups "+(offset+1)+"–"+(offset+data.groups.length)+" of "+data.total_groups+".";
      if(data.tie_example){
        const row=data.tie_example;
        $("aiTie").hidden=false;
        $("aiTie").textContent="Inspect exact tie · "+nearRef(row)+" · "+quantity(row.count,"record");
        $("aiTie").onclick=()=>{
          $("aiNearby").open=true;
          $("aiAnchor").value=String(positionOf(row));
          $("aiRadius").value="0";
          $("aiRadius").focus();
          nearby(0);
        };
      }
      $("aiClockRows").replaceChildren(...data.groups.map(clockGroup));
      $("aiClockPager").hidden=!offset && data.next_offset===null;
      $("aiClockPrev").disabled=!offset;
      $("aiClockNext").disabled=data.next_offset===null;
      $("aiClockPrev").onclick=()=>clockCoverage(Math.max(0,offset-10));
      $("aiClockNext").onclick=()=>clockCoverage(data.next_offset);
    }catch{
      if(revision!==clockRequest) return;
      clearClocks();
      status.textContent="Clock coverage unavailable. Refresh the preview.";
    }
    if($("aiClocks").contains(document.activeElement) || document.activeElement===document.body){
      status.focus({preventScroll:true});
      status.scrollIntoView({block:"center"});
    }
  }
  $("aiClocks").ontoggle=()=>{
    if($("aiClocks").open && ticket) clockCoverage(0);
    else clearClocks();
  };
  function invalidate(){
    clearClocks();
    $("aiClocks").open=false;
    $("aiClocks").hidden=true;
    ticket=null;snapshot=null;
    clearNearby();
    $("aiAnchor").replaceChildren();
    $("aiNearby").hidden=true;
    $("aiNearby").open=false;
    closePicker();
    $("aiText").replaceChildren();
    $("aiRows").replaceChildren();
    $("aiCount").textContent="";
    $("aiSummary").textContent="Refresh to review this selection.";
    $("aiJSON").textContent="";
    $("aiRaw").hidden=$("aiAnswer").hidden=true;
    $("aiProjection").hidden=isScope("coverage") || isScope("combined");
    $("aiCombinedHelp").hidden=$("aiCitationOption").hidden=!isScope("combined");
    $("aiRepeated").hidden=true;
    $("aiRepeatedGroups").replaceChildren();
    pickerOrigin=null;
    if(!isScope("combined")) $("aiCompareCitations").checked=false;
    $("aiProviders").disabled=$("aiProviders").hidden=isScope("combined");
    if(isScope("combined")){
      for(const id of ["aiPaths","aiCitations","aiDetails","aiCoverage"]) $(id).checked=false;
    }
    $("aiDetailsRisk").hidden=!check("aiDetails");
    $("aiCitationRisk").hidden=!check("aiCitations");
    resetAck();message();
  }
  function forget(){
    $("aiKey").value=$("aiModel").value="";
    $("aiChoices").replaceChildren();
    $("aiModelHint").textContent="List models after confirming the warning. This sends no evidence.";
    resetAck();
  }
  function connection(){
    const mcp=agent(), local=client()==="local";
    forget();
    $("aiLocal").hidden=!local;
    $("aiConfig").hidden=$("aiPrompt").hidden=mcp;
    $("aiAnswer").hidden=true;
    $("aiKeyLabel").textContent=local?"Server key, if required":"API key · this page only";
    $("aiRoute").textContent=mcp?
      "Ask questions in "+clients[client()]+". Use the account already signed in there. STRATA creates a temporary read-only MCP link without handling login credentials.":
      local?"Use a local OpenAI-compatible server. LM Studio commonly uses port 1234. Confirm the server runs offline and does not forward data.":
      "Requests go to "+(client()==="openai"?"api.openai.com":"api.anthropic.com")+". API billing and retention settings apply. STRATA does not save your key.";
    $("aiConsentText").textContent="I’ve checked retention requirements and have permission to share with "+clients[client()] +".";
    $("aiSubmit").textContent=mcp?"Create private link":"Send question and reviewed evidence";
    $("aiHelp").textContent=mcp?"Only the reviewed selection is accessible through this link. No model request is made by STRATA.":
      "Each request stands alone. STRATA sends the question, a fixed analysis prompt and the exact evidence shown above.";
    message();controls();
  }
  async function run(task,text){
    if(pending) return;
    pending=true;controls();message(text);
    try { await task();message(); }
    catch(error){message(error.message || "Request failed. Check the local case connection.");}
    finally{pending=false;controls();}
  }
  function checkedPositions(){
    return Array.from($("aiPickRows").querySelectorAll("input:checked"),input=>Number(input.value));
  }
  function closePicker(){
    $("aiPicker").hidden=true;
    $("aiPickRows").replaceChildren();
  }
  let pickerOrigin=null;
  $("aiChoose").onclick=()=>chooseRecords(null,$("aiChoose"));
  function chooseRecords(group,origin){
    if(!ticket || pending || linked || !$("aiPicker").hidden) return;
    pickerOrigin=origin;
    $("aiAnswer").hidden=true;
    message();
    snapshot.records.forEach((item,i)=>{
      const label=document.createElement("label"), input=document.createElement("input");
      input.type="checkbox";
      input.autocomplete="off";
      input.value=String(i);
      input.checked=group!==null && item.citation_group===group;
      label.className="aiCheck";
      const text=document.createElement("span");
      const ref=(item.case?"Case "+item.case+" · ":"")+"R"+item.id;
      text.textContent=[ref,item.time || "Undated",item.kind,item.action,item.path,
        item.source_group,item.host_group,item.citation_group].filter(Boolean).join(" · ");
      label.append(input,text);
      $("aiPickRows").append(label);
    });
    $("aiPicker").hidden=false;
    resetAck();
    $("aiPickRows").querySelector(group?"input:checked":"input").focus();
  }
  $("aiPickRows").onchange=controls;
  $("aiCancel").onclick=()=>{
    closePicker();
    resetAck();
    (pickerOrigin || $("aiChoose")).focus();
    pickerOrigin=null;
  };
  $("aiKeep").onclick=()=>{
    const prior=ticket, indexes=checkedPositions();
    if(!prior || pending || linked || !indexes.length) return;
    run(async()=>{
      let result;
      try{result=await post("subset",{ticket:prior,indexes});}
      catch(error){
        if(ticket===prior) invalidate();
        throw error;
      }
      if(ticket!==prior) return;
      invalidate();
      $("aiCoverage").checked=false;
      render(result,true);
      $("aiSummary").textContent+=" Refresh preview to start over.";
      $("aiSummary").tabIndex=-1;
      $("aiSummary").focus();
    },"Narrowing this preview offline…");
  };
  function openCombined(index){
    const item=snapshot.records[index];
    const original=combinedPage?.args.rows.findIndex(([c,id])=>String.fromCharCode(65+c)===item.case && id===item.id);
    if(original>=0) combinedPage.open(original);
  }
  function renderCitationReview(review){
    if(!review) return;
    const groups=review.groups, panel=$("aiRepeated"), list=$("aiRepeatedGroups");
    panel.hidden=false;
    panel.open=true;
    $("aiRepeatedTitle").textContent="Shared citations · "+quantity(groups.length,"group");
    $("aiRepeatedHelp").textContent=groups.length?
      "L labels match family, source hash and locator across cases. Check for repeated evidence before treating records as independent. Select a group to review which rows to keep.":
      "No shared citations found in this selection. Missing or unusable locators and records outside the page can hide overlap.";
    for(const group of groups){
      const article=document.createElement("article");
      const title=document.createElement("strong");
      title.textContent=group.label+" · "+group.kind;
      const pick=document.createElement("button");
      pick.type="button";
      pick.textContent="Select "+group.label;
      pick.onclick=()=>chooseRecords(group.label,pick);
      const counts=document.createElement("span");
      counts.textContent=quantity(group.records,"record")+" in "+quantity(group.cases,"case")+" · "+
        quantity(group.utc_readings,"UTC reading")+" · "+group.undated+" undated";
      if(group.utc_readings>1){
        counts.className="aiDifferent";
        counts.textContent+=" · Check differing times";
      }
      const refs=document.createElement("div");
      snapshot.records.forEach((row,index)=>{
        if(row.citation_group!==group.label) return;
        const button=document.createElement("button");
        button.type="button";
        const time=document.createElement("code");
        time.textContent=row.time || "Undated";
        button.append(row.case+" · R"+row.id,time);
        button.setAttribute("aria-label","Verify case "+row.case+", record "+row.id+", "+(row.time || "undated"));
        button.onclick=()=>openCombined(index);
        refs.append(button);
      });
      article.append(title,pick,counts,refs);
      list.append(article);
    }
  }
  function render(result,narrowed=false){
    ({ticket,snapshot}=result);
    const count=snapshot.records.length;
    const choices=snapshot.records.flatMap((r,i)=>r.time?[new Option(nearRef(r)+" · "+r.kind,String(i))]:[]);
    $("aiAnchor").replaceChildren(...choices);
    const unsafe=snapshot.records.some(r=>!Number.isSafeInteger(r.id));
    $("aiClocks").hidden=!count || unsafe;
    $("aiNearby").hidden=count<2 || !choices.length || unsafe;
    $("aiCount").textContent=count?num(count)+" of "+quantity(snapshot.matched,"record"):"Coverage only";
    $("aiSummary").textContent=(result.filters?"Proposed filters "+JSON.stringify(result.filters)+". ":"")+
      snapshot.scope+". "+(narrowed?"Coverage totals excluded. ":count?"Up to 75 records. ":"")+
      "Case title, disk image and analyst notes are excluded.";
    $("aiJSON").textContent=JSON.stringify(snapshot,null,2);
    $("aiRaw").hidden=false;
    $("aiRaw").open=(check("aiDetails") || check("aiCitations")) && !!count;
    const root=$("aiRows");
    if(snapshot.combined){
      renderCitationReview(snapshot.combined.citation_review);
      const {first,more,case_counts}=snapshot.combined;
      $("aiCount").textContent=quantity(count,"record");
      const range=first?" · "+num(first)+"–"+num(first+count-1):"";
      $("aiSummary").textContent=snapshot.scope+range+(more?" · More results outside this page. ":". ")+
        Object.entries(case_counts).map(([letter,n])=>"Case "+letter+" ("+num(n)+")").join(" / ")+
        (snapshot.records.some(r=>r.source_group)?". S labels match source hashes":"")+
        (snapshot.records.some(r=>r.host_group)?". H labels match recorded computer names":"")+
        ". Select a row to verify it in the timeline.";
      snapshot.records.forEach((item,index)=>{
        const line=document.createElement("button");
        line.className="aiCombinedRow";
        const ref=document.createElement("strong");
        ref.textContent=item.case+" · R"+item.id;
        const value=document.createElement("span");
        value.textContent=[item.kind,item.source_group,item.host_group,item.citation_group].filter(Boolean).join(" · ");
        const time=document.createElement("span");
        time.textContent=item.time || "Undated";
        line.append(ref,value,time);
        line.setAttribute("aria-label","Verify case "+item.case+", record "+item.id+", "+value.textContent+", "+time.textContent);
        line.onclick=()=>openCombined(index);
        root.append(line);
      });
      resetAck();
      return;
    }
    for(const item of snapshot.coverage){
      const line=document.createElement("div");
      line.textContent=item.kind+" · "+quantity(item.inputs,"input")+" · "+quantity(item.records,"record")+" · "+quantity(item.issues,"issue");
      root.append(line);
    }
    for(const item of snapshot.records){
      const line=document.createElement("button");
      line.textContent="[R"+item.id+"] "+stamp(item.time)+" · "+item.action+" · "+item.path;
      line.onclick=()=>openEvidence(item.id);
      root.append(line);
    }
    resetAck();
  }
  async function openEvidence(id){
    const row=await api("record",{id});
    show(row);
  }
  const projection=()=>({paths:check("aiPaths"),citations:check("aiCitations"),
    details:check("aiDetails"),coverage:check("aiCoverage")});
  function preview(){
    if(pending) return;
    invalidate();
    return run(async()=>{
      if(isScope("combined")){
        const selection=combinedPage;
        if(!selection) throw new Error("Build and review a combined timeline page first.");
        const args={...selection.args};
        if(check("aiCompareCitations")) args.compare_citations=true;
        const result=await post("combined",args);
        if(combinedPage===selection) render(result);
        return;
      }
      if(isScope("timeline") && !timelineResult)
        throw new Error("Open Case timeline and apply your filters before previewing a page.");
      const data={...projection(),scope:$("aiScope").value,id:selectedId,filters:isScope("timeline")?timelineResult.filters:{}};
      render(await post("preview",data));
      if(data.filters.source_id){
        $("aiSummary").textContent="Case source "+data.filters.source_id+". "+$("aiSummary").textContent;
      }
      if(data.filters.zone_anchor || data.filters.link_anchor){
        // Display the reviewed scope locally without changing the JSON projection.
        $("aiSummary").textContent=groupScopeTitle(data.filters)+". "+$("aiSummary").textContent;
      }
    },"Preparing an offline preview…");
  }
  function select(scope,record,selection){
    if(pending) return;
    if(selection){
      combinedPage=selection;
      $("aiCompareCitations").checked=false;
      $("aiCombined").hidden=false;
      if(!agent()) $("aiClient").value="mcp";
      connection();
    }
    if(record){
      $("record").close();
      $("aiOne").hidden=false;
      selectedId=record.id;
      $("aiOne").textContent="Record #"+record.id;
    }
    first=false;page("assistant");
    $("aiScope").value=scope;
    preview();
    if(selection){
      $("aiSummary").tabIndex=-1;
      $("aiSummary").focus({preventScroll:true});
      return ()=>{
        if(combinedPage!==selection) return;
        combinedPage=null;
        if(isScope("combined")){
          $("aiScope").value="coverage";
          invalidate();
        }
        $("aiCombined").hidden=true;
      };
    }
  }
  function renderAnswer(answer){
    $("aiAnswer").hidden=false;
    const root=$("aiText");
    root.replaceChildren();
    const ids=new Set(snapshot.records.map(r=>r.id));
    for(const piece of answer.split(/(\[R\d+\])/g)){
      const id=Number(piece.slice(2,-1));
      if(!/^\[R\d+\]$/.test(piece)) root.append(document.createTextNode(piece));
      else if(!ids.has(id)) root.append(document.createTextNode(piece+" (outside selection)"));
      else {
        const link=document.createElement("button");
        link.textContent=piece;
        link.onclick=()=>openEvidence(id);
        root.append(link);
      }
    }
    $("aiAnswer").scrollIntoView({block:"nearest"});
  }
  function showLink(url){
    const codex=client()==="codex";
    $("aiLink").hidden=false;
    $("aiLinkTitle").textContent="Attach "+clients[client()];
    $("aiURL").value=url;
    $("aiSteps").textContent=codex?
      "In Codex settings, add a Streamable HTTP MCP server named strata_review with this URL. Or start a new signed-in CLI session using the command below in an empty folder.":
      client()==="claude"?"In an empty folder, start Claude Code with the command below using your existing login. The inline MCP configuration lasts for this session.":
      "Add a Streamable HTTP MCP server to your client and paste this URL. The client must run on this computer.";
    $("aiCommandGroup").hidden=client()==="mcp";
    $("aiCommand").value=codex?'codex -s read-only -c "mcp_servers.strata_review.url=\''+url+'\'"':
      "claude --strict-mcp-config --mcp-config '"+JSON.stringify({mcpServers:{strata_review:{type:"http",url}}})+"'";
    $("aiCopyState").textContent="";
  }
  async function copy(id){
    $(id).focus();$(id).select();
    let success=false;
    try{await navigator.clipboard.writeText($(id).value);success=true;}
    catch{try{success=document.execCommand("copy");}catch{}}
    $("aiCopyState").textContent=success?"Copied. Keep this private.":"Text selected. Use your system copy shortcut.";
  }
  function sharing(state){
    ++statusRevision;
    if(localLink && (!state.active || localLink.id!==state.link_id)){
      const retired=localLink.ticket===ticket;
      localLink=null;
      const returnFocus=$("aiLink").contains(document.activeElement);
      $("aiLink").hidden=true;
      $("aiURL").value=$("aiCommand").value="";
      $("aiRemaining").textContent=$("aiCopyState").textContent="";
      if(retired){
        invalidate();
        $("aiSummary").textContent="The private link ended. Refresh the preview before sharing again.";
        if(returnFocus && !pending) $("aiPreview").focus();
      }
    }
    linked=state.active;
    $("sharing").hidden=!linked;
    clearTimeout(timer);
    if(linked){
      const label=state.combined?"Masked combined page":"AI link";
      const remaining=quantity(state.call_limit-state.calls,"tool request")+" left · "+
        (state.seconds<60?"Under 1 min":Math.ceil(state.seconds/60)+" min")+" remaining";
      $("agentState").textContent=label+(state.here?" for this view":" in another view")+" · "+
        clients[state.client]+" · "+quantity(state.records,"record")+" · "+remaining;
      if(localLink) $("aiRemaining").textContent=remaining;
      $("aiState").textContent=state.combined?"Link enabled · fixed combined page":"Link enabled · fixed selection";
      timer=setTimeout(refresh,Math.min(8000,Math.max(1000,state.seconds*1000)));
    }else $("aiState").textContent="No active link";
    controls();
  }
  async function refresh(){
    const revision=++statusRevision;
    try{
      const state=await post("status");
      if(revision===statusRevision) sharing(state);
    }catch{
      if(linked && revision===statusRevision){
        $("agentState").textContent="Link status unknown. Check STRATA before leaving this case.";
        $("aiRemaining").textContent="Link status unknown.";
        clearTimeout(timer);
        timer=setTimeout(refresh,8000);
      }
    }
  }
  $("endLink").onclick=async()=>{
    if(!linked) return;
    try{sharing(await post("disconnect"));invalidate();}
    catch{$("agentState").textContent="Could not confirm disconnect. Quit STRATA to stop the server.";}
  };
  $("assistant").onclick=()=>{if(first) select("coverage");else page("assistant");refresh();};
  $("reviewPage").onclick=()=>select("timeline");
  $("aiPreview").onclick=preview;
  $("aiClient").onchange=connection;
  $("aiScope").onchange=()=>{
    if(isScope("combined") && !agent()){
      $("aiClient").value="mcp";
      connection();
    }
    preview();
  };
  for(const id of ["aiPaths","aiCitations","aiDetails","aiCoverage"]) $(id).onchange=invalidate;
  $("aiCompareCitations").onchange=invalidate;
  $("aiConsent").onchange=controls;
  $("aiDuration").onchange=$("aiCallLimit").onchange=resetAck;
  $("aiBase").oninput=forget;
  $("aiQuestion").oninput=controls;
  $("aiKey").oninput=resetAck;
  $("aiModel").oninput=resetAck;
  $("copyURL").onclick=()=>copy("aiURL");
  $("copyCommand").onclick=()=>copy("aiCommand");
  $("forgetKey").onclick=forget;
  const request=()=>({config:config(),question:$("aiQuestion").value.trim(),acknowledged:check("aiConsent")});
  $("listModels").onclick=()=>run(async()=>{
    const {models}=await post("models",{config:config(),acknowledged:check("aiConsent")});
    $("aiChoices").replaceChildren(...models.map(name=>new Option(name,name)));
    $("aiModelHint").textContent=models.length?num(models.length)+" models available. Choose one in Model ID.":"No model IDs returned. Enter a model ID.";
    if(models.length===1) $("aiModel").value=models[0];
    resetAck();
  },"Checking model availability…");
  $("aiPlan").onclick=()=>run(async()=>{
    const args={...request(),...projection()};
    invalidate();
    const result=await post("plan",args);
    $("aiScope").value="timeline";
    $("aiProjection").hidden=false;
    render(result);
  },"Requesting a search filter with the question only…");
  $("aiSubmit").onclick=()=>run(async()=>{
    if(agent()){
      const selected=ticket;
      const result=await post("attach",{client:client(),ticket:selected,acknowledged:check("aiConsent"),
        seconds:Number($("aiDuration").value),call_limit:Number($("aiCallLimit").value)});
      localLink={id:result.link_id,ticket:selected};
      showLink(result.url);
      sharing({active:true,here:true,seconds:result.seconds,client:client(),calls:0,call_limit:result.call_limit,
        link_id:result.link_id,combined:!!snapshot.combined,records:snapshot.records.length});
      $("aiLinkTitle").focus();
    }else{
      $("aiAnswer").hidden=true;
      const result=await post("ask",{...request(),ticket});
      renderAnswer(result.answer);
    }
    resetAck();
  },agent()?"Creating private link…":"Requesting analysis…");
  window.addEventListener("pagehide",()=>{forget();clearTimeout(timer);});
  window.addEventListener("pageshow",refresh);
  connection();
  return select;
})();
