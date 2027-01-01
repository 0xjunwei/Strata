"use strict";
const $ = id => document.getElementById(id);
const host = window.webkit?.messageHandlers;
const hidden = (id, value=true) => { $(id).hidden = value; };
function message(id, value="") {
  $(id).textContent=value;
  hidden(id,!value);
}
async function api(action, data={}) {
  const res=action==="state" ? await fetch("state") : await fetch("api/"+action,{
    method:"POST",headers:{"Content-Type":"application/json","X-STRATA":"1"},body:JSON.stringify(data)
  });
  const result=await res.json();
  if(!res.ok) throw new Error(result.error || "STRATA could not complete this request.");
  return result;
}
window.addEventListener("unhandledrejection",event=>{
  message("mainError", event.reason?.message || "The local server is unavailable.");
});
async function pick(mode){
  if(host?.pick) return await host.pick.postMessage(mode);
  return (await api("pick",{mode})).path;
}
function bytes(n) {
  const units=["B","KiB","MiB","GiB","TiB","PiB"];
  let i=0;
  while(n>=1024 && i<units.length-1){n/=1024;i++;}
  return n.toLocaleString("en-US",{maximumFractionDigits:2})+" "+units[i];
}
function go(url) {
  if(!/^view\/[\w-]+\/$/.test(url)) throw new Error("Invalid local case link.");
  location.assign(url);
}
let kind="image",inspected=null,revision=0,autoName="",busy=false,job=null,poll;
let memorySelection=null, memoryRevision=0;
function historyMode(){
  return $("newCase").elements.historyMode.value;
}
function historyCount(data){
  if(!data.history_mains) return "";
  const n=data.history_mains, journals=data.history_journals, wals=data.history_sidecars-journals;
  const items=[n+" database"+(n===1?"":"s")];
  if(wals) items.push(wals+" WAL file"+(wals===1?"":"s"));
  if(journals) items.push(journals+" rollback journal"+(journals===1?"":"s"));
  if(!data.history_sidecars) items.push("No adjacent WAL or journal");
  return items.join(" · ");
}
function historyHelp(){
  $("historyHelp").textContent={
    wal:"Use the last valid commit in the write-ahead log (WAL) when available. Verify that the log belongs to this database. STRATA works on copies.",
    both:"Use a valid WAL or try to reconstruct the state before a transaction from a rollback journal. Verify the file pairing. A valid journal alone cannot prove it was active at capture. STRATA works on copies.",
    main:"Skip adjacent logs and journals. The main database may lack recent commits or include an interrupted write. STRATA reads a copy."
  }[historyMode()];
}
$("historyPanel").onchange=historyHelp;
function resetRecovery(){
  $("registryReplay").checked=true;
  $("commandLines").checked=false;
  $("historyWal").checked=true;
  historyHelp();
}
function memoryFiles(){
  return [...$("memoryFiles").querySelectorAll("input:checked")].map(input=>input.value);
}
function clearMemory(){
  memorySelection=null;
  ++memoryRevision;
  $("memoryFiles").replaceChildren();
  $("memorySummary").textContent="";
  message("memoryError");
  message("createError");
  buttons();
}
function resetMemoryAttachment(){
  $("attachMemory").checked=false;
  $("runVol").checked=$("runVol").disabled=$("attachMemory").disabled=false;
  hidden("memoryOptions");
  $("memoryPath").value="";
  // Invalidate pending folder picks and inspections as well as visible rows.
  clearMemory();
}
async function inspectMemory(){
  clearMemory();
  const current=memoryRevision, directory=$("memoryPath").value.trim();
  if(!inspected || !directory) return;
  $("memorySummary").textContent="Checking CSV filenames…";
  try {
    const result=await api("inspect-memory",{key:inspected.key,directory});
    if(current!==memoryRevision) return;
    memorySelection=result;
    for(const file of result.files){
      const label=document.createElement("label"), input=document.createElement("input");
      input.type="checkbox"; input.value=file; input.onchange=buttons;
      const name=document.createElement("bdi");
      name.textContent=file;
      label.append(input,name);
      $("memoryFiles").append(label);
    }
  } catch(error){
    if(current===memoryRevision){$("memorySummary").textContent="";message("memoryError",error.message);}
  }
  buttons();
}
$("runVol").onchange=()=>{
  $("attachMemory").disabled=$("runVol").checked;
  buttons();
};
$("attachMemory").onchange=()=>{
  $("runVol").disabled=$("attachMemory").checked || !!inspected?.layout;
  hidden("memoryOptions",!$("attachMemory").checked);
  $("memoryPath").value="";
  clearMemory();
};
$("memoryPath").oninput=clearMemory;
$("memoryPath").onkeydown=e=>{
  if(e.key==="Enter"){e.preventDefault();inspectMemory();}
};
$("memoryInspect").onclick=inspectMemory;
$("memoryBrowse").onclick=async()=>{
  const current=memoryRevision;
  try {
    const path=await pick("folder");
    if(path && current===memoryRevision){$("memoryPath").value=path;await inspectMemory();}
  } catch(error){message("memoryError",error.message);}
};
// The analyst supplies a source-specific wall clock offset. Never infer
// one from the viewer's timezone or carry a selection to another input.
function offsetControl(source,status){
  const field=$(source+"Offset");
  const value=()=>field.disabled?"":field.value.trim().replace(/^−/,"-");
  function validate(){
    const offset=value();
    const invalid=(!offset && field.required && field.value) || offset && !/^[+-](?:(?:0\d|1[0-3]):[0-5]\d|14:00)$/.test(offset);
    const error=invalid?"Use a signed offset from −14:00 to +14:00.":"";
    field.setCustomValidity(error);
    field.setAttribute("aria-invalid",String(!!error));
    $(status).textContent=error || (offset?
      "Convert "+source+" times from UTC"+offset+" to UTC. The original times are retained.":
      field.required?"Enter one signed offset for all markers. Check for clock changes.":
      "Leave blank to keep "+source+" records undated in the timeline.");
  }
  function reset(visible){
    hidden(source+"Panel",!visible);
    field.disabled=!visible;
    field.value="";
    validate();
  }
  field.oninput=()=>{validate();buttons();message("createError");};
  return {reset,value,valid:()=>field.disabled || field.validity.valid};
}
const firewall=offsetControl("firewall","offsetStatus");
const captureOS=()=>document.querySelector('input[name="memoryOS"]:checked').value;
function selectCapture(){
  const windows=captureOS()==="windows", linux=captureOS()==="linux";
  const layout=inspected?.layout;
  firewall.reset(windows && !layout);
  $("captureHelp").textContent=windows?"Map minidumps and x64 complete or bitmap dumps, or scan flat RAM and logs for Windows Firewall text.":
    "Scan flat RAM for "+(linux?"Linux":"Darwin")+" kernel banners without symbols. Matches are undated. Cached copies can differ from the active kernel.";
  $("volHint").textContent=(windows?"For flat RAM only. Leave off for firewall logs.":
    "Also review "+(linux?"Linux tasks":"macOS processes")+" and kernel modules. Requires a supported capture layer. "+(linux?"Check the kernel build.":"Apple silicon support is unverified."))+
    " Requires STRATA_VOL_PYTHON and matching local symbols. Review sensitive fields before sharing.";
  if(layout){
    const platform={windows:"Windows",linux:"Linux",macos:"macOS"}[layout.system];
    const info=layout.SystemInfoStream;
    const reported=info?.status==="Recorded"?
      "Reported "+info.architecture+" · OS "+info.major+"."+info.minor+" build "+info.build+". ":
      info?"System info unavailable ("+info.status.toLowerCase()+"). ":"";
    const physical=layout["Bitmap bits"]!=null?
      "Type "+layout["Dump type"]+" · "+layout["Stored pages"]+" pages stored · "+layout["Omitted pages"]+" omitted. ":
      layout["Dump signature"]==="PAGEDU64"?
      layout["Physical pages"]+" physical pages. Gaps are unknown. ":"";
    const exception=layout.ExceptionStream;
    const detail=exception?.status==="Recorded"?
      "Exception "+exception.code+" · "+exception.mapping+". ":
      exception && exception.status!=="Absent"?"Exception unresolved ("+exception.status.toLowerCase()+"). ":"";
    const header=layout["Windows dump header"];
    const stop=header?"Header stop code "+header["Stop code"]+" ("+header["Code status"]+"). "+
      "Header clock · "+(header["Header UTC"] || header["Clock status"])+". Verify writer and timing separately. ":"";
    const misc=layout.MiscInfoStream;
    const process=misc?.status==="Recorded"?
      (misc.pid?"PID "+misc.pid+". ":"PID unavailable. ")+(misc.creation_utc?"Process creation "+misc.creation_utc+". ":"Creation time unavailable. "):
      misc?"MiscInfoStream · "+misc.status+". ":"";
    const scope=windows?physical+stop+reported+detail+process+"No payload scan or timeline events.":
      "Scan each segment separately for undated kernel banners.";
    $("captureHelp").textContent=layout.Layout+" · "+layout.Segments+" segments · "+
      layout["File-backed bytes"]+" file-backed bytes. "+
      (captureOS()===layout.system?scope:
       "Select "+platform+" to review this layout.");
    $("volHint").textContent="Direct Volatility runs are disabled for segmented captures. Attach verified CSVs separately.";
  }
  $("runVol").checked=false;
  $("runVol").disabled=!!layout || $("attachMemory").checked;
  $("attachMemory").disabled=false;
}
$("captureSystem").onchange=()=>{selectCapture();message("createError");buttons();};
function transcriptControl(){
  const mode=$("transcriptMode"), zone=$("transcriptZone"), offset=$("transcriptOffset");
  const fixed=offsetControl("transcript","transcriptStatus");
  function checkZone(){
    const name=zone.value.trim();
    const names=inspected?.transcript_zones || [];
    let error="";
    if(!zone.disabled){
      if(!names.length) error="Timezone data unavailable. Restore the packaged rules or choose another time setting.";
      else if(!names.includes(name)) error="Enter an exact, case-sensitive IANA name such as America/New_York.";
      const status=error || "Rules apply to each marker. Repeated and skipped times stay undated.";
      if($("transcriptStatus").textContent!==status) $("transcriptStatus").textContent=status;
    }
    zone.setCustomValidity(error);
    zone.setAttribute("aria-invalid",String(!!error && (!!zone.value || !names.length)));
    buttons();
    message("createError");
  }
  function select(){
    fixed.reset(!mode.disabled);
    offset.disabled=offset.hidden=mode.value!=="offset";
    zone.disabled=zone.hidden=mode.value!=="zone";
    zone.value="";
    if(!zone.disabled){
      $("transcriptZones").replaceChildren(...(inspected?.transcript_zones || []).map(name=>new Option(name,name)));
    }else{
      $("transcriptStatus").textContent=mode.value==="offset"?
        "Use one signed offset for all markers. Check for clock changes.":
        "Keep the original local times without assigning UTC.";
    }
    checkZone();
  }
  mode.onchange=select;
  zone.oninput=checkZone;
  return {
    reset(visible){mode.disabled=!visible;mode.value="";select();},
    valid:()=>fixed.valid() && (zone.disabled || zone.validity.valid),
    options:()=>!zone.disabled?{transcript_zone:zone.value.trim()}:
      fixed.value()?{transcript_offset:fixed.value()}:{}
  };
}
const transcript=transcriptControl();
function clearSelection(){
  inspected=null;
  hidden("capturePanel");
  firewall.reset(false);
  $("runVol").checked=false;
  transcript.reset(false);
  $("volumes").replaceChildren();
  showStores(null);
  hidden("registryPanel");
  hidden("commandPanel");
  hidden("historyPanel");
  rangeOption(null);
  resetRecovery();
  hidden("memoryPanel");
  resetMemoryAttachment();
  ++revision;
  ["checking","volumes","sourceError","createError"].forEach(id=>hidden(id));
  $("sourceName").textContent=kind==="image"?"Choose a disk image":
    kind==="memory"?"Choose a memory capture or firewall log":"Choose a folder";
  $("sourceHint").textContent=kind==="image"?"E01, raw (.dd, .img, .raw), VMDK or ZIP":
    kind==="memory"?"Flat RAM, minidump, x64 complete or bitmap dump, LiME v1, ELF32 or ELF64 core, Mach-O core or pfirewall.log":"Extracted artifacts or packet captures";
  $("chooseText").textContent="Browse…";
  $("choose").removeAttribute("title");
  buttons();
}
function evidenceType(value,reset=false){
  if(!reset && value===kind) return;
  kind=value;
  for(const id of ["disk","folder","memory"]) $(id).setAttribute("aria-pressed",String((id==="disk"?"image":id)===kind));
  $("driveGlyph").setAttribute("href",kind==="folder"?"#folderIcon":kind==="memory"?"#memoryIcon":"#diskIcon");
  $("hint").textContent=kind==="folder"?"Choose extracted Windows, Linux or macOS artifacts from one system. Keep the directory structure. Packet capture folders are also supported.":
    kind==="memory"?"Check the file, then choose Windows, Linux or macOS. For flat RAM, optionally run Volatility 3 offline or attach CSVs.":
    "For split images, choose the first E01 or the VMDK descriptor.";
  $("sourcePath").value="";
  clearSelection();
}
function buttons(){
  const title=$("name").value.trim();
  const selected=inspected && (kind!=="image" || document.querySelector("input[name=volume]:checked"));
  const count=memoryFiles().length;
  if(memorySelection) $("memorySummary").textContent=count?
    count+" of "+memorySelection.files.length+" selected. Check that all selected exports belong to this host.":
    "Choose at least one same-host export.";
  $("memoryInspect").disabled=!$("memoryPath").value.trim();
  $("create").disabled=!!(busy || !selected || !title || !$("destination").value.trim() ||
    (inspected?.layout && captureOS()!==inspected.layout.system) ||
    !firewall.valid() || !transcript.valid() ||
    ($("attachMemory").checked && (!memorySelection || !count)));
  $("inspect").disabled=!$("sourcePath").value.trim();
  $("filename").textContent=title?"Creates "+title+".sqlite":"Evidence is opened read-only.";
}
function showStores(volume){
  const field=$("shadowStore");
  const stores=volume?.stores || [];
  field.replaceChildren(new Option("Current volume",""), ...stores.map(s=>
    new Option((s.created || "Undated")+" · "+s.id,s.id)));
  $("shadowLabel").textContent="";
  hidden("shadowPanel",!stores.length);
}
$("shadowStore").onchange=()=>{
  resetMemoryAttachment();
  const id=$("shadowStore").value;
  $("shadowLabel").textContent=id?"Selected store · "+id:"Current volume";
  hidden("memoryPanel",!!id);
  $("commandLines").checked=false;
  transcript.reset(true);
  buttons();
};
function rangeOption(volume){
  hidden("rangePanel",!volume);
  $("hashDiskRange").checked=false;
  if(!volume) return;
  const scope=volume.filesystem==="APFS"?"the whole container shared by its APFS volumes":
    volume.filesystem==="ext4"?"the full ext4 range including any partition tail":
    "the base NTFS range before shadow replay";
  $("rangeHelp").textContent="Save SHA-256 for "+scope+". This adds a full read of "+bytes(volume.size)+".";
}
function showVolumes(data) {
  const target=$("volumes");
  const status=document.createElement("div");
  status.className="selectedInfo";
  const heading=document.createElement("strong");
  heading.textContent=data.format;
  status.append(heading,kind!=="folder"?
    bytes(data.size)+" · "+data.count+" input file"+(data.count===1?"":"s")+
    (data.volumes.length>1?" · Select one volume":""):
    data.folder_summary+
    (data.registry_logs?" "+data.registry_logs+" adjacent Registry log"+(data.registry_logs===1?"":"s"):""));
  target.replaceChildren(status);
  if(data.gpt) target.append(gptDetails(data.gpt));
  const notes = [...(data.warnings || [])];
  if(data.volumes.some(v=>v.filesystem==="ext4")){
    notes.push("ext4 reads allocated directory entries and selected Linux artifacts. No journal replay, recovery of deleted files or symlink traversal.");
  }
  if(data.volumes.some(v=>v.filesystem==="APFS")){
    notes.push("APFS volumes share container space. Check the partition, slot and UUID before reusing a volume number. Size and hash cover the container partition. Snapshots, encrypted and sealed volumes are excluded.");
  }
  if(data.volumes.length>1){
    notes.push(data.volumes.some(v=>!v.filesystem || v.filesystem==="NTFS")?
      "Switching volumes clears the transcript time setting, command-line opt-in, range hashing and memory CSV selections.":
      "Switching volumes clears range hashing and memory CSV selections.");
  }
  if (data.member) notes.unshift("ZIP member · "+data.member+" · STRATA verifies the disk during import without extracting a copy.");
  for (const text of notes) {
    const note=document.createElement("p");
    note.className="sourceNote"+(kind==="folder" || text.startsWith("GPT · ")?" folderNotice":"");
    note.textContent=text;
    target.append(note);
  }
  for(const v of data.volumes) {
    const label=document.createElement("label");
    label.className="volume";
    const radio=document.createElement("input");
    radio.type="radio"; radio.name="volume"; radio.value=v.number;
    radio.checked=data.volumes.length===1;
    radio.onchange=()=>{
      if(!radio.checked) return;
      showStores(v);
      rangeOption(v);
      $("commandLines").checked=false;
      resetMemoryAttachment();
      const unix=["ext4","APFS"].includes(v.filesystem);
      hidden("commandPanel",unix);
      hidden("memoryPanel",false);
      hidden("historyPanel",false);
      hidden("registryPanel",unix);
      transcript.reset(!unix);
      buttons();
    };
    const copy=document.createElement("span");
    const caption=document.createElement("small");
    caption.textContent="Offset "+v.offset.toLocaleString("en-US")+" bytes · "+
      (["ext4","APFS"].includes(v.filesystem)?"UUID ":"Serial ")+v.serial;
    copy.append((v.filesystem||"NTFS")+" volume "+v.number+" · "+v.scheme,caption);
    const size=document.createElement("b");
    size.textContent=bytes(v.size);
    label.append(radio,copy,size);
    target.append(label);
  }
  hidden("volumes",false);
}
async function inspectSource(path) {
  clearSelection();
  if(!path) return;
  const current=revision;
  $("sourcePath").value=path;
  const filename=path.split(/[\\/]/).filter(Boolean).pop()||path;
  $("sourceName").textContent=filename;
  $("sourceHint").textContent=path;
  $("choose").title=path;
  $("chooseText").textContent="Change…";
  $("checking").textContent=kind==="image" && /\.zip$/i.test(filename) ?
    "Inspecting ZIP disk… Reading compressed partitions can take several minutes." : "Inspecting evidence…";
  hidden("checking",false);
  try {
    const result=await api("inspect",{path,kind});
    if(current!==revision) return;
    inspected=result;
    if(!$("name").value.trim() || $("name").value===autoName) {
      autoName=(kind!=="folder"?filename.replace(/\.[^.]+$/,""):filename).slice(0,100);
      $("name").value=autoName;
    }
    showVolumes(result);
    showStores(result.volumes.length===1?result.volumes[0]:null);
    $("historyCount").textContent=historyCount(result);
    const capture=kind==="memory";
    hidden("capturePanel",!capture);
    if(capture){
      document.querySelector('input[name="memoryOS"][value="windows"]').checked=true;
      selectCapture();
    }else firewall.reset(false);
    const needsVolume=kind==="image" && result.volumes.length!==1;
    const unix=result.volumes.length===1 && ["ext4","APFS"].includes(result.volumes[0].filesystem);
    transcript.reset(!capture && !needsVolume && !unix);
    rangeOption(kind==="image" && !needsVolume?result.volumes[0]:null);
    hidden("historyPanel",capture || needsVolume || kind==="folder" && !result.history_mains);
    hidden("registryPanel",capture || unix);
    hidden("commandPanel",capture || needsVolume || unix);
    hidden("memoryPanel",kind==="folder" || needsVolume);
    hidden("manual");
  } catch(error) {
    if(current===revision) message("sourceError",error.message);
  } finally {
    if(current===revision){hidden("checking"); buttons();}
  }
}
function manual(show) {
  hidden("manual",!show);
  if(show){ $("sourcePath").focus(); $("sourcePath").select(); }
}
$("disk").onclick=()=>evidenceType("image");
$("folder").onclick=()=>evidenceType("folder");
$("memory").onclick=()=>evidenceType("memory");
$("typePath").onclick=()=>manual($("manual").hidden);
$("sourcePath").oninput=clearSelection;
$("sourcePath").onkeydown=e=>{
  if(e.key==="Enter"){ e.preventDefault(); $("inspect").click(); }
};
$("inspect").onclick=()=>inspectSource($("sourcePath").value.trim());
$("choose").onclick=async()=>{
  const current=revision;
  $("choose").disabled=true;
  try {
    const path=await pick(kind);
    if(path && current===revision) await inspectSource(path);
  } catch(error) {
    if(current===revision){message("sourceError",error.message);manual(true);}
  }
  finally { $("choose").disabled=false; }
};
$("saveBrowse").onclick=async()=>{
  try {
    const folder=await pick("directory");
    if(folder){$("destination").value=folder; message("createError"); buttons();}
  } catch(error){message("createError",error.message); $("destination").focus();}
};
$("name").oninput=$("destination").oninput=()=>{buttons();message("createError");};
async function openCase(path,errorId="mainError") {
  message(errorId);
  try {go((await api("open",{path})).url);}
  catch(error) {message(errorId,error.message);}
}
$("open").onclick=()=>{
  message("openError");
  $("database").value="";
  $("existing").showModal();
};
$("close").onclick=()=>$("existing").close();
$("caseBrowse").onclick=async()=>{
  try {
    const path=await pick("case");
    if(path){$("database").value=path;message("openError");}
  } catch(error){message("openError",error.message);}
};
$("openForm").onsubmit=e=>{e.preventDefault();openCase($("database").value.trim(),"openError");};
$("demo").onclick=async()=>{
  $("demo").disabled=true;
  try{go((await api("demo")).url);}finally{$("demo").disabled=false;}
};
function recent(data){
  document.dispatchEvent(new CustomEvent("library-change",{detail:data}));
  message("notice",data.notice);
  hidden("empty",!!data.recent.length);
  $("recent").replaceChildren();
  for(const file of data.recent) {
    const row=document.createElement("div");
    row.className="item";
    const link=document.createElement("button");
    link.className="recent-link";
    link.title=file.path;
    link.innerHTML='<svg class="line"><use href="#doc"/></svg><span><strong></strong><small></small></span>';
    link.querySelector("strong").textContent=file.title;
    const path=document.createElement("bdi");
    path.dir="ltr";
    path.textContent=file.path;
    link.querySelector("small").append(path);
    link.onclick=()=>openCase(file.path);
    const remove=document.createElement("button");
    remove.className="forget"; remove.textContent="×";
    remove.title="Remove from recents only";
    remove.setAttribute("aria-label","Remove "+file.title+" from recents");
    remove.onclick=async()=>recent(await api("forget",{path:file.path}));
    row.append(link,remove);
    $("recent").append(row);
  }
}
function renderJob(entry){
  job=entry;
  $("newFocus").disabled=!!job;
  $("libTab").disabled=!!job;
  if(job) document.dispatchEvent(new Event("import-start"));
  clearTimeout(poll);
  const active=job?.state==="running";
  host?.importing?.postMessage(Boolean(active));
  hidden("newCase",!!job);
  hidden("job",!job);
  if(!job) return;
  const done=job.state==="done";
  message("phase",({running:"Creating case",done:"Case created",failed:"Import failed",cancelled:"Import stopped"})[job.state]);
  message("jobTitle",job.title);
  message("jobPath",job.path);
  const outside=job.outside || job.pruned?
    " · "+job.outside+" entries outside selection · "+job.pruned+" directories excluded. See Evidence coverage.":"";
  const issues=job.issues?" · "+job.issues+(job.issues===1?" issue":" issues")+". Review Evidence coverage.":"";
  const segments=job.stored_pages!=null?" · "+job.stored_pages+" pages stored · "+job.omitted_pages+" omitted":
    job.segments?" · "+job.segments+" memory segment"+(job.segments===1?"":"s")+" mapped":"";
  message("jobMessage",done?job.records.toLocaleString("en-US")+" record"+(job.records===1?"":"s")+" indexed"+segments+outside+issues:job.message);
  hidden("progress",!active);
  $("progress").removeAttribute("value");
  const percent=job.message.match(/· (\d+)%/);
  if(percent) $("progress").value=Number(percent[1]);
  hidden("view",!done); hidden("reset",active); hidden("cancel",!active);
  if(active) poll=setTimeout(refresh,500);
}
async function refresh(){
  const state=await api("state");
  if(!$("destination").value) $("destination").value=state.library;
  if(!state.job || state.job.state!=="running") recent(state);
  renderJob(state.job);
  buttons();
}
$("newCase").onsubmit=async e=>{
  e.preventDefault();
  if(!inspected || busy || $("create").disabled) return;
  busy=true;buttons();message("createError");
  try {
    const volume=kind!=="image"?null:Number(document.querySelector("input[name=volume]:checked")?.value);
    const memory=$("attachMemory").checked?{memory_key:memorySelection.memory_key,memory_files:memoryFiles()}:{};
    const options=kind==="memory"?{memory_os:captureOS(),firewall_offset:firewall.value() || null}:{
      command_lines:$("commandLines").checked,
      registry_replay:$("registryReplay").checked,
      history_mode:historyMode()
    };
    if(kind==="image" && $("hashDiskRange").checked) options.hash_disk_range=true;
    if(kind==="image" && $("shadowStore").value) options.shadow=$("shadowStore").value;
    if(kind!=="memory") Object.assign(options,transcript.options());
    else if($("runVol").checked) options.volatility=true;
    const result=await api("create",{key:inspected.key,volume,title:$("name").value.trim(),
                                    directory:$("destination").value.trim(),...options,...memory});
    $("cancel").disabled=false;
    renderJob(result);
  } catch(error){message("createError",error.message);}
  finally{
    busy=false;
    buttons();
    if(!$("createError").hidden && document.activeElement===document.body) $("create").focus();
  }
};
$("cancel").onclick=async()=>{
  $("cancel").disabled=true;
  try{await api("cancel",{id:job.id});}finally{$("cancel").disabled=false;}
};
async function dismiss(){
  await api("dismiss",{id:job.id});
  resetRecovery();
  if(job.state==="done"){
    $("name").value="";
    evidenceType("image",true);
  }
  renderJob(null);
}
$("view").onclick=async()=>{const target=job.url;await dismiss();go(target);};
$("reset").onclick=dismiss;
let sharingTimer, sharingRevision=0;
async function sharingStatus(){
  clearTimeout(sharingTimer);
  const revision=++sharingRevision;
  let state;
  try{state=await api("assistant-status");}
  catch{
    if(revision===sharingRevision && !$("managerAgent").hidden){
      $("managerLinkStatus").textContent="AI link status unknown. Quit STRATA to stop the server.";
      sharingTimer=setTimeout(sharingStatus,10000);
    }
    return;
  }
  if(revision!==sharingRevision) return;
  hidden("managerAgent",!state.active);
  if(state.active){
    const left=state.call_limit-state.calls;
    $("managerLinkStatus").textContent="AI review link · "+left+" tool request"+(left===1?"":"s")+" left · "+
      (state.seconds<60?"Under 1 min":Math.ceil(state.seconds/60)+" min")+" remaining";
    sharingTimer=setTimeout(sharingStatus,10000);
  }
}
$("stopAgent").onclick=async()=>{
  await api("assistant-disconnect");
  ++sharingRevision;
  clearTimeout(sharingTimer);
  hidden("managerAgent");
};
document.addEventListener("visibilitychange",()=>{if(!document.hidden) sharingStatus();});
window.addEventListener("pageshow",e=>{if(e.persisted) refresh();sharingStatus();});
if(!host?.pick){
  hidden("quit",false);
  $("quit").onclick=async()=>{
    try {
      await api("quit");
      clearTimeout(poll);
      $("ftRail").hidden=true;
      $("ftToggle").hidden=true;
      document.body.classList.add("railClosed");
      document.querySelector("main").replaceChildren();
      document.querySelector("main").innerHTML='<div class="heading"><h1>STRATA is closed</h1></div><p>You can close this tab. Launch STRATA again to open your cases.</p>';
      hidden("quit");
    } catch(error) { message("mainError", error.message); }
  };
}
window.addEventListener("DOMContentLoaded",refresh);
