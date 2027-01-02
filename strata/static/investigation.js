"use strict";

function macStartTime(d){
  const stamp=d["Start UTC"], digits=d["Start fraction digits"];
  if(!stamp) return d["Start issue"] || "Unresolved";
  const whole=stamp.slice(11,19), fraction=stamp.slice(20,-1).padEnd(9,"0");
  return digits?whole+"."+fraction.slice(0,digits):whole;
}

function stopCodePeers(row){
  if(row.status!=="Recorded") return row.status;
  const letters=row.counterpart_cases.map(i=>String.fromCharCode(65+i));
  if(!letters.length) return "No match";
  return (row.kind==="Dump header"?"Event 41 · ":"Dump · ")+letters.join(", ");
}
// The server returns a cited summary followed by its listings. Page whole groups
// so a declaration never loses its disk and UID context at a page boundary.
function inventoryGroups(records){
  const groups=[];
  for(const row of records){
    if(!accountListing(row.kind)){
      groups.push({owner:row,listings:[]});
      continue;
    }
    const group=groups.at(-1), owner=group?.owner;
    if(!owner || owner.case_index!==row.case_index ||
       ["Disk source ID","Compared UID"].some(k=>owner.details[k]!==row.details[k]))
      throw new Error("Inconsistent account and disk context. Run the inventory again.");
    group.listings.push(row);
  }
  return groups;
}

// Native captures can have no events. Keep source IDs distinct from case record IDs.
function captureInventory(report){
  const labels=["Case","Input layout","File bytes","SHA-256 prefix","Shared with"];
  const line="interfaceLine captureLine";
  const head='<div class="'+line+' interfaceHead" aria-hidden="true">'+labels.map(v=>'<span>'+v+'</span>').join("")+'</div>';
  const key=i=>String.fromCharCode(65+i);
  const peers=items=>items.map(key).join(", ");
  const field=(name,v)=>v==null?"":'<div'+(name.endsWith("SHA-256")?' class="captureHash"':'')+'>'+
    '<dt>'+name+'</dt><dd><bdi>'+esc(String(v))+'</bdi></dd></div>';
  const linked=(name,items)=>items.length?field(name,peers(items)):"";
  const cell=(i,v)=>'<span><span>'+labels[i]+' </span><bdi>'+esc(String(v))+'</bdi></span>';
  return !report.records.length?"":head+report.records.map(r=>{
    const title=report.cases[r.case_index].title;
    const caution=[r.status==="Size conflict" && "Same hash with conflicting sizes. Check the original inputs.",
      r.different_map_indexes.length && "Range coordinates differ",r.different_reader_indexes.length && "Reader or layout differs",
      r.map_check==="Structure only" && "No saved map checksum",r.import_issues && "Check import warnings"].filter(Boolean);
    const status=r.peer_indexes.length?peers(r.peer_indexes):r.status;
    const info=field("Capture SHA-256",r.sha256)+field("Source ID",r.source_id)+
      field("Reader",r.reader)+field("Import issues",r.import_issues)+
      linked("Hash and size match",r.peer_indexes)+linked("Size conflict group",r.conflict_indexes)+
      linked("Different reader or layout",r.different_reader_indexes)+linked("Same range coordinates",r.same_map_indexes)+
      linked("Different range coordinates",r.different_map_indexes)+linked("No comparable map",r.no_map_indexes)+
      field("Map SHA-256",r.map_sha256)+field("Map check",r.map_check)+field("Address role",r.address_role)+
      field("Segments",r.segments)+field("File-backed bytes",r.backed_bytes)+
      field("Unbacked segment bytes",r.unbacked_bytes)+field("Bytes outside segments",r.outside_bytes);
    return '<details class="reviewSource interfaceRow"><summary class="'+line+'">'+
      '<span><span class="mergeKey">'+key(r.case_index)+'</span> <bdi>'+esc(title)+'</bdi></span>'+
      cell(1,r.layout)+cell(2,r.file_bytes)+cell(3,r.sha256.slice(0,12))+cell(4,status)+
      (caution.length?'<small>'+esc(caution.join(" · "))+'</small>':"")+'</summary><dl>'+info+'</dl></details>';
  }).join("");
}

// Draw the requested interval on the same scale in every included case.
// Derive pixel fractions from cumulative integer counts. Keep exact coordinates in the list.
function addressStrip(parts,total){
  if(!parts.length || parts.length>256) return "";
  let end=0n, x=0n;
  const spans=parts.map(p=>{
    end+=BigInt(p.bytes);
    const next=end*10000n/BigInt(total);
    const kind=p.status==="File-backed"?"backed":p.status==="Unbacked"?"unbacked":"outside";
    const rect='<rect x="'+x+'" width="'+(next-x)+'" height="10" class="'+kind+'"/>';
    x=next;
    return rect;
  });
  return '<svg aria-hidden="true" class="addressStrip" viewBox="0 0 10000 10" preserveAspectRatio="none">'+spans.join("")+'</svg>';
}

function rangeParts(parts,start){
  return parts.slice(start,start+8).map((p,i)=>{
    const span=(a,b)=>esc(a)+(a===b?"":" – "+esc(b));
    const position=p.bitmap_bit!=null?"Bitmap byte ":"Header byte ";
    const evidence=p.segment==null?"":dumpRunLines(p)+elfLoadLines(p)+machCommandHTML(p)+segmentProtection(p);
    return '<li><strong>'+esc(String(start+i+1))+' · '+esc(p.status)+'</strong>'+
      '<bdi>'+span(p.address_start,p.address_end)+'</bdi><span>'+esc(p.bytes)+(p.bytes==="1"?" byte":" bytes")+'</span>'+
      '<span>'+(p.file_offset!=null?"File "+span(p.file_offset,p.file_end):"No file offset")+
      (p.segment!=null?" · Segment "+esc(String(p.segment))+" · "+position+esc(p.header_offset)+
        (p.high_vm && p.command_index==null?" · SG_HIGHVM":""):"")+'</span>'+
      (evidence?'<section class="rangeCitation" aria-label="Segment details">'+evidence+'</section>':"")+'</li>';
  }).join("");
}

function rangeInventory(report){
  const labels=["Case","Input layout","File-backed bytes","Only here","Mapping"];
  const line="interfaceLine captureLine addressLine";
  const header='<div class="'+line+' interfaceHead" aria-hidden="true">'+labels.map(v=>'<span>'+v+'</span>').join("")+'</div>';
  const cell=(i,v)=>'<span><span>'+labels[i]+' </span><bdi>'+esc(String(v??"—"))+'</bdi></span>';
  const field=(k,v)=>v==null?"":'<div'+(k.endsWith("SHA-256")?' class="captureHash"':'')+'><dt>'+k+'</dt><dd><bdi>'+esc(String(v))+'</bdi></dd></div>';
  return header+report.records.map(r=>{
    const c=report.cases[r.case_index], parts=r.parts;
    const repeated=r.same_capture_indexes.map(i=>String.fromCharCode(65+i)).join(", ");
    const caution=[!r.mapping && "Excluded · "+c.coverage,repeated && "Same capture hash and size as "+repeated,
      r.map_check==="Structure only" && "No saved map checksum",
      r.mapping && r.layout?.startsWith("ELF") && r.elf_table_offset==null && "Program header indexes unavailable",
      r.mapping && r.layout?.startsWith("Mach-O") && !r.command_index_sha256 && "Command indexes unavailable",
      r.import_issues && "Check import warnings",parts.length>256 && "Diagram omitted above 256 intervals"].filter(Boolean);
    const summary='<summary class="'+line+'"><span><span class="mergeKey">'+String.fromCharCode(65+r.case_index)+
      '</span><bdi>'+esc(c.title)+'</bdi></span>'+cell(1,r.layout)+cell(2,r.file_backed_bytes)+cell(3,r.only_here_bytes)+
      cell(4,r.mapping || "Excluded")+addressStrip(parts,report.query.requested_bytes)+
      (caution.length?'<small>'+esc(caution.join(" · "))+'</small>':"")+'</summary>';
    const details=field("Case coverage",c.coverage)+field("Source ID",r.source_id)+field("Address role",r.address_role)+
      field("Unbacked bytes",r.unbacked_bytes)+field("Outside declared ranges (bytes)",r.outside_declared_bytes)+
      field("Backed runs",r.mapped_runs)+field("Longest run (bytes)",r.longest_run_bytes)+
      field("First gap · interval",r.first_unmapped_part)+field("First file jump · interval",r.first_jump_part)+
      field("Capture bytes",r.file_bytes)+field("Import issues",r.import_issues)+field("Map check",r.map_check)+
      field("ELF table offset",r.elf_table_offset)+field("ELF entry bytes",r.elf_entry_bytes)+
      field("Directory entry offset",r.directory_entry_offset)+field("Memory list offset",r.list_offset)+
      field("Capture SHA-256",r.sha256)+field("Map SHA-256",r.map_sha256)+
      field("Mach-O command index SHA-256",r.command_index_sha256)+field("Minidump directory SHA-256",r.directory_sha256);
    const list=parts.length?'<section class="addressParts"><h4>Intervals · '+parts.length+'</h4>'+
      (parts.length>8?'<div><button type="button" disabled>Previous</button><span role="status">1–8 of '+parts.length+
        '</span><button type="button">Next</button></div>':"")+
      '<ol>'+rangeParts(parts,0)+'</ol></section>':"";
    return '<details class="reviewSource interfaceRow">'+summary+list+'<dl class="rangeFacts">'+details+'</dl></details>';
  }).join("");
}

function spanGroup(span,included){
  const n=span.backing.length;
  return !n?"No map":n===included?"Every map":n===1?"One map":"Several maps";
}

function spanRows(spans,included){
  return spans.map(s=>{
    const range=esc(s.address_start)+(s.address_start===s.address_end?"":" – "+esc(s.address_end));
    const refs=s.backing.map(r=>{
      const label=String.fromCharCode(65+r.case_index);
      const parts=r.first_part===r.last_part?"interval "+r.first_part:"intervals "+r.first_part+"–"+r.last_part;
      return '<button type="button" data-case="'+esc(String(r.case_index))+'" data-part="'+esc(String(r.first_part))+
        '">'+esc(label+" · "+parts)+'</button>';
    }).join("");
    return '<li><bdi>'+range+'</bdi><span>'+esc(s.bytes)+(s.bytes==="1"?" byte":" bytes")+'</span>'+
      '<strong>'+spanGroup(s,included)+'</strong><span class="spanRefs">'+(refs || "No stored bytes")+'</span></li>';
  }).join("");
}

function spanReview(report,job,rows,jumps){
  if(!report.spans.length) return;
  const host=$("traceCoverage"), spans=report.spans, total=report.included;
  const groups=["Every map",...(total>2?["Several maps"]:[]),"One map","No map"];
  host.insertAdjacentHTML("beforeend",'<details class="inventoryScope spanReview">'+
    '<summary>Compare by address · '+spans.length+(spans.length===1?" span":" spans")+'</summary>'+
    '<p>A span ends when the set of file-backed cases changes. Select a reference to open its first interval. File offsets can jump within a span.</p>'+
    '<div class="spanTools"><label>File-backed in <select><option value="">All spans</option>'+
    groups.map(g=>'<option>'+g+'</option>').join("")+'</select></label>'+
    '<a download href="investigation.spans.csv?job='+esc(encodeURIComponent(job))+'">Export all spans (CSV)</a></div>'+
    '<div class="spanPages"><button type="button">Previous</button><span role="status"></span>'+
    '<button type="button">Next</button></div><ol></ol></details>');
  const box=host.querySelector(".spanReview"), list=box.querySelector("ol"), filter=box.querySelector("select");
  const [prev,next]=box.querySelectorAll(".spanPages button");
  let matches=spans, start=0;
  function show(n,control){
    start=n;
    const end=Math.min(n+8,matches.length);
    list.innerHTML=spanRows(matches.slice(n,end),total);
    box.querySelector('[role="status"]').textContent=matches.length?(n+1)+"–"+end+" of "+matches.length:"No matching spans";
    prev.hidden=next.hidden=matches.length<=8;
    prev.disabled=!n;
    next.disabled=end===matches.length;
    if(control?.disabled) (control===prev?next:prev).focus();
  }
  filter.onchange=()=>{
    matches=filter.value?spans.filter(s=>spanGroup(s,total)===filter.value):spans;
    show(0);
  };
  prev.onclick=()=>show(start-8,prev);
  next.onclick=()=>show(start+8,next);
  list.onclick=event=>{
    const button=event.target.closest("button");
    if(!button) return;
    const index=Number(button.dataset.case), part=Number(button.dataset.part)-1;
    const row=rows[index];
    row.open=true;
    if(jumps[index]) jumps[index](part-part%8);
    const target=row.querySelectorAll(".addressParts li")[part%8];
    target.tabIndex=-1;
    target.focus();
    target.scrollIntoView({block:"center"});
  };
  show(0);
}

function rangePaging(el,parts){
  const buttons=el.querySelectorAll(".addressParts button");
  if(!buttons.length) return;
  const [prev,next]=buttons;
  let start=0;
  function show(n,control){
    start=n;
    el.querySelector("ol").innerHTML=rangeParts(parts,n);
    el.querySelector('[role="status"]').textContent=(n+1)+"–"+Math.min(n+8,parts.length)+" of "+parts.length;
    prev.disabled=n===0;
    next.disabled=n+8>=parts.length;
    if(control?.disabled) (control===prev?next:prev).focus();
  }
  prev.onclick=()=>show(start-8,prev);
  next.onclick=()=>show(start+8,next);
  return show;
}

function nodeSearch(row,filter){
  const d=row.details;
  if(!filter.startsWith("/")){
    const path=d["Volume path"];
    return path && path.length<=4096?path:null;
  }
  const id=row.kind==="macOS FSEvents"?d["Node ID"]:d.Inode || d["Referenced file ID"];
  return id && id!=="0"?id:null;
}

function nameSpacing(value){
  const counts=[value.length-value.trimStart().length,value.length-value.trimEnd().length];
  return counts.map((n,i)=>n?n+(i?" trailing":" leading")+" space"+(n===1?"":"s"):"").filter(Boolean).join(" · ");
}

function memoryFilePivot(row,filter){
  const d=row.details;
  if(filter==="memory-file-name" || filter==="memory-file" && row.matches["Matched field"]){
    return d.PID==null?null:{label:"Review this PID",value:String(d.PID),exact:false};
  }
  const target=row.action==="Memory descriptor observed"?row.path:
    d["Object name basis"]==="Literal CSV Name field"?d["Object name"]:null;
  return target && target.length<=4096?{label:"Find this name",value:target,exact:true}:null;
}

function unifiedSearch(d,filter){
  const boot=d["Boot UUID"],tick=d["Mach timestamp"];
  if(!boot || tick==null) return null;
  return filter.includes("@")?boot:boot+"@"+tick;
}
function sequenceSearch(d,filter){
  if(d["Sequence status"]!=="Recorded") return null;
  return filter.includes(":")?d["Sequence ID"]:d["Sequence ID"]+":"+d["Sequence number"];
}

function handleCitations(d){
  const refs=[];
  for(const [field,label] of [["Exact reparse example","name"],["Reparse prefix example","prefix"]]){
    if(/^[A-H] · R[1-9][0-9]*$/.test(d[field])) refs.push([label,d[field]]);
  }
  return refs;
}

function packetClockExamples(d,packet){
  const result=[], label=packet?"Sysmon":"Packet";
  for(const role of ["Earlier","Equal","Later",""]){
    const prefix=role?role+" "+(packet?"Sysmon":"packet"):label;
    const ref=d[prefix+" example"],delta=d[prefix+" delta (s)"],count=d[prefix+" (rows)"];
    if(typeof ref!=="string" || !/^[A-H] · R[1-9][0-9]*$/.test(ref)) continue;
    if(role && (typeof delta!=="string" || !/^[+-]?[0-9]{1,12}\.[0-9]{9}$/.test(delta) ||
       !Number.isSafeInteger(count) || count<1)) continue;
    result.push({role,ref,delta,count});
  }
  return result;
}

function namespaceExamples(d,packet){
  if(d["Namespace review"]!=="Different NetNS values") return [];
  const refs=[];
  for(const field of packet?["First NetNS","Second NetNS"]:["Alternative NetNS"]){
    const ref=d[field+" example"], value=d[field];
    if(typeof ref!=="string" || !/^[A-H] · R[1-9][0-9]*$/.test(ref) ||
       typeof value!=="string" || !/^[1-9][0-9]{0,9}$/.test(value) || Number(value)>4294967295) return [];
    if(refs.some(r=>r.value===value || r.ref===ref || r.ref[0]!==ref[0]) || !packet && d.NetNS===value) return [];
    refs.push({ref,value});
  }
  return refs;
}

function endpointExamples(d){
  const refs=[];
  for(const role of ["source","destination"]){
    const field="Local matches packet "+role,ref=d[field+" example"],count=d[field+" (rows)"];
    if(typeof ref==="string" && /^[A-H] · R[1-9][0-9]*$/.test(ref) && Number.isSafeInteger(count) && count>0)
      refs.push({role,ref,count});
  }
  return refs;
}

function descriptorCitations(d){
  const refs=[];
  for(const [field,label] of [["Exact symlink example","link name"],["Symlink prefix example","link prefix"],
                            ["Descriptor example below prefix","descriptor"]]){
    const ref=d[field];
    if(typeof ref==="string" && /^[A-H] · R[1-9][0-9]*$/.test(ref)) refs.push([label,ref]);
  }
  return refs;
}

function descriptorPeer(row,peer){
  if(row.details.PID!=null && peer.details["Entry type"]==="Symbolic link")
    return row.path===peer.path || row.path.startsWith(peer.path+"/");
  return row.details["Entry type"]==="Symbolic link" && peer.details.PID!=null && peer.path.startsWith(row.path+"/");
}

function modificationCitations(d){
  const refs=[];
  for(const outcome of ["Different UTC","Shared digits","Same UTC","Unresolved"]){
    const ref=d[outcome+" example"];
    if(typeof ref==="string" && /^[A-H] · R[1-9][0-9]*$/.test(ref)) refs.push([outcome,ref]);
  }
  return refs;
}

function handleSearch(row,filter){
  const d=row.details;
  if(filter.startsWith("\\")) return d.PID==null?null:String(d.PID);
  const path=d["Volume-relative path"];
  return path && path.length<=4096?path:null;
}

function descriptorSearch(row,filter){
  if(filter.startsWith("/")) return row.details.PID==null?null:String(row.details.PID);
  return row.details.Comparison==="Label outside comparison" || row.path.length>4096?null:row.path;
}

function inodeSearch(row,filter){
  if(filter.startsWith("/")) return row.details.Inode;
  return row.path.startsWith("/") && row.path.length>1 && row.path.length<=4096?row.path:null;
}

function downloadHashValues(d,r){
  if(r.kind==="MFT"){
    const count=d["Download rows"];
    return [r.historical_path,"NTFS snapshot",d["File size"],count===1?"1 download":count+" downloads"];
  }
  return [r.path,d["Download state"] || "Unknown",d["Received bytes"] ?? "Unknown",d["Size comparison"]];
}

// Keep review discovery independent of the cases and the evidence filter.
function investigationReviews(){
  return [
    ["Files and accounts",[
      ["filename","File history · name","Exact filename"],
      ["path","File history · path","Exact recorded path"],
      ["sha256","File history · SHA-256","File hash, 64 hex digits","hash"],
      ["account","Account","Account or SID","sid"],
      ["unix-uid","Unix UID · accounts, logins and memory","Decimal UID, e.g. 501","linux macos"]
    ]],
    ["Network and transfers",[
      ["ip","IP address","IPv4 or IPv6"],
      ["domain","Host or domain","Recorded host or domain"],
      ["tcp","TCP endpoint","Address and port","port"],
      ["network","Network · connections and DNS","IP or process name (optional)","sockets packets flows pcap endpoints sysmon clocks"],
      ["network-profiles","Windows · network profiles","Exact profile name or GUID (optional)","guid"],
      ["dhcp","Windows · DHCP settings","IPv4 address or interface GUID (optional)","lease"],
      ["hosts-file","Hosts file mappings","Name or IP address (optional)"],
      ["transfers","Transfers · client and usage","Client file or program name (optional)"]
    ]],
    ["Windows",[
      ["task","Scheduled task","Full task name"],
      ["service","Service","Service name"],
      ["registry","Registry","Registry key"],
      ["artifacts","Windows · artifact inventory","Name, path or recorded host (optional)"],
      ["wer","Windows · error reports","Application, report ID, event type, fault module or exception code (optional)","crash"],
      ["logon-guids","Windows · logon GUIDs","Complete logon GUID (optional)","4624 4648 4769 kerberos ticket"]
    ]],
    ["Linux",[
      ["linux","Linux · journal, logins, Audit, services and cron","Exact unit, boot ID, journal file or sequence ID, user, UID 42, host or IP (optional)","systemd journalctl"],
      ["journal-sequences","Linux · journal sequences","Sequence ID or ID:number (optional)","systemd journalctl seqnum boot"],
      ["linux-pam","Linux · PAM sessions","by UID 42, by River or user root (optional)","pam_unix session account roles su sudo sshd login"],
      ["audit-sessions","Linux · Audit sessions","Decimal Audit session ID (optional)","auditd user_start user_end user_auth user_login ses pam"],
      ["linux-coredumps","Linux · core dump reports","Process, boot ID, PID 42, SIGSEGV or Signal 11 (optional)","coredump crash pid signal"],
      ["linux-trash","Linux · Trash metadata","Exact original path, name, source, layout or DeletionDate (optional)","trashinfo deletion recycle"],
      ["linux-cron","Linux · cron schedules","Exact schedule, user, filename, source, System or Per-user (optional)","crontab spool jobs"],
      ["systemd-timers","Linux · systemd timers","Timer, target unit or directive (optional)"],
      ["ext4-links","Linux · ext4 symbolic links","Exact link path or target SHA-256 (optional)","symlink target bytes relative absolute"],
      ["ext4","Linux · ext4 inode times","Exact path or filename (optional)"],
      ["ext4-owner","Linux · ext4 ownership","Stored UID or GID, e.g. UID 42","uid gid"]
    ]],
    ["Disk metadata",[
      ["disk-uids","Disk · UID inventory by volume","Decimal owner UID (optional)","ownership"],
      ["inode-owner","Disk · ext4 and APFS ownership","Stored UID or GID, e.g. UID 42","linux macos gid"],
      ["disk-links","Disk · symbolic links","Exact link path or target SHA-256 (optional)","symlink apfs ext4 macos linux bytes"],
      ["ntfs-links","NTFS · reparse points","FILE reference (6:3) or target SHA-256 (optional)","windows mft junction symlink mount substitute"]
    ]],
    ["macOS",[
      ["apfs-owner","macOS · APFS ownership","Stored UID or GID, e.g. UID 501","uid gid"],
      ["apfs","macOS · APFS inode, directory and attribute times","Exact path or filename (optional)"],
      ["macos","macOS · FSEvents, Safari, privacy and system records","Exact user, UID 501, path, FSEvent ID, node ID, bundle ID, service, decision, host or label (optional)","quarantine downloads tcc"],
      ["macos-quarantine","macOS · quarantine UUIDs","Complete event UUID (optional)","apfs launch services quarantine wherefroms"],
      ["network-interfaces","macOS · network interfaces","BSD name or MAC address (optional)"],
      ["launchd-schedules","macOS · launchd schedules","Exact job label, plist name, directory or trigger (optional)","plist"],
      ["macos-unified","macOS · Unified Log","Process, subsystem, category, PID 42, UUID or boot UUID@tick (optional)","ndjson mach timestamp boot"],
      ["macos-process-starts","macOS · process starts","Decimal PID from an IPS report or mac.pslist","ips launch pslist memory start time"],
      ["macos-crashes","macOS · crash reports","Process, incident ID, exception, signal or PID followed by a number (optional)","ips pid"],
      ["macos-nodes","macOS · FSEvents and APFS","Node ID or exact path starting with /","file id directory flags"]
    ]],
    ["System configuration",[
      ["packages","Packages · Linux and macOS","Exact name, identifier or version (optional)","dpkg InstallHistory.plist package receipts"],
      ["releases","OS versions · Windows, Linux and macOS","Exact name, version, ID or build (optional)","build"],
      ["host-label","Recorded host label · logs and settings","Full host name, including any suffix"],
      ["timezones","Timezone declarations · Windows and Linux","Exact key or zone name (optional)","time zone"],
      ["hostnames","Configured names · Windows, Linux and macOS","Exact configured name, including case (optional)","computer hostname"]
    ]],
    ["Directory services",[
      ["directory","Directory · all activity","Host, account, SID, group or DN (optional)","active directory"],
      ["directory-changes","Directory · changes","Host, account, SID, group or DN (optional)","active directory"],
      ["directory-auth","Directory · authentication","Host, account, SID or IP (optional)","active directory logon"]
    ]],
    ["Memory",[
      ["linux-task-ids","Linux · Task IDs","different, same, incomplete or EUID 0 (optional)","pslist real effective uid gid euid egid credentials"],
      ["memory-process","Memory · processes","PID (optional)","pid"],
      ["memory-region","Memory · flagged regions","PID (optional)","pid"],
      ["windows-dump-process","Windows · minidump process starts","Decimal PID from a minidump (optional)","miscinfostream memory process pid creation pslist psscan pstree"],
      ["windows-stop-codes","Windows · dump and Event 41 stop codes","Decimal or hex code, e.g. 159 or 0x9F (optional)","kernel bugcheck memory crash bsod evtx"],
      ["memory-captures","Memory · capture comparison","Full capture SHA-256 (optional)","sha256 hash minidump elf mach-o"],
      ["memory-ranges","Memory · address range coverage","Start address · decimal or 0x hex","physical virtual mapped gaps"],
      ["memory-banner","Memory · kernel banners","Exact kernel release (optional)"],
      ["memory-kernel","Memory · kernel modules","Exact module name (optional)"],
      ["windows-process-clocks","Windows · event and memory clocks","Process ID in decimal or hex, e.g. 42 or 0x2a","pid sysmon 1 security 4688 evtx process creation pslist pstree psscan"],
      ["windows-processes","Windows · process list vs scan","Decimal PID (optional)","memory pslist psscan pool process visibility"],
      ["windows-modules","Windows · module list vs scan","Exact name or base:0x… (optional)","memory kernel modules modscan pool"],
      ["memory-file","Memory · descriptors and File handles","PID or exact object name (optional)","pid"],
      ["memory","Memory · all observations","PID (optional)","pid"],
      ["linux-inodes","Linux · lsof and ext4","Exact absolute path or decimal inode","descriptors disk inode"],
      ["windows-handles","Windows · File handles and MFT","Decimal PID or exact path such as \\Reports\\Review.txt","memory disk ntfs pid"],
      ["macos-descriptors","macOS · lsof and APFS","Decimal PID or exact absolute path","descriptors disk pid"]
    ]],
    ["Browser and disk",[
      ["download-hashes","Chromium downloads · NTFS hashes","Download SHA-256 (optional) · UTC filters download starts","browser bytes disk"]
    ]]
  ];
}

// Use the existing case picker. Keep search values out of URLs and browser history.
function investigationPanel(cases,openRecord){
  const root=$("investigation");
  root.innerHTML='<details><summary>Investigation · files, systems, memory and network</summary>'+
    '<p>Use the cases above, including the current case. Timeline filters below apply separately.</p>'+
    '<form autocomplete="off"><div class="tracePicker"><label for="traceMode">Review</label>'+
    '<select id="traceMode" data-search="Find a review" data-empty="No matching reviews"></select></div>'+
    '<label><span id="traceLabel"></span> <span id="traceSpacing" role="status"></span>'+
    '<input type="search" id="traceValue" maxlength="4096" spellcheck="false" aria-labelledby="traceLabel" aria-describedby="traceSpacing"></label>'+
    '<label id="exactFileName" hidden><input type="checkbox"> Exact name only</label>'+
    '<label id="rangeLength" hidden>Byte count · decimal or 0x hex<input id="traceBytes" type="text" maxlength="20" spellcheck="false" disabled></label>'+
    '<fieldset id="rangeAxis" hidden><legend>Address space</legend><label><input type="radio" name="axis" value="virtual" checked> Virtual</label>'+
    '<label><input type="radio" name="axis" value="physical"> Physical</label></fieldset>'+
    '<label id="moduleReviewOnly" hidden><input type="checkbox"> Differences and gaps</label>'+
    '<label id="captureShared" hidden><input type="checkbox"> Shared only</label>'+
    '<details><summary>UTC range</summary><div class="traceBounds"><label>From (UTC)<input id="traceStart" type="datetime-local" step="1"></label>'+
    '<label>To (UTC)<input id="traceEnd" type="datetime-local" step="1"></label></div>'+
    '<p id="traceRangeHint"></p></details>'+
    '<button id="traceRun" type="submit">Trace evidence</button>'+
    '<button type="button" id="traceStop" hidden>Cancel</button></form>'+
    '<p role="status" tabindex="-1" id="traceStatus"></p>'+
    '<div id="traceReport" hidden><div class="traceTools"><strong id="inventoryTitle" hidden></strong>'+
    '<div class="exports"><a id="traceCSV" download>Export CSV</a>'+
    '<a id="traceJSON" download>Export JSON</a></div></div>'+
    '<p id="traceLimits"></p><div id="traceCoverage"></div>'+
    '<details id="traceFlows" hidden><summary>Packet flows · transport payload bytes</summary>'+
    '<div tabindex="0" role="region" aria-label="Matched packet flows"></div></details>'+
    '<div id="tracePager"><button type="button" id="tracePrev">← Previous</button>'+
    '<span id="traceRange"></span><button type="button" id="traceNext">Next →</button></div>'+
    '<div id="traceRows"></div></div></details>';
  const mode=$("traceMode"), value=$("traceValue"), status=$("traceStatus"), stop=$("traceStop");
  const moduleReview=$("moduleReviewOnly").querySelector("input");
  const shared=$("captureShared").querySelector("input");
  const exact=$("exactFileName").querySelector("input");
  const run=$("traceRun"), report=$("traceReport"), pageSize=25;
  let job=null, revision=0, result=null, groups=null, offset=0;
  mode.replaceChildren(...investigationReviews().map(([name,entries])=>{
    const group=document.createElement("optgroup");
    group.label=name;
    for(const [id,label,hint,keywords] of entries){
      const option=new Option(label,id);
      option.dataset.hint=hint;
      option.dataset.keywords=keywords || "";
      group.append(option);
    }
    return group;
  }));
  async function post(data){
    const response=await fetch("investigation",{method:"POST",headers:{"X-STRATA":"1","Content-Type":"application/json"},
      body:JSON.stringify(data)});
    const reply=await response.json();
    if(!response.ok) throw new Error(reply.error || "Investigation unavailable.");
    return reply;
  }
  function reset(){
    revision++;
    if(job) post({action:"clear",job}).catch(()=>{});
    groups=result=job=null;
    status.classList.remove("inventoryReady");
    report.hidden=stop.hidden=true;
    run.disabled=false;
    status.textContent="";
    $("traceRows").replaceChildren();
    $("traceCoverage").replaceChildren();
    $("traceFlows").open=false;
    $("traceFlows").querySelector("div").replaceChildren();
    for(const fmt of ["CSV","JSON"]) $("trace"+fmt).removeAttribute("href");
  }
  const linkView={action:"Review links",style:"crashLine symbolicLine",
    labels:["Link path","Stored target","Storage","Target form"],
    empty:"No matching links. Check the volume, exact path and coverage. Older cases need a separate import.",
    values:(d,r)=>[r.path,d["Stored target"]?linkTargetLabel(d["Stored target"]):"Omitted",d["Link storage"] || "—",d["Target form"] || "Unresolved"]};
  const inventories={
    "windows-dump-process":{action:"Compare starts",title:"Minidump process starts",
      empty:"No usable minidump PID in the selected cases. Check coverage and the PID filter.",
      style:"crashLine stopLine",labels:["Source","PID","Creation (UTC)","Comparison"],
      values:(d,r)=>[r.kind,r.pid,r.utc?.slice(0,10) || "Unresolved",r.comparison]},
    "windows-stop-codes":{action:"Compare codes",title:"Windows stop codes",empty:"No matching stop codes. Check case coverage.",
      style:"crashLine stopLine",labels:["Source","Stop code","Field UTC","Same code in"],
      values:(d,r)=>[r.kind,r.hex_code,r.utc?.slice(0,10),stopCodePeers(r)]},
    "memory-ranges":{action:"Check range",noun:"case",empty:"No selected cases."},
    "memory-captures":{action:"Compare captures",noun:"capture",empty:"No matching captures. Check case coverage and filters."},
    "linux-coredumps":{action:"Review reports",title:"Linux core dump reports",dated:true,style:"crashLine coreLine",
      labels:["Process","Signal","Received (UTC)","Crash (UTC)"],
      values:(d,r)=>[d.COREDUMP_COMM||"Unavailable",d.COREDUMP_SIGNAL_NAME||"—",
        r.time?r.time.slice(0,10):"Undated",d["Crash UTC"]?d["Crash UTC"].slice(0,10):"Unresolved"]},
    "journal-sequences":{action:"Compare entries",title:"Linux journal sequences",dated:true,style:"crashLine sequenceLine",
      labels:["Sequence ID","Number","Reception (UTC)","Comparison"],
      values:(d,r)=>[d["Sequence ID"] || "Unavailable",d["Sequence number"] || "—",
        r.time?r.time.slice(0,10):"Undated",d.Comparison]},
    "linux-task-ids":{action:"Compare IDs",title:"Linux task IDs",dated:true,style:"crashLine taskIdsLine",
      labels:["Task · PID and TID","Created (UTC)","UID · EUID","GID · EGID"],
      values:(d,r)=>{
        const id=v=>v==="4294967295"?"Reserved":v ?? "—";
        return [d["Task name"] || "Unnamed",r.time?r.time.slice(0,10):"Undated",
          id(d.UID)+" · "+id(d.EUID),id(d.GID)+" · "+id(d.EGID)];
      }},
    "linux-pam":{action:"Review sessions",title:"Linux PAM sessions",dated:true,style:"crashLine auditLine",
      labels:["Session user","Host · service","Logged (UTC)","By field"],
      values:(d,r)=>[d.User,d.Computer,r.time?r.time.slice(0,10):"Undated",d["PAM by name"] || d["PAM by status"]]},
    "audit-sessions":{action:"Review reports",title:"Linux Audit sessions",dated:true,style:"crashLine auditLine",
      labels:["Node · account","Session ID","Logged (UTC)","Reported result"],
      values:(d,r)=>[d["Audit node"]||"Node unavailable",d["Audit session"]||"Unrecorded",
        r.time?r.time.slice(0,10):"Undated",r.action.slice(6)]},
    "logon-guids":{action:"Compare GUIDs",title:"Windows logon GUIDs",dated:true,style:"crashLine guidLine",
      labels:["Computer · target","Security event","Logged (UTC)","Comparison GUID"],
      values:(d,r)=>[r.host,d["Event ID"]+" · "+({"4624":"Logon","4648":"Attempt","4769":"Request"})[d["Event ID"]],
        r.time?r.time.slice(0,10):"Undated",d["Comparison GUID"]]},
    wer:{action:"Compare reports",title:"Windows error reports",dated:true,style:"crashLine werLine",
      labels:["Application","Report type","Event (UTC)","Fault module"],
      values:(d,r)=>[d.Application,d.EventType,r.time?r.time.slice(0,10):"Undated",d["Fault Module Name"]||"—"]},
    "macos-nodes":{action:"Compare names",title:"FSEvents and APFS",style:"crashLine nodeLine",
      empty:"No matching node or path. Check the selected volumes and log coverage.",
      labels:["Recorded path","Record","Node or file ID","Comparison"],
      values:(d,r)=>[r.path,d.Layout?"FSEvents":"APFS",d["Node ID"] || d.Inode || d["Referenced file ID"] || "—",d.Comparison]},
    "ext4-links":{...linkView,title:"ext4 symbolic links"},
    "disk-links":{...linkView,title:"APFS and ext4 symbolic links"},
    "ntfs-links":{...linkView,style:"crashLine symbolicLine reparseLine",title:"NTFS reparse points",
      empty:"No matching reparse points. Check the FILE sequence, target hash and MFT coverage. Older cases require a new import.",
      labels:["MFT path","Substitute name","Print name","Reparse type"],
      values:(d,r)=>[r.historical_path || r.path,d["Substitute name"]?linkTargetLabel(d["Substitute name"]):"Omitted",
        d["Print name"]?linkTargetLabel(d["Print name"]):"—",d["Reparse type"] || "Unresolved"]},
    "windows-process-clocks":{action:"Compare clocks",title:"Event and memory clocks",style:"crashLine processClockLine",
      labels:["Process · PID","Clock source","Compared UTC","Event − creation (s)"],
      empty:"No readings for this PID. Check process creation events and Windows memory exports.",
      values:d=>[d.Process,d["Clock source"],d["Comparison UTC"]?.slice(0,10) || "—",d.Comparison]},
    "windows-processes":{action:"Compare processes",title:"Process list vs scan",style:"crashLine moduleLine",
      labels:["Process · method","PID","Created (UTC)","Comparison"],
      empty:"No matching processes. Check the export pair, PID and coverage warnings.",
      values:(d,r)=>[d.Process,d.PID,r.time?r.time.slice(0,10):"Undated",d.Comparison]},
    "windows-modules":{action:"Compare exports",title:"Module list vs scan",style:"crashLine moduleLine",
      labels:["Module","Method","Image base","Comparison"],
      values:d=>[d["Kernel module"],d["CSV method"]==="modules"?"List":"Pool scan",d["Module base"],d.Comparison]},
    "windows-handles":{action:"Compare paths",title:"Windows File handles and MFT",style:"crashLine descriptorLine handleLine",
      empty:"No matching File handles or allocated MFT paths. Check the PID, exact spelling and case inputs.",
      labels:["Volume-relative path or label","Observation","Handle or reference","Comparison"],
      values:(d,r)=>[d["Volume-relative path"] || d["Object name"] || "Unnamed",
        r.kind==="MFT"?"MFT · "+d["Entry type"]:"PID "+d.PID,d.Handle || r.reference || "Unavailable",d.Comparison]},
    "macos-descriptors":{action:"Compare paths",title:"macOS descriptors and APFS",style:"crashLine descriptorLine",
      empty:"No matching descriptors or directory entries. Check the PID, path spelling and case inputs.",
      labels:["Recorded path or label","Observation","Entry added (UTC)","Comparison"],
      values:(d,r)=>[r.path,d.PID==null?"APFS · "+(d["Entry type"] || "Reference"):"PID "+d.PID,
        d.PID!=null?"Undated":r.time?r.time.slice(0,10):"Unresolved",d.Comparison]},
    "linux-inodes":{action:"Compare fields",title:"Linux file comparison",style:"crashLine inodeLine",
      empty:"No matching regular files. Check the case inputs, exact path or inode, and coverage.",
      labels:["Recorded path","Inode","Bytes","Modified (UTC)"],
      values:(d,r)=>[r.path,d.Inode,d.Size ?? d["Size (bytes)"] ?? "Unknown",d["Modification peers"]?d["Modification comparison"]:"No matching peer"]},
    "download-hashes":{action:"Compare hashes",title:"Download hashes",dated:true,style:"crashLine hashLine",
      labels:["Recorded path","State or source","Bytes","Comparison"],values:downloadHashValues},
    "macos-quarantine":{action:"Compare UUIDs",title:"Quarantine UUIDs",dated:true,style:"crashLine quarantineLine",
      labels:["File or agent","Record","Time (UTC)","Event UUID"],
      values:(d,r)=>[r.path,r.kind==="macOS quarantine"?"Launch Services":
        d["Related quarantine UUID"]?"WhereFroms":"APFS attribute",
        r.time?r.time.slice(0,10):"Undated",d["Related quarantine UUID"] || d["Event identifier"]]},
    "macos-unified":{action:"Compare log entries",title:"Unified Log",dated:true,style:"crashLine unifiedLine",
      labels:["Process","Subsystem","UTC","Boot and tick"],
      values:(d,r)=>[d.Process,d.Subsystem,r.time?.slice(0,10) || "Undated",
        d["Rows at boot and tick"]?tally(d["Rows at boot and tick"],"row"):"Incomplete"]},
    "macos-process-starts":{action:"Compare starts",title:"macOS process starts",style:"crashLine processClockLine",
      labels:["Process · PID","Source field","Start (UTC)","Clock comparison"],
      empty:"No rows for this PID. Check IPS launch and mac.pslist coverage.",
      values:d=>[d.Process || d["Task name"] || "Unnamed",d["Start field"],d["Start UTC"]?.slice(0,10) || "—",d.Comparison]},
    "macos-crashes":{action:"Review crashes",title:"Crash reports",dated:true,style:"crashLine",
      labels:["Process","Observation","Time (UTC)","Exception"],
      values:(d,r)=>[d.Process,d["Clock field"]==="procLaunch"?"Launch":"Crash",
        r.time?r.time.slice(0,10):"Undated",d.Exception||d.Signal||"—"]},
    "launchd-schedules":{action:"Review schedules",noun:"schedule setting",
      empty:"No matching schedules. Check the filter and coverage. Older imports may record trigger presence only.",
      style:"launchdLine",labels:["Job label","Directory","Trigger","Recorded fields"],
      values:d=>[d.Label,d.Directory,d.Trigger==="StartInterval"?"Interval":"Calendar",launchdSetting(d)]},
    "linux-trash":{action:"Review trash",noun:"trash record",empty:"No matching Trash entries. Check the source layout and filter.",
      style:"trashLine",labels:["Original path","Local deletion","Path basis","Trash layout"],
      values:(d,r)=>[r.path,d["Time status"]==="Local time only"?d.DeletionDate:d["Time status"],d["Path basis"],d["Trash layout"]]},
    "linux-cron":{action:"Review schedules",noun:"cron setting",
      empty:"No matching schedules. Check the filter and source coverage.",
      style:"cronLine",labels:["Schedule","Name","Name source","Location"],
      values:(d,r)=>[d.Schedule,d["Spool filename"]??d.User,d["Spool filename"]!=null?"Spool filename":"User field",r.locator]},
    "systemd-timers":{action:"Review timers",noun:"timer setting",empty:"No matching timer settings. Check the unit files and filter.",
      style:"timerLine",labels:["Timer","Directive","Recorded setting","Target unit"],
      values:d=>[d.Timer,d.Directive,d.Setting===""?"List reset":d.Setting,d["Target unit"]||"Unresolved"]},
    "network-interfaces":{action:"Compare interfaces",noun:"interface record",empty:"No matching interfaces. Check NetworkInterfaces.plist coverage and the filter.",
      style:"",labels:["BSD name","MAC address","Address type","Also in case"],
      values:d=>[d["BSD Name"],d["MAC address"],d["Address type"],d["Same address in cases"]]},
    "hosts-file":{action:"Compare mappings",noun:"static mapping",empty:"No matching mappings. Check the hosts files and filter.",
      style:"mappingLine",labels:["Recorded name","Recorded IP","IPs for name","Name in cases"],
      values:d=>[d["Recorded name"],d["Recorded IP"],d["IPs for name in selection"],d["Cases listing name"]]},
    dhcp:{action:"Compare settings",title:"DHCP settings",dated:true,style:"dhcpLine",labels:["Client IPv4","DHCP server","Obtained UTC","Scheduled expiry UTC"],
      values:(d,r)=>[d.DhcpIPAddress,d.DhcpServer,dhcpClock(r.time)||"Undated",dhcpClock(d["Scheduled expiry (UTC)"])||"—"]}
  };
  function change(){
    reset();
    value.value="";
    value.disabled=shared.checked=exact.checked=moduleReview.checked=false;
    $("moduleReviewOnly").hidden=!["windows-modules","windows-processes"].includes(mode.value);
    $("exactFileName").hidden=mode.value!=="memory-file";
    $("captureShared").hidden=mode.value!=="memory-captures";
    value.required=mode.value.endsWith("-owner") || !/^(journal-sequences|audit-sessions|logon-guids|wer|dhcp|memory|directory|network|transfers|artifacts|linux|macos|ext4|apfs|packages|releases|timezones|hostnames)/.test(mode.value);
    const view=inventories[mode.value];
    const inventory=mode.value==="disk-uids" || !!view && !view.dated;
    if(inventory || mode.value==="download-hashes") value.required=["windows-process-clocks","macos-process-starts","linux-inodes","macos-nodes","macos-descriptors","windows-handles"].includes(mode.value);
    const range=mode.value==="memory-ranges";
    $("rangeAxis").hidden=$("rangeAxis").disabled=$("rangeLength").hidden=$("traceBytes").disabled=!range;
    $("traceBytes").value="";
    $("traceBytes").required=range;
    if(range) value.required=true;
    $("traceStart").closest("details").hidden=inventory;
    $("traceRangeHint").textContent=mode.value==="download-hashes"?
      "Bounds include both whole seconds. Only dated download starts qualify. Matching NTFS snapshots stay undated.":
      "Bounds include both whole seconds and exclude undated observations.";
    $("traceStart").disabled=$("traceEnd").disabled=inventory;
    run.textContent=view?.action || (inventory?"Build inventory":"Trace evidence");
    $("traceLabel").textContent=mode.selectedOptions[0].dataset.hint;
    showSpacing();
  }
  mode.onchange=change;
  $("rangeAxis").onchange=$("traceBytes").oninput=reset;
  exact.onchange=()=>{
    reset();
    value.required=exact.checked;
    $("traceLabel").textContent=exact.checked?"Exact name, including digits and spaces":mode.selectedOptions[0].dataset.hint;
  };
  moduleReview.onchange=()=>{
    reset();
    value.disabled=moduleReview.checked;
    if(moduleReview.checked) value.value="";
  };
  shared.onchange=()=>{
    reset();
    value.disabled=shared.checked;
    if(shared.checked) value.value="";
  };
  function showSpacing(){
    $("traceSpacing").textContent=mode.value==="windows-process-clocks"?
      "Compare Security 4688 and Sysmon 1 with pslist, psscan or pstree. Confirm the host and boot for each source.":
      mode.value==="macos-process-starts"?
      "Compare IPS launch and mac.pslist start clocks for one PID across the selected cases. PIDs can recur.":
      mode.value==="linux-coredumps"?
      "Check the selected cases, boot and PID namespace. Numbers can recur.":
      ["memory-file","windows-handles"].includes(mode.value) && value.value.trim()?nameSpacing(value.value):"";
  }
  $("traceStart").oninput=$("traceEnd").oninput=reset;
  value.oninput=()=>{reset();showSpacing();};
  change();
  const letter=i=>'<span class="mergeKey">'+String.fromCharCode(65+i)+'</span>';
  const literal=v=>'<bdi>'+esc(String(v))+'</bdi>';
  const tally=(n,label,plural=label+"s")=>num(n)+" "+(n===1?label:plural);
  function coverage(c,i){
    if(result.mode==="memory-ranges") return "";
    if(result.mode==="windows-dump-process"){
      return '<li>'+letter(i)+literal(c.title)+'<span>'+tally(c.checked,"Windows process row")+' checked · '+
        num(c.direct)+' shown</span>'+c.warnings.map(w=>'<span class="warning">'+esc(w)+'</span>').join("")+'</li>';
    }
    if(result.mode==="windows-stop-codes"){
      return '<li>'+letter(i)+literal(c.title)+'<span>'+tally(c.headers,"dump header")+' · '+
        tally(c.events,"Event 41 record")+' · '+num(c.direct)+' shown</span>'+
        c.warnings.map(w=>'<span class="warning">'+esc(w)+'</span>').join("")+'</li>';
    }
    if(result.mode==="memory-captures"){
      const state=c.coverage==="Indexed" && !c.direct?"Excluded by filter":c.coverage;
      return '<li>'+letter(i)+literal(c.title)+'<span'+(c.coverage!=="Indexed"?' class="warning"':'')+'>'+
        esc(state)+'</span></li>';
    }
    const stages=result.stages.map(s=>'<span class="'+(c.stages[s]?"observed":"missing")+'">'+
      esc(s)+' · '+num(c.stages[s] || 0)+'</span>').join("");
    const countLabel=c.inode_count!=null?(c.direct===1?" inode clock":" inode clocks"):(c.direct===1?" match":" matches");
    const inventory=c.owner_groups!=null;
    return '<section><strong>'+letter(i)+' '+literal(c.title)+'</strong>'+
      (c.shadow?'<p>Shadow copy · '+reviewTime(c.shadow.created)+'<br>'+literal(c.shadow.id)+'</p>':"")+
      (inventory?'<p class="inodeTotals">'+tally(c.owner_groups,"UID group")+' · '+tally(c.owner_inodes,"distinct inode")+'</p>'+
        '<p>'+tally(c.checked_clocks,"eligible clock row")+' checked · '+tally(c.account_rows,"linked listing")+'</p>'+
        (c.without_listing?'<p>'+tally(c.without_listing,"group")+' without a linked listing</p>':'')+
        (c.skipped_clocks || c.unverified_listings?'<p class="warning">Excluded from inventory · '+
          tally(c.skipped_clocks,"unverified clock")+' · '+tally(c.unverified_listings,"unverified listing")+'</p>':''):
        '<p>'+num(c.direct)+countLabel+
        (c.related?' · '+num(c.related)+(c.reparse_prefixes!=null?' by directory prefix':c.symlink_prefixes!=null?' by symlink prefix':' by file reference'):'')+' · '+num(c.undated)+' undated</p>')+
      (c.no_pid?'<p>'+tally(c.no_pid,"IPS report")+' without an indexed PID</p>':"")+
      (c.ips_rows!=null?'<p>'+tally(c.ips_rows,"IPS report")+' · '+tally(c.task_rows,"pslist row")+
        ' · '+tally(c.unresolved_starts,"unresolved start")+'</p>':"")+
      (c.start_events!=null?'<p>'+tally(c.start_events,"creation event")+' · '+tally(c.memory_rows,"memory row")+
        ' · '+tally(c.unresolved_clocks,"unresolved clock")+'</p>':"")+
      (c.incomplete_exports?'<p class="warning">'+tally(c.incomplete_exports,"incomplete or older process export")+
        '. Check coverage before interpreting missing rows.</p>':"")+
      (c.process_pair?'<p'+(c.process_pair==="Paired exports"?"":' class="warning"')+'>'+esc(c.process_pair)+
        (c.process_basis?" · "+esc(c.process_basis):"")+'</p>':"")+
      (c.module_pair?'<p'+(c.module_pair==="Paired exports"?"":' class="warning"')+'>'+esc(c.module_pair)+'</p>':"")+
      (c.legacy_names?'<p class="warning">'+tally(c.legacy_names,"older File handle")+
        ' with unverified name spacing. Excluded from exact searches. Reimport into a new case to verify.</p>':"")+
      (c.unnamed_handles?'<p>'+tally(c.unnamed_handles,"File handle")+' without a recorded name</p>':"")+
      (c.sequence_conflicts?'<p class="warning">'+tally(c.sequence_conflicts,"entry","entries")+' with conflicting readings</p>':"")+
      (c.unassigned_sequences?'<p>'+num(c.unassigned_sequences)+' without usable sequence metadata in time range</p>':"")+
      (c.user_differences!=null?'<p>'+tally(c.user_differences,"user ID difference")+' · '+
        tally(c.group_differences,"group ID difference")+' · '+tally(c.incomplete_tasks,"incomplete row")+'</p>':"")+
      (c.audit_starts!=null?'<p>Successful reports · '+tally(c.audit_starts,"start")+' · '+tally(c.audit_ends,"end")+'</p>'+
        '<p>'+tally(c.audit_failed,"failure")+' · '+num(c.audit_unassigned)+' without usable session ID</p>':"")+
      (c.audit_conflicts?'<p class="warning">'+tally(c.audit_conflicts,"operation conflict")+' · excluded from successful starts and ends</p>':"")+
      (c.guid_absent?'<p>'+num(c.guid_absent)+' with missing or zero GUID in time range</p>':"")+
      (c.guid_legacy?'<p class="warning">'+num(c.guid_legacy)+' without verified GUID fields. Reimport into a new case to compare.</p>':"")+
      (c.entries!=null?'<p>'+tally(c.entries,"APFS name")+' · '+tally(c.events,"event")+
        (c.unresolved?' · '+num(c.unresolved)+' outside comparison':"")+'</p>':"")+
      (c.file_handles!=null?'<p>'+tally(c.file_handles,"File handle")+' · '+tally(c.mft_names,"allocated MFT path")+'</p>':"")+
      (c.reparse_names || c.reparse_prefixes?'<p>'+tally(c.reparse_names,"exact reparse name")+' · '+
        tally(c.reparse_prefixes,"reparse directory prefix","reparse directory prefixes")+'</p>':"")+
      (c.missing_mft_paths?'<p class="warning">No MFT path index. Reimport into a new case to compare.</p>':"")+
      (c.outside_paths?'<p class="warning">'+tally(c.outside_paths,"handle")+' outside path comparison</p>':"")+
      (c.symlink_prefixes?'<p>'+tally(c.symlink_prefixes,"APFS symlink prefix","APFS symlink prefixes")+'</p>':"")+
      (c.clock_candidates?'<p>'+tally(c.clock_candidates,"row")+' with Sysmon or packet candidates</p>':"")+
      (c.clock_unresolved?'<p class="warning">'+tally(c.clock_unresolved,"row")+' without a comparable clock</p>':"")+
      (c.clock_excluded?'<p class="warning">'+tally(c.clock_excluded,"row")+' outside packet clock comparison</p>':"")+
      (c.endpoint_matches?'<p>'+tally(c.endpoint_matches,"row")+' with matching endpoints</p>':"")+
      (c.namespace_conflicts?'<p class="warning">'+tally(c.namespace_conflicts,"row")+' with competing NetNS values</p>':"")+
      (c.endpoint_excluded?'<p class="warning">'+tally(c.endpoint_excluded,"row")+' outside endpoint comparison</p>':"")+
      (c.modified_unresolved?'<p>'+tally(c.modified_unresolved,"unresolved modification time")+'</p>':"")+
      (c.disk_names!=null?'<p>'+tally(c.disk_names,c.excluded_labels!=null?"APFS name":"ext4 name")+' · '+tally(c.descriptors,"descriptor")+'</p>':"")+
      (c.excluded_labels?'<p class="warning">'+tally(c.excluded_labels,"descriptor label")+' outside path comparison</p>':"")+
      (c.download_rows!=null?'<p>Before filters · '+num(c.download_hashes)+' of '+num(c.download_rows)+
        ' downloads with a usable hash · '+num(c.snapshot_hashes)+' hashed NTFS rows</p>':"")+
      (c.uid_roles?'<ul class="uidRoles">'+Object.entries(c.uid_roles).map(([role,n])=>
        '<li>'+esc(role)+' <strong>'+num(n)+'</strong></li>').join("")+'</ul>'+
        (c.listed_names>1?'<p class="warning">'+num(c.listed_names)+' listed names for this UID. Check each source.</p>':""):"")+
      (c.inode_count!=null?'<p class="inodeTotals">'+num(c.inode_count)+(c.inode_count===1?" inode":" inodes")+" · "+
        num(c.path_count)+(c.path_count===1?" path":" paths")+' within matches</p>':"")+
      (stages?'<div class="traceStages">'+stages+'</div>':"")+
      (c.warnings || c.ambiguous?'<p class="warning">'+[
        c.warnings && num(c.warnings)+(c.warnings===1?' import issue':' import issues'),
        c.ambiguous && num(c.ambiguous)+(c.ambiguous===1?' unusable metadata row':' unusable metadata rows')
      ].filter(Boolean).join(" · ")+'. Check Evidence coverage.</p>':"")+
      '<details><summary>Hosts and inputs</summary><p>Hosts in matches · '+
      (Object.keys(c.hosts).map(literal).join(", ") || "Unrecorded")+'</p><p>'+
      Object.entries(c.inputs).map(([k,n])=>literal(k)+" × "+num(n)).join(" · ")+'</p></details></section>';
  }
  function flowTimes(f){
    if(f.first===null) return '<p class="flowUnknown">Undated · isolated packet</p>';
    const clock=(label,t)=>'<span>'+label+'</span><time>'+reviewTime(t)+'</time>';
    return f.packets===1?clock("Observed UTC",f.first):clock("First UTC",f.first)+clock("Last UTC",f.last);
  }
  function inventoryPage(slice){
    let previous=null;
    return slice.map(({owner:r,listings})=>{
      const d=r.details, volume=r.case_index+"/"+d["Disk source ID"];
      const first=volume!==previous;
      previous=volume;
      const names=[...new Set(listings.map(row=>row.path))];
      const title='<div class="volumeHeading">'+letter(r.case_index)+'<strong>'+literal(result.cases[r.case_index].title)+
        '</strong><span>'+literal(r.source)+'</span></div>';
      const labels='<div class="ownerLine ownerHead" aria-hidden="true"><span>Owner UID</span>'+
        '<span>Inodes</span><span>Clock rows</span><span>Local short names</span><span>Example path</span></div>';
      const nameList=names.length?names.slice(0,3).map(literal).join(", ")+
        (names.length>3?" +"+num(names.length-3):""):'<span class="missingName">No linked listing</span>';
      const warning=names.length>1?'<span class="ownerWarning">'+num(names.length)+' names · check reuse</span>':"";
      return (first?title+labels:"")+'<details class="ownerGroup"><summary class="ownerLine">'+
        '<strong><span>UID </span>'+literal(d["Compared UID"])+'</strong>'+
        '<span>'+num(d["Distinct inodes"])+'<span>'+(d["Distinct inodes"]===1?' inode':' inodes')+'</span></span>'+
        '<span>'+num(d["Inode clocks"])+'<span>'+(d["Inode clocks"]===1?' clock':' clocks')+'</span></span>'+
        '<span class="ownerNames"><span>Short names · </span>'+nameList+warning+'</span>'+
        '<span class="ownerPath"><span>Example · </span>'+literal(r.path)+'</span></summary>'+
        '<div class="ownerEvidence"></div></details>';
    }).join("");
  }
  function inventorySources({owner,listings},target){
    const rows=[owner,...listings];
    target.innerHTML=rows.map((r,i)=>{
      const d=r.details;
      const label=i?'Account · '+literal(r.path)+'<span>UID '+literal(d["Recorded UID"])+' · GID '+
        literal(d["Recorded GID"])+'</span>':'Example inode '+literal(d.Inode)+'<span>'+literal(d["Example action"])+'</span>';
      return '<details class="reviewSource"><summary><span>'+label+'</span>'+
        '<span>'+literal(i?r.source:r.locator)+'</span></summary></details>';
    }).join("");
    target.querySelectorAll("details").forEach((el,i)=>{
      el.ontoggle=()=>{
        if(!el.open || el.querySelector("dl")) return;
        const r=rows[i], event={[i?"Case record":"Example case record"]:r.id,...r.matches,...r.details};
        const fragment=document.createElement("template");
        fragment.innerHTML=reviewSource({...r,observed:r.path,event});
        el.append(fragment.content.querySelector("dl"));
      };
    });
  }
  function inventoryTable(records){
    if(!records.length) return "";
    const view=inventories[result.mode], labels=view.labels;
    const style="interfaceLine "+view.style;
    const head='<div class="'+style+' interfaceHead" aria-hidden="true"><span>Case · record</span>'+
      labels.map(label=>'<span>'+label+'</span>').join("")+'</div>';
    return head+records.map(r=>{
      const d=r.details;
      const values=view.values(d,r);
      const notes=[];
      const crash=result.mode==="macos-crashes", wer=result.mode==="wer", core=result.mode==="linux-coredumps";
      if(core){
        notes[0]=[d.COREDUMP_PID && "PID "+d.COREDUMP_PID,d.COREDUMP_TRUNCATED==="1" && "Truncated dump"].filter(Boolean).join(" · ");
        notes[1]=[d.COREDUMP_SIGNAL && "Signal "+d.COREDUMP_SIGNAL,d.COREDUMP_CODE && "Code "+d.COREDUMP_CODE].filter(Boolean).join(" · ");
        notes[2]=r.time?r.time.slice(11,-1):d["Time status"];
        notes[3]=d["Crash UTC"]?d["Crash UTC"].slice(11,-1):d["Crash clock"];
      }
      if(wer){
        const same=d["Rows with same SHA-256"], variants=d["Distinct hashes for report ID"];
        if(same>1) notes[0]=same+" rows · same hash";
        if(variants>1) notes[1]="Same ID · "+variants+" hashes";
        if(d["Exception Code"]) notes[3]="Code "+d["Exception Code"];
      }
      const unified=result.mode==="macos-unified";
      if(unified){
        notes[0]=[d.PID!=null?"PID "+d.PID:"",d["Message type"] || d["Event type"]].filter(Boolean).join(" · ");
        notes[1]=d.Category;
        notes[2]=r.time?r.time.slice(11,-1):d["Time status"]==="Invalid"?"Check timestamp":"No known offset";
        notes[3]=d["Rows at boot and tick"]?tally(d["Distinct citations"],"citation")+" · "+
          tally(d["Distinct UTC readings"],"UTC reading"):"Check source";
      }
      const sequences=result.mode==="journal-sequences";
      if(sequences){
        notes[0]=d["System unit"];
        notes[1]=r.kind==="Linux native journal"?"Native":"Export";
        notes[2]=r.time?r.time.slice(11,26):d["Time status"];
        notes[3]=d["Conflicting fields"] || (d["Distinct citations"]?
          tally(d["Entries at address"],"entry","entries")+" · "+tally(d["Distinct citations"],"citation"):d["Sequence status"]);
      }
      const tasks=result.mode==="linux-task-ids";
      if(tasks){
        notes[0]="PID "+d.PID+" · TID "+d.TID;
        notes[1]=r.time?r.time.slice(11,-1):d["Creation time status"] || "No clock";
        notes[2]=d["User ID comparison"];
        notes[3]=d["Group ID comparison"];
      }
      const pam=result.mode==="linux-pam";
      if(pam){
        notes[0]=d.UID && "UID "+d.UID;
        notes[1]=(d["PAM service"] || d.Program)+" · "+r.action.slice(12);
        notes[2]=r.time?r.time.slice(11,-1):d["Time status"];
        notes[3]=d["PAM by UID"] && "UID "+d["PAM by UID"];
      }
      const audit=result.mode==="audit-sessions";
      if(audit){
        notes[0]=d.User || (d["Account ID"]?"Account ID "+d["Account ID"]:"Account unavailable");
        notes[1]=d["Login UID"] && "Login UID "+d["Login UID"];
        notes[2]=r.time?r.time.slice(11,23):d["Time status"];
        notes[3]=d["Operation warning"] || d["Record type"]+" · Serial "+d["Audit serial"];
      }
      const guids=result.mode==="logon-guids";
      if(guids){
        notes[0]=d.TargetUserName || "Target unavailable";
        notes[1]=d["Ticket status"] || (d["Event ID"]==="4624"?"Succeeded":"Explicit credentials");
        notes[2]=r.time?r.time.slice(11,-1):d.creation_status;
        notes[3]=tally(d["Rows with this GUID"],"row")+" · "+tally(d["Distinct computer labels"],"computer label");
      }
      const nodes=result.mode==="macos-nodes";
      if(nodes){
        const conflicts=d["Same ID with conflicting type (rows)"];
        notes[0]=d.Layout?d["Recorded flags"]:d["Entry type"] || "Directory reference";
        notes[1]=d.Layout?"Undated":r.time?"Added "+r.time.slice(0,10):"Clock unresolved";
        notes[2]=d.Layout?"Event ID "+d["FSEvent ID"]:d.Inode?"Inode":"Reference";
        if(conflicts) notes[3]=tally(conflicts,"type conflict");
        else if(d["Rows compared"]) notes[3]="Agree · "+d["ID and path agree (rows)"]+" of "+d["Rows compared"];
      }
      const handles=result.mode==="windows-handles";
      if(handles){
        notes[0]=d.Spacing || d["Name spacing"];
        notes[1]=d.Process || "Snapshot";
        notes[2]=r.kind==="MFT"?"Parent "+d["Parent reference"]:
          d["Prefix removed"]==="None"?"No prefix":d["Prefix removed"] || d.Exclusion;
        if(d["Reparse status"]) notes[1]=d["Reparse status"]==="Stored"?d["Reparse tag"]:d["Reparse status"];
        const counts=[];
        if(d["Exact reparse rows"]) counts.push(tally(d["Exact reparse rows"],"exact reparse name"));
        if(d["Reparse prefix rows"]) counts.push(tally(d["Reparse prefix rows"],"reparse prefix","reparse prefixes"));
        if(d["Distinct handle paths below prefix"]) counts.push(tally(d["Distinct handle paths below prefix"],"handle path below","handle paths below"));
        if(counts.length) notes[3]=counts.join(" · ");
        else if(d["MFT rows"]!=null) notes[3]=tally(d["File handle rows"],"handle")+" · "+tally(d["MFT rows"],"MFT row");
      }
      const descriptors=result.mode==="macos-descriptors";
      if(descriptors){
        const count=d["Labels for PID and FD in this CSV"];
        notes[0]=[d.Spacing,count>1 && count+" labels for this PID and FD in one CSV"].filter(Boolean).join(" · ");
        notes[1]=d.PID!=null?"lsof · FD "+d.FD:d.Inode?"Inode "+d.Inode:"Reference "+d["Referenced file ID"];
        notes[2]=r.time?r.time.slice(11,-1):d["Time status"];
        const links=[];
        if(d["Exact symlink rows"]) links.push(tally(d["Exact symlink rows"],"exact symlink name"));
        if(d["Symlink prefix rows"]) links.push(tally(d["Symlink prefix rows"],"symlink prefix","symlink prefixes"));
        if(d["Distinct descriptor paths below prefix"]) links.push(tally(d["Distinct descriptor paths below prefix"],"path below","paths below"));
        if(links.length) notes[3]=links.join(" · ");
        else if(d["Descriptor rows"]!=null) notes[3]=tally(d["Descriptor rows"],"descriptor")+" · "+tally(d["APFS rows"],"APFS row");
      }
      const inodes=result.mode==="linux-inodes";
      if(inodes){
        const disk=r.kind==="Linux ext4 metadata";
        notes[0]=disk?"ext4 · "+tally(Number(d.Links),"link"):"lsof · PID "+d.PID+" · FD "+d.FD;
        notes[1]=disk?"Generation "+d["Inode generation"]:d.Device?"Device "+d.Device:"Device unknown";
        const devices=d["Devices for inode in selected export rows"];
        if(devices>1) notes[1]+=" · Inode on "+devices+" devices";
        notes[2]=d.Comparison;
        notes[3]=d["Modified UTC"]?.replace("T"," ").replace(/Z$/,"") || d["Modification issue"];
        if(d["Modification comparison"]==="Mixed readings" && d["Different UTC (rows)"])
          values[3]+=" · "+tally(d["Different UTC (rows)"],"difference");
      }
      const hashes=result.mode==="download-hashes";
      if(hashes){
        const disk=r.kind==="MFT", hash=d["File SHA-256"] || d["Browser SHA-256"];
        notes[0]="SHA-256 "+hash.slice(0,12)+"…"+hash.slice(-6);
        notes[1]=disk?"Undated":d["Start time (UTC)"]?.slice(0,10) || "Undated";
        const relation=d["Received versus total"];
        notes[2]=disk?"Stream":relation==="Below" || relation==="Above"?relation+" total · "+d["Total bytes"]:"Received";
        notes[3]=disk?(d["Rows with size conflicts"]?tally(d["Rows with size conflicts"],"size conflict"):""):
          d["Download time status"] || (d["NTFS stream bytes"]!=null?"NTFS · "+d["NTFS stream bytes"]+" bytes":"");
      }
      const quarantine=result.mode==="macos-quarantine";
      if(quarantine) notes[1]=d["Quarantine rowid"]?
        ["Row "+d["Quarantine rowid"],d["History view"] || d["Database view"],d["History comparison"]].filter(Boolean).join(" · "):
        "Inode "+d.Inode;
      if(crash || wer) notes[2]=r.time?r.time.slice(11,-1):d["Time basis"];
      if(quarantine) notes[2]=r.time?r.time.slice(11,d.Precision==="seconds"?19:-1):d["Time status"];
      if(quarantine && d["Related quarantine UUID"]){
        notes[0]=[d["Item 1 host"],d["Item 2 host"]].filter(Boolean).join(" · ");
        notes[3]="From quarantine R"+d["Quarantine record ID"];
      }
      if(crash){
        if(d.PID) notes[0]="PID "+d.PID;
        notes[1]=d["Clock review"] || d["Clock field"];
        if(d.Exception) notes[3]=d.Signal;
      }
      if(result.mode==="launchd-schedules"){
        if(typeof d.Disabled==="boolean") notes[0]="Disabled = "+d.Disabled;
        if(d["Array index"]!=null) notes[2]="Array index "+d["Array index"];
      }
      if(result.mode==="systemd-timers"){
        notes[1]="Line "+d.Line;
        if(d["Reset at"]) notes[2]="Cleared at "+d["Reset at"].split(" · ")[0];
        const basis=d["Target basis"]==="Filename default"?"Default":d["Target locator"]?.split(" · ")[0];
        notes[3]=[basis,d["Service record"]?"Service lead R"+d["Service record"]:""].filter(Boolean).join(" · ");
      }
      const macStarts=result.mode==="macos-process-starts";
      if(macStarts){
        notes[0]="PID "+d.PID;
        notes[1]=d["Start fraction digits"]!=null?tally(d["Start fraction digits"],"fraction digit"):"Check source";
        notes[2]=macStartTime(d);
        notes[3]=d["Label comparison"] && d["Label comparison"]+" · "+tally(d["Other rows at PID"],"peer");
      }
      const reparse=result.mode==="ntfs-links";
      const symbolic=reparse || ["ext4-links","disk-links"].includes(result.mode);
      if(reparse){
        notes[0]=r.reference.replace(/^ntfs:/,"FILE ")+" · "+(r.path_status || "Name only");
        notes[1]=d["Target display"] || d["Reparse status"];
        notes[2]=d["Print display"];
        notes[3]=d["Target form"]==="Mount point"?d["Reparse tag"]:d["Target form"];
        if(d["Matching link rows"]>1) notes[1]+=" · "+tally(d["Matching link rows"],"row")+" with same bytes";
      }else if(symbolic){
        const apfs=r.kind==="macOS APFS metadata";
        notes[0]=(apfs?"APFS":"ext4")+" · Inode "+d.Inode;
        notes[1]=d["Target display"] || d["Link status"];
        notes[2]=apfs?(d["Target container byte"] && "Container byte "+d["Target container byte"]):
          d["Target volume byte"] && "Volume byte "+d["Target volume byte"];
        notes[3]=d["Target length (bytes)"]?tally(d["Target length (bytes)"],"byte"):"Check source";
        if(d["Matching link rows"]>1) notes[3]+=" · "+tally(d["Matching link rows"],"row")+" with same bytes";
      }
      const clocks=result.mode==="windows-process-clocks";
      if(clocks){
        notes[0]="PID "+d.PID;
        notes[1]=d["Clock field"]+" · "+(d.Computer || r.locator);
        notes[2]=d["Comparison UTC"]?.slice(11,-1) || d["Clock issue"];
        notes[3]=d["Compared rows"]?tally(d["Compared rows"],"comparison"):"Check coverage";
      }
      const processes=result.mode==="windows-processes";
      if(processes){
        notes[0]=d["CSV method"]+" · "+r.locator;
        notes[1]=d.PPID!=null?"PPID "+d.PPID:"No PPID";
        notes[2]=r.time?r.time.slice(11,-1):d["Creation time status"] || "No clock";
        notes[3]=d["Differing fields"] || d["Lifetime warning"] ||
          (d["List rows at PID"]!=null?"List "+d["List rows at PID"]+" · Scan "+d["Scan rows at PID"]:"Check coverage");
        if(d["Exited (UTC)"]) notes[3]+=" · Exit recorded";
      }
      const modules=result.mode==="windows-modules";
      if(modules){
        notes[0]=r.locator;
        notes[1]=d["CSV method"];
        notes[2]=d["Module size"]?"Size "+d["Module size"]:"Size unavailable";
        notes[3]=d["List rows at base"]!=null?"List "+d["List rows at base"]+" · Scan "+d["Scan rows at base"]:"Check source coverage";
      }
      const starts=result.mode==="windows-dump-process";
      if(starts){
        notes[0]=d.Process || "MiscInfoStream";
        notes[1]=r.id?r.locator:"Byte "+d["PID offset"];
        notes[2]=r.utc?r.utc.slice(11):d["Creation time status"];
        notes[3]=d["Comparison caution"] || (r.comparison==="Mixed readings"?"Review each citation":
          d[r.comparison]?.split(", ").slice(0,3).join(", "));
      }
      const stopCode=result.mode==="windows-stop-codes";
      if(stopCode){
        notes[0]=r.id?r.computer || "Unknown computer":"Type "+d["Dump type"];
        notes[1]=r.recorded;
        notes[2]=r.utc?r.utc.slice(11):d["Clock status"] || "Undated";
        notes[3]=r.citation_copies>1?tally(r.citation_copies,"copy","copies")+" of citation":"";
      }
      if(result.mode==="linux-trash"){
        notes[3]=d["Item inode"]?d["Item review"]+" · inode "+d["Item inode"]:d["Item review"];
        if(d["Path occurrences"]>1) notes[0]="First Path used";
        if(d["DeletionDate occurrences"]>1) notes[1]="First DeletionDate used";
      }
      const cells=values.map((v,i)=>'<span'+(tasks && i>=2 && notes[i]!=="Same" ||
        inodes && i===2 && d["Rows compared"] && d.Comparison!=="Size agrees"?' class="checkPair"':'')+
        '><span>'+labels[i]+' </span><bdi>'+esc(String(v??"—"))+
        (notes[i]?'<small>'+esc(notes[i])+'</small>':"")+
        (core && i===3 && d["Clock review"]?'<small class="coreOrder">Crash after reception</small>':"")+'</bdi></span>').join("");
      const warning=result.mode==="dhcp" && d.Review?'<small>'+literal(d.Review)+'</small>':"";
      const review=symbolic?(d[reparse?"Reparse status":"Link status"]==="Stored"?"":" needsReview"):
        clocks?(d["Clock issue"]?" needsReview":"")+
        (d.Comparison==="Mixed readings" || d.Comparison==="Unresolved" || !d["Compared rows"]?" byteWarning":""):
        macStarts?(d["Start UTC"]?"":" needsReview")+
        (d.Comparison==="Same UTC" && d["Label comparison"]==="Same label"?"":" byteWarning"):
        processes?(d.Comparison==="Indexed fields agree"?"":" byteWarning"):
        modules?(d.Comparison==="Fields agree"?"":" byteWarning"):
        unified?(r.time?"":" needsReview")+(d["Distinct UTC readings"]>1?" byteWarning":""):
        sequences?(r.time?"":" needsReview")+
        (d["Conflicting fields"] || d.Comparison==="Unassigned" || d.Comparison==="Incomplete readings"?" byteWarning":""):
        pam?(r.time?"":" needsReview")+(["Unresolved","Not indexed"].includes(d["PAM by status"])?" byteWarning":""):
        audit?(r.time?"":" needsReview")+
        (d["Operation warning"] || d["Audit result"]==="failed"?" byteWarning":""):
        guids?(r.time?"":" needsReview")+
        (d["Ticket status"] && d["Ticket status"]!=="Zero status"?" ticketWarning":""):
        handles && (d["Reparse status"] || d["Exact reparse rows"] || d["Reparse prefix rows"])?" byteWarning":
        descriptors && (d["Link basis"] || d["Exact symlink rows"] || d["Symlink prefix rows"])?" byteWarning":
        (handles || descriptors) && d.Comparison!=="Path only"?" byteWarning":
        nodes && (d["Same ID with conflicting type (rows)"] || d.Comparison!=="ID and path agree")?" byteWarning":
        inodes && (d["Devices for inode in selected export rows"]>1 ||
        d["Modification peers"] && d["Modification comparison"]!=="Same UTC")?" byteWarning":
        hashes && (["Above","Below"].includes(d["Received versus total"]) || d["Download time status"] || d["Size comparison"]==="Received size differs" ||
        d["Size comparison"]==="Conflicting NTFS sizes" || r.kind==="MFT" && d["Rows with size conflicts"])?" byteWarning":
        core?(!r.time?" needsReview":"")+(!d["Crash UTC"] || d["Clock review"]?" coreReview":""):
        (crash || wer?d["Clock review"] || !r.time:result.mode==="launchd-schedules" && d.Review)?" needsReview":"";
      const extra=processes || modules || unified || crash || wer || quarantine || guids || tasks || pam || audit || handles || sequences?{"Time (UTC)":r.time || "Undated"}:{};
      if(macStarts) Object.assign(extra,{"Observation":r.action,"Record UTC":r.time || "Undated"});
      if(starts) Object.assign(extra,{"Source ID":r.source_id,"PID":r.pid,"Creation UTC":r.utc || "Unresolved",
        "Comparison":r.comparison});
      if(stopCode){
        Object.assign(extra,{"Source ID":r.source_id,"Recorded decimal":r.recorded,"Code status":r.status,
          "Computer":r.computer,"Same code in":stopCodePeers(r),"Citation copies":r.citation_copies});
      }
      if(reparse) Object.assign(extra,{"Recorded name":r.path,"Path status":r.path_status});
      if(inodes || nodes || descriptors){
        extra["Recorded path"]=r.path;
        extra["Record type"]=r.action;
        extra["Time (UTC)"]=r.time || "Undated";
      }
      if(hashes){
        extra["Recorded path"]=r.historical_path || r.path;
        if(r.reference) extra["NTFS reference"]=r.reference;
      }
      if(core){
        extra["Reception UTC"]=r.time || "Undated";
        for(const key of ["Crash UTC","Crash clock","Clock review","COREDUMP_TIMESTAMP","Boot ID"])
          if(d[key]) extra[key]=d[key];
      }
      if(wer){
        if(result.value) extra["Matched fields"]=Object.keys(r.matches).join(", ");
        for(const key of ["ReportIdentifier","Same SHA-256 example","Same ID, different hash example"])
          if(d[key]) extra[key]=d[key];
      }
      const open=(result.mode==="linux-trash" || descriptors || inodes || handles || symbolic || clocks || macStarts || processes || modules || unified || quarantine || tasks || pam || starts) && r.id?'<button type="button" class="openStopEvent">Open record in case '+
        String.fromCharCode(65+r.case_index)+'</button>':stopCode && r.id?'<button type="button" class="openStopEvent">Open Event 41 in case '+
        String.fromCharCode(65+r.case_index)+'</button>':"";
      const eventClocks=processes && d.PID>0?
        '<button type="button" class="clockCompare">Compare event clocks for PID '+esc(d.PID)+'</button>':"";
      const trash=result.mode==="linux-trash" && d["Item record"]?["Item","Info"].map(key=>
        '<button type="button" class="peerSource" data-entry="'+key+'">Open '+key.toLowerCase()+
        ' inode · '+String.fromCharCode(65+r.case_index)+' R'+esc(d[key+" record"])+'</button>').join(""):"";
      const refs=handles?handleCitations(d):descriptors?descriptorCitations(d):inodes?modificationCitations(d):[];
      const citations=refs.map(([label,ref])=>
        '<button type="button" class="peerSource" data-ref="'+esc(ref)+'">Open '+
          (inodes?esc(ref)+" — "+label:label+" "+esc(ref))+'</button>').join("");
      const compare=symbolic && d["Target SHA-256"] && result.value.toLowerCase()!==d["Target SHA-256"]?
        '<button type="button" class="hashCompare">Filter by target SHA-256</button>':
        crash && Number.isInteger(d.PID)?
        '<button type="button" class="uuidCompare">Compare starts for PID '+esc(d.PID)+'</button>':
        processes && (!result.value || result.value===":review")?
        '<button type="button" class="uuidCompare">Review PID '+esc(d.PID)+'</button>':
        modules && d["Module base"] && !result.value.startsWith("base:")?
        '<button type="button" class="uuidCompare">Review this image base</button>':
        unified && unifiedSearch(d,result.value)?
        '<button type="button" class="uuidCompare">'+(result.value.includes("@")?"Review this boot":"Compare this boot and tick")+'</button>':
        starts && !result.value?'<button type="button" class="uuidCompare">Filter to PID '+esc(r.pid)+'</button>':
        stopCode && r.code!=null && !result.value?
        '<button type="button" class="uuidCompare">Filter to '+esc(r.hex_code)+'</button>':
        sequences && sequenceSearch(d,result.value)?
        '<button type="button" class="uuidCompare">'+(result.value.includes(":")?"Show this sequence ID":"Compare this ID and number")+'</button>':
        tasks && validUnixUid(d.EUID) && !/^EUID /i.test(result.value)?
        '<button type="button" class="uuidCompare">Filter to EUID '+esc(d.EUID)+'</button>':
        pam && validUnixUid(d["PAM by UID"]) && !result.value?
        '<button type="button" class="uuidCompare">Filter to this “by” UID</button>':
        audit && validUnixUid(d["Audit session"]) && !result.value?
        '<button type="button" class="uuidCompare">Review this session ID</button>':
        guids && !result.value?
        '<button type="button" class="uuidCompare">Compare only this GUID</button>':
        handles && handleSearch(r,result.value)?
        '<button type="button" class="inodeCompare">'+(result.value.startsWith("\\")?"Review this PID":"Compare this path")+'</button>':
        descriptors && descriptorSearch(r,result.value)?
        '<button type="button" class="inodeCompare">'+(result.value.startsWith("/")?"Review this PID":"Compare this path")+'</button>':
        nodes && nodeSearch(r,result.value)?
        '<button type="button" class="inodeCompare">'+(result.value.startsWith("/")?"Compare this ID":"Compare this path")+'</button>':
        inodes && inodeSearch(r,result.value)?
        '<button type="button" class="inodeCompare">'+(result.value.startsWith("/")?"Compare this inode":"Compare this path")+'</button>':
        hashes && !result.value?
        '<button type="button" class="hashCompare">Compare only this SHA-256</button>':
        quarantine && !result.value?
        '<button type="button" class="uuidCompare">Compare this event UUID</button>':
        wer && d.ReportIdentifier && !r.matches.ReportIdentifier?
        '<button type="button" class="werCompare">Compare this report ID</button>':
        core && d["Boot ID"] && !r.matches["Boot ID"]?
        '<button type="button" class="bootCompare">Compare this boot ID</button>':"";
      return '<details class="reviewSource interfaceRow"><summary class="'+style+review+'">'+
        '<span>'+letter(r.case_index)+((stopCode || starts) && !r.id?' S'+r.source_id:' R'+r.id)+'</span>'+cells+warning+
        '</summary>'+open+trash+citations+compare+eventClocks+reviewFields({...r,event:{"Case record":r.id,...extra,...d}})+'</details>';
    }).join("");
  }
  function endpointReview(r,packet){
    const d=r.details, verdict=d["Endpoint comparison"], clocks=d["Packet clock review"];
    if(!verdict && !clocks) return "";
    const peer=packet?"socket":"packet", total=packet?d["Socket rows"]:d["Packet rows"];
    const summary=verdict?[verdict]:[];
    if(verdict==="Multiple socket rows") summary[0]=tally(total,"matching socket row");
    else if(total) summary.push(tally(total,peer));
    if(d["Capture flows"]) summary.push(tally(d["Capture flows"],"flow"));
    const namespaces=namespaceExamples(d,packet);
    const examples=endpointExamples(d).filter(e=>!namespaces.some(n=>n.ref===e.ref)).map(({role,ref,count})=>
      '<div><span>Local matches '+role+(count>1?" · "+num(count):"")+'</span>'+
      '<button type="button" class="endpointPeer" data-ref="'+esc(ref)+'">Open '+peer+' '+esc(ref)+'</button></div>').join("");
    let notice="";
    if(d["Namespace review"]){
      const missing=d["Unresolved NetNS rows"], groups=d["NetNS groups with differences"];
      const role=d["NetNS local matches"], local=d["Local matches packet "+role+" (rows)"];
      const context=packet && groups?["Local matches "+role+(local!==total?" ("+tally(local,"row")+")":""),
        num(d["NetNS values in example group"])+" values in one export",groups>1?tally(groups,"group")+" affected":""]:[];
      if(missing) context.push(tally(missing,"row")+" without a verified NetNS");
      notice='<div class="clockTitle"><strong>'+esc(d["Namespace review"])+'</strong></div>'+
        (context.length?'<p class="clockBasis">'+esc(context.filter(Boolean).join(" · "))+'</p>':"")+
        namespaces.map(({ref,value})=>'<div class="packetDelta"><span>'+(packet?"NetNS ":"Other NetNS ")+
          '<bdi>'+esc(value)+'</bdi></span><button type="button" class="namespacePeer" data-ref="'+
          esc(ref)+'" data-ns="'+esc(value)+'">Open socket '+esc(ref)+'</button></div>').join("");
    }
    const label=packet?"Sysmon":"Packet", candidates=d[label+" candidates"];
    let readings="";
    if(clocks){
      const title=candidates?tally(candidates,packet?"Sysmon event":"packet")+
        (d["Packet flows"]?" · "+tally(d["Packet flows"],"flow"):""):clocks;
      if(verdict) readings='<div class="clockTitle"><strong>'+esc(title)+'</strong></div>';
      else summary.push(title);
      if(candidates){
        const missing=d[label+" clocks unresolved"];
        readings+='<p class="clockBasis">'+esc(clocks)+(missing?" · "+num(missing)+" unresolved":"")+'</p>';
        readings+=packetClockExamples(d,packet).map(({role,ref,delta,count})=>
          '<div class="packetDelta"><span>'+(role?role+' <bdi>'+esc(delta)+'</bdi>':"Example")+
          (count>1?" · "+tally(count,"row"):"")+'</span>'+
          '<button type="button" class="clockPeer" data-ref="'+esc(ref)+'">Open '+(packet?"Sysmon":"packet")+
          ' '+esc(ref)+'</button></div>').join("");
      }
    }
    const warning=d["Namespace review"] || verdict && verdict!=="Endpoint match" || clocks && (!candidates || clocks==="Clock unresolved");
    return '<section class="endpointReview'+(warning?" checkEndpoints":"")+'">'+
      '<div><strong>'+esc(summary.join(" · "))+'</strong>'+
      '<button type="button" class="endpointRecord">Open record '+String.fromCharCode(65+r.case_index)+' · R'+esc(r.id)+'</button></div>'+
      examples+notice+readings+'</section>';
  }
  function item(r){
    const d=r.details, fields=Object.keys(r.matches).map(k=>esc(k)).join(" · ");
    const task=["Linux memory task observed","macOS memory process observed"].includes(r.action);
    const process=r.action==="Memory process observed";
    const packet=r.kind==="Packet capture";
    const clocks=d["Packet clock review"], sysmon=clocks && !packet;
    const address=(ip,port)=>(clocks || packet && d["Endpoint comparison"]) && port!=null && typeof ip==="string"?
      (ip.includes(":")?"["+ip+"]":ip)+":"+port:ip;
    const endpoints=d.SourceIp && d.DestinationIp?
      address(d.SourceIp,d.SourcePort)+" → "+address(d.DestinationIp,d.DestinationPort):null;
    const showPair=(clocks || packet && d["Endpoint comparison"]) && endpoints;
    const release=versionKind(r.kind);
    const info=sysmon?["Sysmon 3",d.Protocol,d.ProcessId && "PID "+d.ProcessId,d.Image]:
      r.action==="Kernel banner observed"?
      [d["XNU build"],d["Build target"],"File offset "+d["File offset"],d["Banner bytes"]+" bytes",
       d.Segment && "Segment "+d.Segment,d["Recorded address"] && d["Address role"]+" "+d["Recorded address"]]:
      r.action==="Kernel module observed"?
      [d.Platform,d["CSV method"],d.Offset && "Offset "+d.Offset,d["Module base"] && "Base "+d["Module base"],
       d["Code size"] && "Code size "+d["Code size"],d["Module size"] && "Size "+d["Module size"],
       d["Size (bytes)"] && d["Size (bytes)"]+" bytes"]:
      r.action==="Memory descriptor observed"?
      [d.Platform,"FD "+d.FD,"PID "+d.PID,d.TID && "TID "+d.TID,d["Task name"],d["Inode type"],
       d.Device && "Device "+d.Device,d.Inode && "Inode "+d.Inode,"Open time unknown"]:
      r.action==="Memory handle observed" && d["Object type"]==="File"?
      ["Windows",d.Process,"PID "+d.PID,d.Handle && "Handle "+d.Handle,"Open time unknown"]:
      r.action==="Memory network endpoint"?
      [d.Platform,d["CSV method"],d["Task name"] || d.Owner,d.PID && "PID "+d.PID,d.TID && "TID "+d.TID,
       d.NetNS && "NetNS "+d.NetNS,d.FD && "FD "+d.FD,d.State,"Direction unrecorded"]:
      task?[d["Task name"],d["CSV method"],d.UID && "UID "+d.UID,d.EUID && "EUID "+d.EUID,d.PPID && "PPID "+d.PPID,d["Creation time status"]]:
      process?[d["CSV method"],d.PID && "PID "+d.PID,d.PPID && "PPID "+d.PPID,
      d["Tree depth"]!=null && "Tree depth "+d["Tree depth"],d["Exit evidence"],d["Matching observations"],
      d["Tree parent image"] && "Parent · "+d["Tree parent image"]+" · row "+d["Tree parent case row"],d["Tree caution"]]:
      timezoneKind(r.kind)?timezoneLabels(d).slice(1):
      d["Name role"]?[d["Name role"],d["Source layout"],d["Control set"] || d.Setting,d["Registry view"],d["Hive comparison"]]:
      result.mode==="network-profiles" && r.kind==="Windows events"?
      [...profileEventLabels(d),d["Registry lead"],d["Label comparison"]]:
      r.kind==="Windows DHCP settings"?dhcpLabels(d):
      r.kind==="Windows network profiles"?[...networkProfileLabels(d),d["Registry view"],d["Hive comparison"]]:
      release?versionLabels(r.kind,d):
      accountListing(r.kind)?accountLabels(d):
      r.kind==="Linux login accounting"?[]:
      r.kind==="Linux lastlog2"?lastlog2Labels(d):
      r.action==="Core dump reported"?coreLabels(d):
      (r.kind==="Linux journal export" || r.kind==="Linux native journal")?
      [d.Transport,d["Time status"]==="Recorded UTC"?"Reception UTC":d["Time status"],d["Monotonic microseconds"] && "Monotonic "+d["Monotonic microseconds"]+" µs"]:
      r.kind==="macOS Unified Log"?unifiedLabels(d):
      r.kind==="macOS crash reports"?crashLabels(d):
      r.action==="launchd schedule setting"?launchdLabels(d):
      r.kind==="Recycle Bin"?[...binLabels(d),r.stages.join(" · ")]:
      r.kind==="Linux Trash metadata"?trashLabels(d):
      r.kind==="Linux cron"?cronLabels(d):
      r.kind==="Linux systemd timers"?timerLabels(d):
      r.kind==="Hosts file mappings"?mappingLabels(d):
      r.kind==="macOS network interfaces"?interfaceLabels(d):
      r.kind==="macOS privacy settings"?privacyLabels(d):
      r.kind==="macOS quarantine"?quarantineLabels(d):
      r.kind==="macOS FSEvents"?[...fsEventLabels(d),d.Flags]:
      r.kind==="macOS Safari downloads"?safariDownloadLabels(d):
      r.kind==="macOS Safari history"?
      ["Visit "+d["Visit ID"],d.Scheme,d["Host status"],
       d["Load successful flag"]==="0" && "Load flagged unsuccessful",
       d["Synthesized flag"]==="1" && "Marked synthesized",d["History view"] || d["Database view"],d["History comparison"]]:
      r.kind==="Linux dpkg history"?
      [d["Package state"] && "State "+d["Package state"],
       d["Installed version"] && (d["Package state"]?"Version ":"Installed ")+d["Installed version"],
       d["Available version"] && "Available "+d["Available version"]]:
      r.kind==="macOS package receipts"?receiptLabels(d):
      r.kind==="macOS install history"?
      ["R"+r.id,d["Display version"] && "Version "+d["Display version"],d["Installer label"],d["Time status"],
       r.matches["Package identifier"]]:
      r.kind==="Linux Audit authentication"?auditLabels(d,r.path):
      r.kind==="Linux ext4 metadata" || apfsInodeClock(r)?
      [d["Directory status"],d["Directory status"] && d["Directory entry offset"] && "Entry +"+d["Directory entry offset"],
       d["Path display"]==="Percent-escaped bytes" && "Escaped path",
       d.Inode && "Inode "+d.Inode,d["Owner UID"] && "Owner UID "+d["Owner UID"],
       d["Group GID"] && "Group GID "+d["Group GID"],d["Time status"]]:
      result.mode==="unix-uid"?[...Object.entries(r.matches).map(([role,value])=>role+" "+value),
        d.User && d.User!==r.path && "User · "+d.User,d.Terminal,d["Remote host"]]:
      ["linux","macos","ext4","apfs"].includes(result.mode)?
      [d["Target status"]==="Inode unavailable" && "Inode unavailable",
        d.Inode && "Inode "+d.Inode,d["Clock field"]==="date_added" && "Parent inode "+d["Parent inode"],
        d.User && d.User!==r.path && "User · "+d.User,d.Method,d.SourceIp && "From "+d.SourceIp,
        d.Terminal,d["Remote host"],d.Label,d.Schedule,d.Agent,d["Time status"],d["Database view"]] :
      [r.stages.join(" · "),fields,...(packet?packetLabels(d):[]),packet && d.Protocol+" flow "+d.Flow,packet && d.Direction,
        packet && d["Transport payload bytes"]+" payload bytes",!showPair && endpoints && endpoints!==r.path && endpoints,
        d.ServiceName,d["Transfer state"],!packet && d["Decode warning"]];
    const files=result.mode==="memory-file" || result.mode==="memory-file-name";
    const pivot=files && memoryFilePivot(r,result.mode);
    const event={"Case record":r.id,"Time (UTC)":r.time,"File grouping":r.reference,
      "Historical path":r.historical_path,"Path status":r.path_status,...r.matches,...d};
    const comparison=endpointReview(r,packet);
    return (files?'<article class="fileMatch">':comparison?'<article class="endpointMatch"><div>':'<article>')+
      '<div class="traceTop">'+letter(r.case_index)+'<strong>'+esc(r.action)+'</strong>'+
      '<time>'+(sysmon?"Logged · ":"")+reviewTime(r.time)+'</time></div>'+
      (files?'<p>'+literal(r.source)+'</p>':'<p>'+esc(r.kind)+' · '+literal(release?"Version declaration":(d["Name role"] || timezoneKind(r.kind))?"Configuration only":
        r.kind==="Linux Audit authentication" && d["Audit node"]?"Verify reported node":r.host || "Source computer unrecorded")+'</p>')+
      '<div class="traceTarget">'+literal(files && r.action==="Memory handle observed"?
        d["Object name"] || "Object name unavailable":showPair?endpoints:r.historical_path || r.path || (r.kind==="Recycle Bin"?"Original path unresolved":""))+'</div>'+
      (packet && d["DNS addresses"]?'<p class="traceTarget">Direct answers · '+literal(d["DNS addresses"])+'</p>':"")+
      (packet && d["Decode warning"]?'<p class="nameWarning">'+literal(d["Decode warning"])+'</p>':"")+
      (sysmon?'<p class="traceTarget">UtcTime · '+literal(d["Sysmon UTC"] || "Unresolved")+'</p>':"")+
      (clocks && d["Clock comparison issue"]?'<p class="nameWarning">'+literal(d["Clock comparison issue"])+'</p>':"")+
      (showPair && (d.QueryName || d.ShareName)?'<p>'+literal(r.path)+'</p>':"")+
      (r.kind==="Linux login accounting"?loginSummary(d):"")+
      (info.some(Boolean)?'<p>'+info.filter(Boolean).map(literal).join(r.kind==="Windows network profiles"?"<br>":" · ")+'</p>':"")+
      (release || accountListing(r.kind) || d["Name role"]?'<p><bdi>'+esc(r.source).replaceAll("/","/<wbr>")+'</bdi></p>':"")+
      (r.kind==="macOS package receipts" && Number.isInteger(d["History rows in results"])?
        '<div class="receiptLead">'+(d["History example"]?"Same-case history leads · "+num(d["History rows in results"])+
          '<button type="button">Open history '+literal(d["History example"])+'</button>':
          "No same-case history match in these results")+'</div>':"")+
      (r.kind==="Linux dpkg history"?'<p>'+[d["Recorded timestamp"],d["Time status"]].filter(Boolean).map(literal).join(" · ")+'</p>':"")+
      (files && d["Name spacing"]?'<p class="nameWarning">'+literal(d["Name spacing"])+'</p>':"")+
      (files && d["Object name basis"]==="Older index · spacing unverified"?
        '<p class="nameWarning">Older index · name spacing unverified</p>':"")+
      (pivot?'<button type="button" class="filePivot">'+pivot.label+'</button>':"")+
      (comparison?"</div>"+comparison:"")+
      reviewSource({...r,observed:["Linux login accounting","Linux lastlog2"].includes(r.kind)?null:r.path,event})+'</article>';
  }
  function renderPage(n,focus=false){
    offset=n;
    const records=groups || result.records, end=Math.min(records.length,n+pageSize);
    const slice=records.slice(n,end);
    $("traceRows").innerHTML=groups?inventoryPage(slice):
      result.mode==="memory-ranges"?rangeInventory(result):
      result.mode==="memory-captures"?captureInventory(result):inventories[result.mode]?inventoryTable(slice):slice.map(item).join("");
    if(result.mode==="memory-ranges"){
      const rows=Array.from($("traceRows").querySelectorAll(".interfaceRow"));
      const jumps=rows.map((el,i)=>rangePaging(el,result.records[i].parts));
      spanReview(result,job,rows,jumps);
    }
    if(result.mode==="packages" || result.mode==="macos"){
      $("traceRows").querySelectorAll("article").forEach((el,i)=>{
        const button=el.querySelector(".receiptLead button");
        if(!button) return;
        const receipt=slice[i];
        const peer=result.records.find(r=>r.case_index===receipt.case_index && r.kind==="macOS install history" &&
          String.fromCharCode(65+r.case_index)+" · R"+r.id===receipt.details["History example"] &&
          r.details["Package identifiers"]?.split(", ").includes(receipt.path));
        if(peer) button.onclick=()=>openRecord(peer,button,status);
        else button.disabled=true;
      });
    }
    if(["network","ip","tcp"].includes(result.mode)){
      $("traceRows").querySelectorAll("article").forEach((el,i)=>{
        const current=el.querySelector(".endpointRecord");
        if(!current) return;
        current.onclick=()=>openRecord(slice[i],current,status);
        const packet=slice[i].kind==="Packet capture";
        el.querySelectorAll(".namespacePeer").forEach(button=>{
          const d=slice[i].details, source=d[packet?"NetNS example source ID":"Endpoint source ID"];
          const peer=result.records.find(row=>String.fromCharCode(65+row.case_index)+" · R"+row.id===button.dataset.ref &&
            row.action==="Memory network endpoint" && row.details.Platform==="Linux" &&
            row.details["Endpoint source ID"]===source && row.details.NetNS===button.dataset.ns &&
            (packet || row.case_index===slice[i].case_index));
          if(peer) button.onclick=()=>openRecord(peer,button,status);
          else button.disabled=true;
        });
        el.querySelectorAll(".endpointPeer,.clockPeer").forEach(button=>{
          const timing=button.classList.contains("clockPeer");
          const peer=result.records.find(row=>String.fromCharCode(65+row.case_index)+" · R"+row.id===button.dataset.ref &&
            (!packet?row.kind==="Packet capture":timing?row.kind==="Windows events" && row.details["Event ID"]==="3" &&
              row.details["Packet clock review"]:row.action==="Memory network endpoint"));
          if(peer) button.onclick=()=>openRecord(peer,button,status);
          else button.disabled=true;
        });
      });
    }
    if(result.mode==="memory-file" || result.mode==="memory-file-name"){
      $("traceRows").querySelectorAll("article").forEach((el,i)=>{
        const button=el.querySelector(".filePivot");
        if(button) button.onclick=()=>{
          const pivot=memoryFilePivot(slice[i],result.mode);
          exact.checked=pivot.exact;
          exact.onchange();
          value.value=pivot.value;
          showSpacing();
          value.focus();
          value.form.requestSubmit();
        };
      });
    }
    if(["linux-trash","ntfs-links","disk-links","ext4-links","macos-crashes","macos-process-starts","windows-process-clocks","windows-processes","windows-modules","macos-unified","windows-stop-codes","windows-dump-process","journal-sequences","linux-task-ids","linux-pam","audit-sessions","wer","logon-guids","linux-coredumps","macos-quarantine","download-hashes","linux-inodes","macos-nodes","macos-descriptors","windows-handles"].includes(result.mode)) $("traceRows").querySelectorAll(".interfaceRow").forEach((el,i)=>{
      const event=el.querySelector(".openStopEvent");
      if(event) event.onclick=()=>openRecord(slice[i],event,status);
      el.querySelectorAll(".peerSource").forEach(button=>{
        if(result.mode==="linux-trash"){
          const row=slice[i], id=Number(row.details[button.dataset.entry+" record"]);
          button.onclick=()=>openRecord({case_index:row.case_index,id},button,status);
          return;
        }
        const peer=result.records.find(r=>String.fromCharCode(65+r.case_index)+" · R"+r.id===button.dataset.ref &&
          (result.mode==="windows-handles"?r.kind==="MFT" && r.details["Reparse status"]:
           result.mode==="macos-descriptors"?descriptorPeer(slice[i],r):
           result.mode==="linux-inodes" && r.kind!==slice[i].kind && r.path===slice[i].path));
        if(peer) button.onclick=()=>openRecord(peer,button,status);
        else button.disabled=true;
      });
      const compareClocks=el.querySelector(".clockCompare");
      if(compareClocks) compareClocks.onclick=()=>{
        mode.value="windows-process-clocks";
        mode.dispatchEvent(new Event("change",{bubbles:true}));
        value.value=String(slice[i].details.PID);
        value.focus();
        value.form.requestSubmit();
      };
      const button=el.querySelector(".werCompare,.bootCompare,.uuidCompare,.hashCompare,.inodeCompare");
      if(button) button.onclick=()=>{
        const field={"audit-sessions":"Audit session","logon-guids":"Comparison GUID","wer":"ReportIdentifier","linux-coredumps":"Boot ID","macos-quarantine":"Event identifier"};
        const details=slice[i].details;
        if(result.mode==="macos-crashes"){
          mode.value="macos-process-starts";
          mode.dispatchEvent(new Event("change",{bubbles:true}));
          value.value=String(details.PID);
          value.focus();
          value.form.requestSubmit();
          return;
        }
        if(["windows-modules","windows-processes"].includes(result.mode)) moduleReview.checked=value.disabled=false;
        value.value=["ntfs-links","disk-links","ext4-links"].includes(result.mode)?details["Target SHA-256"]:
          result.mode==="windows-processes"?String(details.PID):
          result.mode==="windows-modules"?"base:"+details["Module base"]:
          result.mode==="macos-unified"?unifiedSearch(details,result.value):
          result.mode==="windows-dump-process"?String(slice[i].pid):
          result.mode==="windows-stop-codes"?slice[i].hex_code:
          result.mode==="journal-sequences"?sequenceSearch(details,result.value):
          result.mode==="macos-nodes"?nodeSearch(slice[i],result.value):
          result.mode==="windows-handles"?handleSearch(slice[i],result.value):
          result.mode==="macos-descriptors"?descriptorSearch(slice[i],result.value):
          result.mode==="linux-task-ids"?"EUID "+details.EUID:
          result.mode==="linux-pam"?"by UID "+details["PAM by UID"]:
          result.mode==="linux-inodes"?inodeSearch(slice[i],result.value):
          result.mode==="macos-quarantine" && details["Related quarantine UUID"]?details["Related quarantine UUID"]:
          result.mode==="download-hashes"?details["File SHA-256"] || details["Browser SHA-256"]:details[field[result.mode]];
        value.focus();
        value.form.requestSubmit();
      };
    });
    if(groups) $("traceRows").querySelectorAll(".ownerGroup").forEach((el,i)=>{
      el.ontoggle=()=>{
        const target=el.querySelector(".ownerEvidence");
        if(el.open && !target.childElementCount) inventorySources(slice[i],target);
      };
    });
    $("tracePager").hidden=records.length<=pageSize;
    $("traceRange").textContent=num(n+1)+"–"+num(end)+" of "+num(records.length)+(groups?" UID groups":"");
    $("tracePrev").disabled=!n;
    $("traceNext").disabled=end>=records.length;
    if(focus) $("tracePager").scrollIntoView({block:"center"});
  }
  $("tracePrev").onclick=()=>renderPage(offset-pageSize,true);
  $("traceNext").onclick=()=>renderPage(offset+pageSize,true);
  stop.onclick=()=>{reset();status.textContent="Review cancelled.";run.focus();};
  root.querySelector("form").onsubmit=async e=>{
    e.preventDefault();
    if(run.disabled || !cases.length) return;
    reset();
    const inventory=mode.value==="disk-uids", view=inventories[mode.value];
    const undated=inventory || !!view && !view.dated;
    if(mode.value==="macos-process-starts" && (!/^[1-9][0-9]{0,9}$/.test(value.value) || Number(value.value)>=2147483648)){
      status.textContent="Enter a positive decimal PID from 1 to 2147483647.";
      value.focus();
      return;
    }
    if((mode.value==="unix-uid" || (inventory && value.value)) && !validUnixUid(value.value)){
      status.textContent=uidError;
      value.focus();
      return;
    }
    if(mode.value.endsWith("-owner") && !validOwner(value.value)){
      status.textContent=ownerError;
      value.focus();
      return;
    }
    const current=revision;
    run.disabled=true;
    stop.hidden=false;
    status.textContent="Opening selected cases…";
    try{
      const query=mode.value==="memory-ranges"?
        [$("rangeAxis").querySelector(":checked").value,value.value.trim(),$("traceBytes").value.trim()].join(" "):
        moduleReview.checked?":review":shared.checked?"shared":value.value;
      let state=await post({action:"start",mode:exact.checked?"memory-file-name":mode.value,value:query,start:undated?"":$("traceStart").value,
        end:undated?"":$("traceEnd").value,peers:cases.slice(1).map(c=>c.token)});
      if(current!==revision){post({action:"clear",job:state.job}).catch(()=>{});return;}
      job=state.job;
      while(state.status==="running"){
        status.textContent=state.phase+" · Case "+state.case+" of "+state.cases+" · "+num(state.candidates)+" rows checked";
        await new Promise(resolve=>setTimeout(resolve,350));
        if(current!==revision) return;
        state=await post({action:"status",job});
        if(current!==revision) return;
      }
      if(state.status!=="complete") throw new Error(state.error || "Review cancelled.");
      result=state.result;
      const count=result.records.length;
      groups=inventory?inventoryGroups(result.records):null;
      status.classList.toggle("inventoryReady",(inventory || !!view) && count>0);
      report.classList.toggle("diskInventory",inventory);
      report.classList.toggle("interfaceInventory",!!view);
      $("inventoryTitle").hidden=!inventory && !view;
      const title=inventory?"Stored ownership · "+tally(groups.length,"UID group"):
        view?.title?view.title+" · "+tally(count,"record"):view?tally(count,view.noun)+" · undated":"";
      $("inventoryTitle").textContent=title;
      status.textContent=inventory?(count?"Inventory ready. "+tally(groups.length,"UID group")+".":
        "No matching stored UIDs. Check the selected disk cases and coverage."):undated?(count?title:view.empty):
        count?num(count)+(count===1?" observation":" observations")+" · UTC first, undated last":
        "No matching observations. Check the spelling, case inputs and warnings.";
      const dates=result.start || result.end?"UTC · "+(result.start || "Earliest")+" to "+(result.end || "Latest")+". ":"";
      $("traceLimits").textContent=dates+result.limits+" Exports include all matched rows and may contain sensitive metadata.";
      const casesHTML=result.cases.map(coverage).join("");
      if(inventory){
        const issues=result.cases.reduce((total,c)=>total+c.warnings+c.skipped_clocks+c.unverified_listings,0);
        const total=result.cases.reduce((n,c)=>n+c.owner_inodes,0);
        $("traceLimits").textContent="Stored UIDs cannot establish who accessed a file. Exports include all groups and can contain sensitive metadata.";
        $("traceCoverage").innerHTML='<details class="inventoryScope"'+(issues || !count?' open':'')+'>'+
          '<summary>Coverage · '+tally(total,"distinct inode")+' across '+tally(result.cases.length,"case")+
          (issues?' · Check exclusions and warnings':'')+'</summary><p>'+esc(result.limits)+'</p>'+
          '<div class="caseScope">'+casesHTML+'</div></details>';
      }else if(result.mode==="memory-ranges"){
        const q=result.query;
        const label=result.included+" of "+count+" cases included";
        status.textContent=label+(result.included<2?". Two compatible maps are needed to compare coverage.":"");
        $("inventoryTitle").textContent=q.role+" · "+q.start+" – "+q.end+" · "+label;
        $("traceCoverage").innerHTML='<div class="addressKey"><strong>'+esc(q.requested_bytes)+' bytes requested</strong>'+
          (result.common_bytes==null?"Two included maps are needed for comparison.":'<strong>'+esc(result.common_bytes)+' bytes backed in every included map</strong>')+
          '<span class="backed">File-backed</span><span class="unbacked">Unbacked</span><span class="outside">Outside declared ranges</span></div>'+
          '<p>Only here counts file-backed bytes missing from every other included map. Expand a case for exact intervals and decimal file offsets.</p>';
      }else if(result.mode==="windows-stop-codes" || result.mode==="windows-dump-process"){
        if(result.mode==="windows-stop-codes"){
          const codes=new Set(result.records.filter(r=>r.counterpart_cases.length).map(r=>r.code));
          $("inventoryTitle").textContent=tally(count,"record")+" · "+tally(codes.size,"code")+" in both sources";
        }
        const warnings=result.cases.some(c=>c.warnings.length);
        $("traceCoverage").innerHTML='<details class="inventoryScope"'+(warnings || !count?' open':'')+'>'+
          '<summary>Case coverage · '+result.cases.length+' selected'+(warnings?' · Check warnings':'')+
          '</summary><ul class="captureScope">'+casesHTML+'</ul></details>';
      }else if(result.mode==="memory-captures"){
        const excluded=result.cases.filter(c=>c.coverage!=="Indexed").length;
        const matching=result.records.filter(r=>r.status==="Shared").length;
        $("inventoryTitle").textContent=tally(count,"capture")+" · "+matching+" shared";
        $("traceCoverage").innerHTML='<details class="inventoryScope"'+(excluded || !count?' open':'')+'>'+
          '<summary>Case coverage · '+result.cases.length+' selected'+(excluded?' · Check exclusions or conflicts':'')+
          '</summary><ul class="captureScope">'+casesHTML+'</ul></details>';
      }else if(view){
        const hosts=result.mode==="windows-process-clocks" && result.records[0]?.details["Distinct event computer labels"];
        const hostWarning=hosts>1?'<p class="warning">'+num(hosts)+
          ' different computer labels in the events. Verify which capture belongs to each host.</p>':"";
        const warnings=hostWarning || result.cases.some(c=>c.warnings || c.ambiguous || c.sequence_conflicts || c.guid_legacy || c.excluded_labels || c.missing_mft_paths || c.outside_paths || c.legacy_names || c.unresolved_starts || c.unresolved_clocks || c.incomplete_exports ||
          c.process_pair && c.process_pair!=="Paired exports" || c.module_pair && c.module_pair!=="Paired exports");
        const scope=result.cases.map((c,i)=>'<span class="interfaceCase">'+letter(i)+literal(c.title)+
          ' · '+num(c.direct)+((c.reparse_prefixes || c.symlink_prefixes) && c.related?' + '+tally(c.related,"prefix","prefixes"):"")+'</span>').join(" ");
        $("traceCoverage").innerHTML='<details class="inventoryScope"'+(warnings || !count?' open':'')+'>'+
          '<summary><span>Matches by case '+scope+(warnings?" · Check warnings":"")+'</span></summary>'+
          hostWarning+'<div class="caseScope">'+casesHTML+'</div></details>';
      }else $("traceCoverage").innerHTML=casesHTML;
      $("traceFlows").hidden=!result.flows.length;
      $("traceFlows").querySelector("div").innerHTML=result.flows.map(f=>'<article>'+
        letter(f.case_index)+' <strong>'+esc(f.protocol)+' · flow '+esc(f.flow)+'</strong> · '+num(f.packets)+
        (f.packets===1?' packet<p>':' packets<p>')+literal(f.source)+'</p>A · '+literal(f.a)+'<br>B · '+literal(f.b)+
        '<p>A → B · '+num(f.ab)+' bytes &nbsp; B → A · '+num(f.ba)+' bytes</p>'+
        flowTimes(f)+'</article>').join("");
      for(const fmt of ["CSV","JSON"]) $("trace"+fmt).href="investigation."+fmt.toLowerCase()+"?job="+encodeURIComponent(job);
      renderPage(0);
      report.hidden=false;
    }catch(error){
      if(current===revision) status.textContent=error.message;
    }finally{
      if(current===revision){
        run.disabled=false;
        stop.hidden=true;
      }
    }
  };
  return reset;
}
