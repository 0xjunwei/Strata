"use strict";

function addressControls(elf,exception=false){
  const field=elf?"elfMapping":"dumpRegion";
  const label=elf?"Look up a Linux file mapping":"Look up a minidump region and module";
  const help=elf?"Reports include the address and a sensitive pathname hash when available. "+
    "STRATA never opens the mapped file.":
    "Compare region and module ranges with stored bytes. Reports include sensitive addresses and numeric image fields. Module names are excluded.";
  return '<div class="signalOpt"><label class="hashOpt"><input name="'+field+'" type="checkbox" '+
    'aria-controls="mappingSelection"> '+label+'</label></div>'+
    '<fieldset id="mappingSelection" hidden disabled><legend>'+(elf?"Address source":"Virtual memory region")+'</legend>'+
    (elf?'<label><input type="radio" name="elfSource" value="manual" checked> Enter address</label>'+
      '<label><input type="radio" name="elfSource" value="entry" aria-describedby="entryHelp"> Program entry (AT_ENTRY)</label>'+
      '<label hidden><input type="radio" name="elfSource" value="fault" disabled> Fault address from signal note</label>'+
      '<p id="entryHelp" hidden>Read AT_ENTRY from NT_AUXV. The current instruction can differ.</p>':
      exception?'<label><input type="checkbox" name="useException"> Use recorded exception location</label>':"")+
    '<div class="capturePick"><label>Virtual address to look up<input name="mappingAddress" required '+
    'maxlength="20" spellcheck="false" placeholder="Decimal or 0x hex"></label></div>'+
    '<p>'+help+'</p></fieldset>';
}

function captureCheckControls(role="Address",coverage={}){
  if(!/\/view\/[\w-]+\/$/.test(location.pathname)) return "";
  const flat=role===null;
  return '<section class="captureCheck" aria-label="Capture verification">'+
    '<button type="button" aria-expanded="false" aria-controls="captureForm">Verify capture…</button>'+
    '<form id="captureForm" hidden autocomplete="off">'+
    '<p>Choose the original input or a copy on local storage. STRATA reads the entire file if the size matches. '+
    (flat?'Only file size and SHA-256 are checked. No segment map or address checks are available. ':
      'STRATA compares segment headers if SHA-256 matches. ')+'The case stays unchanged.</p>'+
    '<div class="capturePick"><label>Local capture path<input name="capture" required spellcheck="false" '+
    'autocomplete="off" placeholder="Full path to the file"></label>'+
    '<button type="button" name="browse">Browse…</button></div>'+
    (flat?"":'<label class="hashOpt"><input name="hashRange" type="checkbox" aria-controls="hashSelection"> '+
    'Hash a memory range</label>'+
    '<fieldset id="hashSelection" hidden disabled><legend>Range to verify</legend>'+
    '<label><input name="axis" type="radio" value="address" checked> '+esc(role)+'</label>'+
    '<label><input name="axis" type="radio" value="file_offset"> File offset</label>'+
    '<div class="capturePick"><label>Range start<input name="startByte" required maxlength="20" '+
    'spellcheck="false" placeholder="Decimal or 0x hex"></label>'+
    '<label>Byte count<input name="bytes" required maxlength="20" spellcheck="false" placeholder="Up to 64 MiB"></label></div>'+
    '<label><input type="checkbox" name="wholeRange" aria-describedby="wholeHelp"> Also hash the whole range</label>'+
    '<p id="wholeHelp">Requires every byte to be mapped. Uses increasing address or file offset order, '+
    'depending on your selection. STRATA may reread mapped bytes to preserve that order.</p>'+
    '<p>Each mapped part gets its own SHA-256. Gaps stay unhashed. Limit 256 parts. '+
    'Protect hashes, especially for short ranges.</p></fieldset>')+
    (coverage["PT_NOTE index SHA-256"] && !flat?'<div class="signalOpt"><label class="hashOpt"><input name="elfSignal" type="checkbox" '+
      'aria-describedby="signalHelp"> Review Linux signal note</label></div>'+
      '<p id="signalHelp">After a match, check CORE / NT_SIGINFO. The report can include a sensitive fault address.</p>'+
      '<div class="signalOpt"><label class="hashOpt"><input name="elfProcess" type="checkbox" '+
      'aria-describedby="processHelp"> Review Linux process note</label></div>'+
      '<p id="processHelp">Include process, group, session and account IDs from a Linux core. Names and arguments stay excluded.</p>'+
      '<div class="signalOpt"><label class="hashOpt"><input name="elfThreads" type="checkbox" '+
      'aria-describedby="threadHelp"> Review Linux thread notes</label></div>'+
      '<p id="threadHelp">Include thread IDs and signal fields in this report. Use only with a known Linux process core.</p>'+
      addressControls(true):"")+
    (coverage["Minidump directory SHA-256"] && !flat?'<div class="signalOpt"><label class="hashOpt"><input name="dumpThreads" type="checkbox" '+
      'aria-describedby="dumpThreadHelp"> Review minidump threads</label></div>'+
      '<p id="dumpThreadHelp">Compare thread IDs with the exception and stack locations with the memory map. '+
      'Reports include IDs and addresses.</p>'+addressControls(false,coverage.ExceptionStream?.status==="Recorded"):"")+
    (coverage["Mach-O command index SHA-256"] && !flat?'<div class="signalOpt"><label class="hashOpt">'+
      '<input name="machThreads" type="checkbox" aria-describedby="machThreadHelp"> Review Mach-O thread commands</label></div>'+
      '<p id="machThreadHelp">Check state types and sizes against the core architecture. Register values stay excluded.</p>':"")+
    '<div><button type="submit" name="run">Start verification</button>'+
    '<button type="button" name="cancel" hidden>Cancel</button>'+
    '<button type="button" name="clear">Clear</button></div>'+
    '<p role="status" aria-live="polite"></p><div class="captureResult" hidden></div></form></section>';
}

function captureRangeResult(range){
  if(range===undefined) return "";
  if(!range) return '<p class="warning">Range hashes withheld. Verify the capture and map first.</p>';
  const line=(label,start,end)=>start==null?"":'<code>'+esc(label)+' '+esc(start)+(start===end?"":" – "+esc(end))+'</code>';
  const axis=range.axis==="address"?range.address_role:"File offset";
  const whole=range.range_sha256===undefined?"":
    range.coverage==="Complete" && range.range_sha256?
      '<div class="wholeHash"><strong>Whole range SHA-256</strong><p>'+esc(range.range_order)+' · '+
      esc(range.range_read)+'</p><code>'+coverageValue(range.range_sha256)+'</code></div>':
      '<p class="warning">Whole range SHA-256 withheld. Some requested bytes are unmapped.</p>';
  return '<section class="rangeHashes" aria-label="Range hashes"><p><strong>'+esc(range.coverage)+
    '</strong> · '+esc(range.file_backed_bytes)+' of '+esc(range.requested_bytes)+' bytes hashed</p>'+
    line(axis,range.start,range.end)+whole+'<p>Parts in selection order. End positions are inclusive.</p>'+
    range.parts.map(p=>'<article><strong>'+esc(p.status)+'</strong> · '+esc(p.bytes)+(p.bytes==="1"?" byte":" bytes")+
      (p.segment?'<p>Segment '+esc(p.segment)+' · '+esc(range.offset_kind)+' '+esc(p.header_offset)+(p.high_vm && p.command_index==null?" · SG_HIGHVM":"")+'</p>':"")+
      (p.region_kind?'<p>'+esc(p.region_kind)+'</p>'+coreRegionCitation(p):"")+
      dumpRunLines(p)+machCommandHTML(p)+line(range.address_role,p.address_start,p.address_end)+line("File offset",p.file_offset,p.file_end)+
      (p.part_sha256?'<code>Part SHA-256 '+coverageValue(p.part_sha256)+'</code>':'<p>No hash</p>')+
      '</article>').join("")+'</section>';
}

function elfProcessResult(p){
  if(!p) return "";
  if(p.status==="Withheld") return '<p class="warning">Process review withheld. Verify the capture and map first.</p>';
  const line=(...items)=>'<code>'+items.filter(Boolean).map(x=>'<span>'+esc(x)+'</span>').join("")+'</code>';
  const recorded=p.status==="Recorded";
  const keys=[["pr_pid","PID"],["pr_ppid","Parent PID"],["pr_pgrp","Process group"],["pr_sid","Session"],
    ["pr_uid","UID"],["pr_gid","GID"]];
  const fields=recorded?'<dl>'+keys.map(([k,label])=>'<div><dt>'+label+'</dt><dd>'+esc(p[k])+'</dd></div>').join("")+'</dl>':"";
  const tally=recorded && p.tids_checked!=null?
    '<p>Thread notes with this PID as TID · '+esc(p.equal_tid_notes)+' of '+esc(p.tids_checked)+' usable IDs.</p>':"";
  const source=p.program_header_index==null?"":line("PT_NOTE index "+p.program_header_index,
    "Header offset "+p.header_offset,"Segment offset "+p.note_segment_offset,p.note_segment_bytes+" bytes");
  const note=p.note_offset==null?"":line("Note offset "+p.note_offset,"Descriptor offset "+p.descriptor_offset,
    p.descriptor_bytes+" bytes","Expected "+p.expected_descriptor_bytes+" bytes");
  return '<section class="dumpException elfProcess" aria-label="Linux process review">'+
    (recorded?'<h4>Linux process IDs</h4>':'<h4 class="warning">Linux process · '+esc(p.status)+'</h4>')+
    fields+tally+(recorded?'<p>'+esc(p.limits)+'</p>':"")+
    '<details><summary>Process note coverage</summary>'+line("CORE / NT_PRPSINFO",p.address_bits+"-bit",
      recorded && p.account_id_bits+"-bit account IDs")+
    line("Notes checked "+p.notes_checked,"Matching notes seen "+p.matches_seen,
      p.stopped_offset!=null && "Stopped at offset "+p.stopped_offset)+source+note+
    (recorded?line(...keys.map(([k])=>k+" "+p[k+"_offset"])):"")+
    line("PT_NOTE index SHA-256 "+p.note_index_sha256)+
    '<p>Field offsets are absolute bytes in the capture. Indexes and offsets start at zero.</p></details>'+
    (recorded && Number.isInteger(p.pr_pid) && p.pr_pid>0 && p.pr_pid<2**31?
      '<button type="button" data-journal-pid>Prepare journal search</button>'+
      '<p>Replaces the investigation filters with PID '+esc(p.pr_pid)+'. Add journal cases and review before running.</p>':"")+
    '</section>';
}

function elfSignalResult(s){
  if(!s) return "";
  if(s.status==="Withheld") return '<p class="warning">Signal review withheld. Verify the capture and map first.</p>';
  const line=(...parts)=>'<code>'+parts.filter(Boolean).map(x=>'<span>'+esc(x)+'</span>').join("")+'</code>';
  const field=(name,value)=>'<div><dt>'+name+'</dt><dd>'+esc(value)+'</dd></div>';
  const named=(raw,name)=>name?name+" ("+raw+")":raw;
  const recorded=s.status==="Recorded";
  const heading=recorded?'<h4>Linux signal <code>'+esc(named(s.si_signo,s.signal_name))+'</code></h4>':
    '<h4 class="warning">Linux signal · '+esc(s.status)+'</h4>';
  let details="";
  if(recorded){
    details='<dl>'+field("Signal code",named(s.si_code,s.code_name))+field("si_errno",s.si_errno)+
      (s.si_addr!=null?field("Fault address",s.si_addr)+field("Coverage",s.mapping)+
        (s.file_offset!=null?field("File offset",s.file_offset):""):"")+'</dl>'+
      '<p>'+(s.si_addr!=null?'The fault address may differ from the instruction address. ':
        'No fault address interpreted for this signal and code. ')+'Verify the cause independently.</p>';
  }
  const note=s.program_header_index!=null?line("PT_NOTE index "+s.program_header_index,"Header offset "+s.header_offset,
    "Segment offset "+s.note_segment_offset,s.note_segment_bytes+" bytes"):"";
  const source=s.note_offset!=null?line("Note offset "+s.note_offset,"Descriptor offset "+s.descriptor_offset,
    s.descriptor_bytes+" bytes",s.address_offset!=null && "Address field offset "+s.address_offset):"";
  const load=s.segment!=null?line("Segment "+s.segment,"PT_LOAD index "+s.load_index,
    "Header offset "+s.load_header_offset,s.load_start+" – "+s.load_end,s.permissions):"";
  return '<section class="dumpException elfSignal" aria-label="Linux signal review">'+heading+details+
    '<details><summary>Signal note coverage</summary><code>CORE / NT_SIGINFO</code>'+
    line("Notes checked "+s.notes_checked,"Matching notes seen "+s.matches_seen,
      s.stopped_offset!=null && "Stopped at offset "+s.stopped_offset)+note+source+load+
    '<p>Program header indexes and file offsets start at zero.</p></details></section>';
}

function entrySources(e,line){
  if(!e || e.status==="Withheld") return "";
  const location=e.program_header_index==null?"":line("PT_NOTE index "+e.program_header_index,
    "Header offset "+e.header_offset,"Segment offset "+e.note_segment_offset,e.note_segment_bytes+" bytes");
  const note=e.note_offset==null?"":line("Note offset "+e.note_offset,
    "Descriptor offset "+e.descriptor_offset,e.descriptor_bytes+" bytes");
  return (e.status==="Recorded"?'<p>This lookup cannot confirm file identity, execution or the current instruction.</p>':
    '<p class="warning">Program entry · '+esc(e.status)+'</p>')+
    '<details><summary>Program entry source</summary>'+line("CORE / NT_AUXV",e.address_bits+"-bit words")+
    line("Notes checked "+e.notes_checked,"Matching notes seen "+e.matches_seen,
      e.stopped_offset!=null && "Stopped at offset "+e.stopped_offset)+location+note+
    (e.pairs==null?"":line("Pairs "+e.pairs,e.terminator_offset!=null && "AT_NULL offset "+e.terminator_offset))+
    (e.status==="Recorded"?line("Pair index "+e.pair_index,"AT_ENTRY offset "+e.tag_offset,
      "Address offset "+e.address_offset):"")+
    line("PT_NOTE index SHA-256 "+e.note_index_sha256)+'<p>Indexes and file offsets start at zero.</p></details>';
}

function elfMappingResult(m,entrySource){
  if(!m) return "";
  if(m.status==="Withheld") return '<p class="warning">File mapping withheld. Verify the capture and map first.</p>';
  const field=(label,value)=>value==null?"":'<div><dt>'+label+'</dt><dd>'+esc(value)+'</dd></div>';
  const line=(...items)=>'<code>'+items.filter(Boolean).map(x=>'<span>'+esc(x)+'</span>').join("")+'</code>';
  const recorded=m.status==="Recorded";
  const note=m.program_header_index==null?"":line("PT_NOTE index "+m.program_header_index,
    "Header offset "+m.header_offset,"Segment offset "+m.note_segment_offset,m.note_segment_bytes+" bytes");
  const source=m.note_offset==null?"":line("Note offset "+m.note_offset,
    "Descriptor offset "+m.descriptor_offset,m.descriptor_bytes+" bytes");
  const load=m.load_index==null?"":line("PT_LOAD index "+m.load_index,"Header offset "+m.load_header_offset,
    m.load_start+" – "+m.load_end,m.permissions);
  const entry=recorded?line("Mapping index "+m.mapping_index,"Entry offset "+m.entry_offset,
    "Page offset "+m.page_offset)+line("Pathname offset "+m.name_offset,m.name_bytes+" bytes")+
    '<p>Pathname SHA-256, excluding the terminator</p><code>'+esc(m.name_sha256)+'</code>':"";
  const extent=recorded?'<div class="mappingExtent"><strong>Full mapping · '+esc(m.extent_bytes)+' bytes</strong>'+
    '<p>'+esc(m.start)+' up to but excluding '+esc(m.end_exclusive)+'</p>'+
    '<dl>'+field("Stored in core",m.captured_bytes)+field("Unbacked",m.unbacked_bytes)+
    field("Outside PT_LOAD",m.outside_declared_bytes)+'</dl></div>':"";
  return '<section class="dumpException elfSignal" aria-label="Linux file mapping">'+
    '<h4'+(recorded?"":' class="warning"')+'>Linux file mapping · '+esc(m.status)+'</h4>'+
    (m.address==null?"":'<dl>'+field(m.basis==="NT_SIGINFO"?"Fault address":
      m.basis==="NT_AUXV"?"Program entry":"Virtual address",m.address)+
      field("Mapped file offset",m.mapped_file_offset)+field("Capture offset",m.capture_offset)+
      field("Address coverage",m.mapping)+field("Load permissions",m.permissions)+'</dl>')+extent+
    (m.review?'<p class="warning">'+esc(m.review)+'.</p>':"")+
    (recorded && !entrySource?'<p>The recorded name cannot confirm file identity or execution.</p>':"")+
    entrySources(entrySource,line)+
    (m.notes_checked==null?"":'<details><summary>File mapping coverage</summary><code>CORE / NT_FILE</code>'+
      line("Notes checked "+m.notes_checked,"Matching notes seen "+m.matches_seen,
        m.stopped_offset!=null && "Stopped at offset "+m.stopped_offset)+note+source+
      (m.declared_mappings!=null?line("Declared mappings "+m.declared_mappings,"Page bytes "+m.page_bytes):"")+
      entry+load+'<p>Indexes and byte offsets start at zero. The mapped file and capture have separate offsets.</p>'+
      (recorded?'<p>Unbacked bytes are within a load but absent from the core. Bytes outside PT_LOAD have no declared load.</p>':"")+
      '</details>')+
    '</section>';
}

function dumpSourceLine(...values){
  return '<code>'+values.map(v=>'<span>'+esc(v)+'</span>').join("")+'</code>';
}

function dumpField(label,value){
  return value==null?"":'<div><dt>'+label+'</dt><dd>'+esc(value)+'</dd></div>';
}

function dumpModuleResult(m){
  if(!m || m.status==="Withheld" || m.status==="No resolved exception location") return "";
  if(m.status==="No module list") return "<p>No module list recorded for this lookup.</p>";
  const field=dumpField, line=dumpSourceLine;
  const recorded=m.status==="Recorded";
  const image=recorded?'<div class="mappingExtent"><strong>Declared image · '+esc(m.image_bytes)+' bytes</strong>'+
    '<p>'+esc(m.start)+' – '+esc(m.end_inclusive)+' inclusive</p><dl>'+
    field("Stored in dump",m.captured_bytes)+field("Not stored",m.omitted_bytes)+'</dl></div>':"";
  const source=m.directory_index==null?"":line("Directory index "+m.directory_index,"Entry offset "+m.directory_offset,
    "Stream offset "+m.stream_offset,m.stream_bytes+" bytes");
  return '<section class="dumpException regionReview" aria-label="Minidump module review">'+
    '<h4>Module range · '+esc(m.status)+'</h4>'+
    (recorded?'<dl>'+field("Virtual address",m.address)+field("Offset from image base",m.image_relative_offset)+'</dl>':"")+
    image+(m.review?'<p class="warning">'+esc(m.review)+'.</p>':"")+
    (recorded?'<p>Range agreement cannot prove module identity, execution or fault.</p>':"")+
    '<details><summary>Module sources</summary>'+line("ModuleListStream","Matching lists "+m.list_streams)+source+
    (m.declared_modules==null?"":line("Declared modules "+m.declared_modules,"Entry bytes "+m.entry_bytes))+
    (m.stopped_offset==null?"":line("Stopped at offset "+m.stopped_offset))+
    (recorded?line("Module index "+m.module_index,"Record offset "+m.entry_offset,"Size offset "+m.size_offset,
      "Checksum offset "+m.checksum_offset,"Timestamp offset "+m.timestamp_offset)+
      '<dl>'+field("Checksum (raw)",m.checksum_raw)+field("TimeDateStamp (raw)",m.timestamp_raw)+'</dl>':"")+
    (m.directory_sha256?line("Directory SHA-256 "+m.directory_sha256):"")+
    '<p>Indexes and file offsets start at zero. The image-relative offset is a virtual distance. '+
    'No module names or debug records were decoded.</p></details></section>';
}

function dumpRegionResult(m){
  if(!m) return "";
  if(m.status==="Withheld") return '<p class="warning">Region review withheld. Verify the capture and map first.</p>';
  const field=dumpField, line=dumpSourceLine;
  const recorded=m.status==="Recorded";
  const address=m.address==null?"":'<dl>'+field(m.basis==="ExceptionStream"?"Exception location":"Virtual address",m.address)+
    field("Capture offset",m.address_stored?m.capture_offset:"Not stored")+
    (recorded?field("Region state",m.state)+field("Region type",m.region_type):"")+'</dl>';
  const range=recorded?'<div class="mappingExtent"><strong>Full region · '+esc(m.extent_bytes)+' bytes</strong>'+
    '<p>'+esc(m.start)+' – '+esc(m.end_inclusive)+' inclusive</p><dl>'+
    field("Stored in dump",m.captured_bytes)+field("Not stored",m.omitted_bytes)+'</dl></div>':"";
  const source=m.directory_index==null?"":line("Directory index "+m.directory_index,"Entry offset "+m.directory_offset,
    "Stream offset "+m.stream_offset,m.stream_bytes+" bytes");
  const index=m.declared_regions==null?"":line(m.declared_regions+" declared regions","Header bytes "+m.header_bytes,
    "Entry bytes "+m.entry_bytes);
  const entry=recorded?line("Region index "+m.region_index,"Record offset "+m.entry_offset,
    "State field offset "+m.state_offset)+'<dl>'+field("State code",m.state_code)+field("Type code",m.type_code)+
    field("Allocation base",m.allocation_base)+field("Initial protection",m.allocation_protect)+
    field("Current protection",m.protect)+'</dl>':"";
  const exception=m.exception_status==null?"":line("Exception stream · "+m.exception_status)+
    (m.exception_address_offset==null?"":line("Directory offset "+m.exception_directory_offset,
      "Address field offset "+m.exception_address_offset));
  return '<section class="dumpException regionReview" aria-label="Minidump region review">'+
    '<h4'+(recorded?"":' class="warning"')+'>Minidump region · '+esc(m.status)+'</h4>'+address+range+
    (m.review?'<p class="warning">'+esc(m.review)+'. Check the source and acquisition context.</p>':"")+
    (recorded?'<p>Region state describes virtual memory. Only the memory list identifies stored bytes.</p>':"")+
    '<details><summary>Region sources</summary>'+exception+
    (m.address_stored?line("Segment "+m.segment,"Memory descriptor offset "+m.descriptor_offset):"")+
    (m.address==null?"":line("MemoryInfoListStream","Matching lists "+m.list_streams)+source+index+entry+
      (m.stopped_offset==null?"":line("Stopped at offset "+m.stopped_offset)))+
    '<p>Indexes and byte offsets start at zero. Undefined fields are omitted.</p></details></section>';
}

function threadControls(label="Exact TID"){
  return '<div class="threadTools"><label>'+esc(label)+'<input type="search" inputmode="numeric" maxlength="10" spellcheck="false"></label>'+
    '<label><input type="checkbox"> Flagged only</label></div>'+
    '<div class="threadNav"><span aria-live="polite"></span>'+
    '<button type="button" hidden>Previous</button><button type="button" hidden>Next</button></div>'+
    '<div class="threadList"></div><p>Expand a row for offsets. Filters leave the full export unchanged.</p>';
}

function elfThreadResult(t){
  if(!t) return "";
  if(t.status==="Withheld") return '<p class="warning">Thread review withheld. Verify the capture and map first.</p>';
  const rows=t.records, recorded=rows?.length;
  const counts=recorded?'<p>'+esc(rows.length)+' notes · '+esc(t.distinct_tids)+' distinct TIDs · '+
    '<strong'+(t.flagged_notes?' class="threadFlag"':'')+'>'+esc(t.flagged_notes)+' flagged</strong></p>':
    '<p class="warning">'+esc(t.status)+'. No fields decoded.</p>';
  const controls=recorded?'<p>Linux can repeat the same signal across threads. Check other evidence to identify the faulting thread.</p>'+
    threadControls():"";
  const stop=t.program_header_index!=null?'<code>PT_NOTE index '+esc(t.program_header_index)+' · Header offset '+
    esc(t.header_offset)+(t.stopped_offset!=null?' · Stopped at offset '+esc(t.stopped_offset):"")+'</code>':"";
  return '<section class="dumpException threadReview" aria-label="Linux thread review"><h4>Linux thread notes</h4>'+
    counts+controls+'<details><summary>Thread note coverage</summary><code>CORE / NT_PRSTATUS</code>'+
    '<code>Notes checked '+esc(t.notes_checked)+' · Matching notes seen '+esc(t.matches_seen)+'</code>'+stop+
    (recorded?'<code>Expected descriptor size '+esc(t.expected_descriptor_bytes)+' bytes · Repeated IDs '+esc(t.duplicate_tids)+'</code>':"")+
    '<code>PT_NOTE index SHA-256 '+coverageValue(t.note_index_sha256)+'</code>'+
    '<p>Program header indexes and file offsets start at zero. TIDs may be reused or scoped to a PID namespace.</p></details></section>';
}

function dumpThreadResult(t){
  if(!t) return "";
  if(t.status==="Withheld") return '<p class="warning">Thread review withheld. Verify the capture and map first.</p>';
  const list=t.stream_name?'<code>'+esc(t.stream_name)+' · Directory index '+esc(t.directory_index)+
    ' · Entry offset '+esc(t.directory_offset)+'</code><code>Stream offset '+esc(t.stream_offset)+
    ' · '+esc(t.stream_bytes)+' bytes · '+esc(t.record_bytes)+' bytes per record</code>':"";
  const coverage='<details><summary>Thread list coverage</summary><code>Lists found '+esc(t.list_streams)+
    (t.declared_count!=null?' · Declared records '+esc(t.declared_count):"")+'</code>'+list+
    '<code>Exception stream · '+esc(t.exception_status)+(t.exception_tid_offset!=null?
      ' · TID field offset '+esc(t.exception_tid_offset):"")+'</code>'+
    '<code>Directory SHA-256 '+coverageValue(t.directory_sha256)+'</code>'+
    '<p>Indexes and decimal file offsets start at zero. Stack RVAs are file offsets. The distinct count excludes TID zero.</p></details>';
  let body='<p class="warning">'+esc(t.status)+'. No thread fields decoded.</p>';
  if(t.records?.length){
    const reference=t.exception_tid==null?'<p>No usable exception thread ID.</p>':
      '<p'+(t.exception_matches!==1?' class="threadFlag"':'')+'>Exception TID '+esc(t.exception_tid)+' · '+
      esc(t.exception_matches)+(t.exception_matches===1?' matching record':' matching records')+'</p>';
    body='<p>'+esc(t.records.length)+' records · '+esc(t.distinct_tids)+' distinct TIDs · '+
      '<strong'+(t.flagged_records?' class="threadFlag"':'')+'>'+esc(t.flagged_records)+' flagged</strong></p>'+
      reference+'<p>Aligned means the entire stack descriptor agrees with the memory map. '+
      'No stack contents compared. A TID match alone cannot establish cause.</p>'+threadControls();
  }
  return '<section class="dumpException threadReview" aria-label="Minidump thread review">'+
    '<h4>Minidump threads</h4>'+body+coverage+'</section>';
}

function machThreadResult(t){
  if(!t) return "";
  if(t.status==="Withheld") return '<p class="warning">Thread review withheld. Verify the capture and map first.</p>';
  const stop=t.stopped_command!=null?'<code>Limit '+esc(t.limit)+' · Stopped at command '+esc(t.stopped_command)+
    ' · File offset '+esc(t.stopped_offset)+'</code>':"";
  const body=t.records?.length?'<p>'+esc(t.complete_commands)+' of '+esc(t.thread_commands)+' commands fully checked · '+
    '<strong'+(t.flagged_commands?' class="threadFlag"':'')+'>'+esc(t.flagged_commands)+' flagged</strong></p>'+
    '<p>Each row shows one state block. A flag stops that command’s review. Counts use 32-bit words.</p>'+
    threadControls("Command index"):'<p class="warning">'+esc(t.status)+'. No rows shown.</p>';
  return '<section class="dumpException threadReview" aria-label="Mach-O thread review">'+
    '<h4>Mach-O thread commands <code>'+esc(t.architecture)+'</code></h4>'+body+
    '<details><summary>Thread command coverage</summary><code>Thread commands '+esc(t.thread_commands)+'</code>'+stop+
    '<code>Command index SHA-256 '+coverageValue(t.command_index_sha256)+'</code>'+
    '<p>Command indexes and file offsets start at zero. An index is not a thread ID. '+
    'These checks cannot establish register values, execution or crash cause.</p></details></section>';
}

function threadRows(rows,labels,values,citation){
  const cell=(value,i)=>'<span><small>'+labels[i]+'</small>'+esc(value??"—")+'</span>';
  const heading='<div class="threadHead" aria-hidden="true">'+labels.map(s=>'<span>'+s+'</span>').join("")+'</div>';
  return !rows.length?"":heading+rows.map(r=>'<details><summary><span><span class="threadFields">'+
    values(r).map(cell).join("")+'</span>'+
    (r.review?'<span class="threadFlag">'+esc(r.review)+'</span>':"")+'</span></summary>'+
    citation(r)+'</details>').join("");
}

function elfThreadRows(rows){
  return threadRows(rows,["TID","pr_cursig","pr_info.si_signo","Note offset"],
    r=>[r.tid,r.pr_cursig,r.pr_info_signo,r.note_offset],r=>
    '<code>PT_NOTE index '+esc(r.program_header_index)+' · Header offset '+esc(r.header_offset)+'</code>'+
    '<code>Segment offset '+esc(r.note_segment_offset)+' · '+esc(r.note_segment_bytes)+' bytes</code>'+
    '<code>Descriptor offset '+esc(r.descriptor_offset)+' · '+esc(r.descriptor_bytes)+' bytes</code>'+
    (r.tid_offset!=null?'<code>Field offsets · pr_pid '+esc(r.tid_offset)+' · pr_cursig '+esc(r.cursig_offset)+
      ' · pr_info.si_signo '+esc(r.signo_offset)+'</code>':""));
}

function dumpThreadRows(rows){
  const match=r=>r.exception_tid_match==null?"—":r.exception_tid_match?"Match":"Other";
  return threadRows(rows,["TID","Exception TID","Stack bytes","Map check"],
    r=>[r.tid,match(r),r.stack_bytes,r.stack_check],r=>
    '<code>Record index '+esc(r.record_index)+' · TID offset '+esc(r.tid_offset)+'</code>'+
    '<code>Stack descriptor offset '+esc(r.stack_descriptor_offset)+'</code>'+
    '<code>Virtual start '+esc(r.stack_address)+' · Stack RVA '+esc(r.stack_rva)+'</code>'+
    (r.start_segment!=null?'<code>Start in segment '+esc(r.start_segment)+' · Descriptor offset '+
      esc(r.start_descriptor_offset)+' · Mapped file offset '+esc(r.mapped_start_offset)+'</code>':"")+
    (r.end_segment!=null && r.end_segment!==r.start_segment?'<code>End in segment '+esc(r.end_segment)+
      ' · Descriptor offset '+esc(r.end_descriptor_offset)+'</code>':""));
}

function machThreadRows(rows){
  function flavor(r){
    if(!r.flavor_name) return r.flavor;
    const name=r.flavor_name.includes("EXCEPTION")?"Exception":r.flavor_name.includes("FLOAT")?"Float":"General";
    return name+" ("+r.flavor+")";
  }
  return threadRows(rows,["Command","Header offset","State type","Words / expected"],
    r=>[r.command_index,r.header_offset,flavor(r),r.words==null?null:r.words+" / "+(r.expected_words??"—")],r=>
    '<code>'+esc(r.command_name)+' · File offset '+esc(r.command_offset)+' · '+esc(r.command_bytes)+' bytes</code>'+
    (r.flavor_name?'<code>'+esc(r.flavor_name)+'</code>':"")+
    (r.state_offset!=null?'<code>State offset '+esc(r.state_offset)+' · '+esc(r.state_bytes)+' bytes excluded</code>':
      '<code>Stopped at offset '+esc(r.header_offset)+' · '+esc(r.remaining_bytes)+' bytes from here to command end</code>'));
}

function setupThreadReview(output,threads,render){
  if(!threads?.records?.length) return;
  const panel=output.querySelector(".threadReview"), [filter,flags]=panel.querySelectorAll("input");
  const field=render===machThreadRows?"command_index":"tid";
  const [prev,next]=panel.querySelectorAll("button"), size=10;
  let start=0;
  function show(offset){
    const key=filter.value.trim();
    const rows=threads.records.filter(r=>(!key || r[field]!=null && String(r[field])===key) && (!flags.checked || r.review));
    start=offset;
    const end=Math.min(start+size,rows.length);
    panel.querySelector(".threadNav span").textContent=rows.length?(start+1)+"–"+end+" of "+rows.length:
      render===machThreadRows?"No matching blocks":render===dumpThreadRows?"No matching threads":"No matching notes";
    prev.hidden=next.hidden=rows.length<=size;
    prev.disabled=start===0;
    next.disabled=end===rows.length;
    panel.querySelector(".threadList").innerHTML=render(rows.slice(start,end));
  }
  filter.onkeydown=e=>{if(e.key==="Enter") e.preventDefault();};
  filter.oninput=flags.onchange=()=>show(0);
  prev.onclick=()=>{show(start-size); if(prev.disabled) next.focus();};
  next.onclick=()=>{show(start+size); if(next.disabled) prev.focus();};
  show(0);
}

function captureCheckResult(data,job){
  const flat=data.segments===null;
  const explanation={
    "Matched":flat?"The input size and SHA-256 match the saved source.":"The capture SHA-256 matches the case and the saved segments agree with the decoded headers.",
    "Size differs":"The selected file has a different size. STRATA skipped hashing.",
    "SHA-256 differs":"The file size matches but the hash differs. Check the acquisition and file selection.",
    "Map differs":"The hash matches but the saved map disagrees with the decoded headers. Verify the source independently.",
    "Layout unreadable":"The hash matches but the current decoder could not read the layout. Review the capture format."
  };
  const link=fmt=>'<a download href="capture-check.'+fmt+'?job='+encodeURIComponent(job)+
    '" aria-label="Export capture check as '+fmt.toUpperCase()+'">'+fmt.toUpperCase()+'</a>';
  return '<p>'+esc(explanation[data.result] || "Unable to confirm the capture.")+'</p>'+
    '<p>Checked '+esc(data.checked_utc)+' · '+esc(data.layout)+' · '+
    (flat?'Source '+esc(String(data.source_id))+' · '+esc(data.parser_platform)+' reader':
      num(data.segments)+(data.segments===1?' segment':' segments'))+'</p>'+
    '<p>Indexed input size · '+esc(data.case_bytes)+' bytes</p><code>Indexed input SHA-256 '+coverageValue(data.case_sha256)+'</code>'+
    '<p>Capture SHA-256 · '+esc(data.capture_sha256_check)+'<br>'+
    (flat?'No indexed map. The reader choice cannot establish the host, OS or input type.':
      'Segment headers · '+esc(data.segment_check))+'</p>'+
    '<p>This check cannot establish acquisition completeness or case authenticity.</p>'+
    elfProcessResult(data.elf_process)+elfSignalResult(data.elf_signal)+elfMappingResult(data.elf_mapping,data.elf_entry)+
    dumpRegionResult(data.minidump_region)+dumpModuleResult(data.minidump_module)+
    elfThreadResult(data.elf_threads)+dumpThreadResult(data.minidump_threads)+
    machThreadResult(data.mach_threads)+captureRangeResult(data.range)+
    '<div class="mapExports"><span>Export check</span>'+link("csv")+link("json")+'</div>'+
    (flat?'<p>Reports include the saved hash and omit file paths.</p>':
      '<p>Reports include hashes and any selected coordinates. The file path is omitted.</p>');
}

function setupCaptureCheck(){
  const form=$("captureForm");
  if(!form) return;
  const toggle=form.previousElementSibling, fields=form.elements, input=fields.capture;
  const status=form.querySelector('[role="status"]'), output=form.querySelector(".captureResult");
  let job=null, busy=false, cancelled=false;

  const unavailable=new Error("Capture verification could not start. Close unused applications and try again.");
  async function post(body,route="capture-check"){
    const response=await fetch(route,{method:"POST",headers:{"X-STRATA":"1","Content-Type":"application/json"},
      body:JSON.stringify(body)});
    const reply=await response.json();
    if(response.status===503 && reply.code==="worker_unavailable") throw unavailable;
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
  const selection=$("hashSelection"), mapping=$("mappingSelection");
  const lookup=fields.elfMapping || fields.dumpRegion;
  const source=fields.elfSource;
  const recorded=()=>fields.useException?.checked?"exception":source && source.value!=="manual"?source.value:null;
  function mappingFields(){
    if(!mapping) return;
    mapping.hidden=!lookup.checked;
    mapping.disabled=busy || mapping.hidden;
    if(source){
      const fault=mapping.querySelector('input[value="fault"]');
      if(!fields.elfSignal.checked && fault.checked) source.value="manual";
      fault.disabled=fault.parentElement.hidden=!fields.elfSignal.checked;
      $("entryHelp").hidden=source.value!=="entry";
    }
    fields.mappingAddress.disabled=fields.mappingAddress.closest(".capturePick").hidden=!!recorded();
  }
  if(mapping){
    if(fields.elfSignal) fields.elfSignal.onchange=mappingFields;
    if(fields.useException) fields.useException.onchange=mappingFields;
    if(source) for(const radio of source) radio.onchange=mappingFields;
    lookup.onchange=()=>{
      mappingFields();
      if(!mapping.hidden && source) mapping.querySelector("input:checked").focus();
      else if(!mapping.hidden && !recorded()) fields.mappingAddress.focus();
    };
  }
  function reset(){
    form.reset();
    mappingFields();
    if(selection) selection.hidden=selection.disabled=true;
  }
  if(selection) fields.hashRange.onchange=()=>{
    selection.hidden=selection.disabled=!fields.hashRange.checked;
    if(!selection.hidden) fields.startByte.focus();
  };
  function working(value){
    if(selection){
      fields.hashRange.disabled=value;
      selection.disabled=value || !fields.hashRange.checked;
    }
    if(fields.elfSignal) fields.elfSignal.disabled=value;
    if(fields.elfProcess) fields.elfProcess.disabled=value;
    if(fields.elfThreads) fields.elfThreads.disabled=value;
    if(mapping){
      lookup.disabled=value;
      mapping.disabled=value || !lookup.checked;
    }
    if(fields.dumpThreads) fields.dumpThreads.disabled=value;
    if(fields.machThreads) fields.machThreads.disabled=value;
    busy=toggle.disabled=input.disabled=fields.run.disabled=fields.clear.disabled=fields.browse.disabled=value;
    fields.cancel.hidden=!value;
    fields.cancel.disabled=false;
  }
  toggle.onclick=()=>{
    form.hidden=!form.hidden;
    toggle.setAttribute("aria-expanded",String(!form.hidden));
    if(form.hidden){
      clear();
      reset();
    }else input.focus();
  };
  fields.clear.onclick=()=>{
    clear();
    reset();
    input.focus();
  };
  form.oninput=event=>{if(!output.contains(event.target)) clear();};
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
    const request={action:"start",capture:input.value};
    if(fields.elfSignal?.checked) request.elf_signal=true;
    if(fields.elfProcess?.checked) request.elf_process=true;
    if(fields.elfThreads?.checked) request.elf_threads=true;
    if(lookup?.checked){
      const key=fields.dumpRegion?"minidump_region":"elf_mapping";
      if(recorded()) request[key]=recorded();
      else{
        try{memoryNumber(fields.mappingAddress.value);}
        catch(error){
          status.classList.add("warning");
          status.textContent=error.message;
          fields.mappingAddress.focus();
          return;
        }
        request[key]=fields.mappingAddress.value;
      }
    }
    if(fields.dumpThreads?.checked) request.minidump_threads=true;
    if(fields.machThreads?.checked) request.mach_threads=true;
    if(fields.hashRange?.checked){
      try{
        const start=memoryNumber(fields.startByte.value), count=memoryNumber(fields.bytes.value);
        if(!count || count>67108864n || start+count>1n<<64n)
          throw new RangeError("Choose 1 to 67,108,864 bytes within 64 bits.");
        request.selection={[fields.axis.value]:fields.startByte.value,length:fields.bytes.value};
        if(fields.wholeRange.checked) request.selection.whole_range=true;
      }catch(error){
        status.classList.add("warning");
        status.textContent=error.message;
        return;
      }
    }
    working(true);
    cancelled=false;
    fields.cancel.focus();
    status.textContent="Checking the saved source…";
    try{
      let state=await post(request);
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
        status.textContent=state.result.result==="Matched"?
          (state.result.segments===null?"File size and SHA-256 matched.":"Capture and map matched."):state.result.result+".";
        const process=state.result.elf_process;
        if(process) status.textContent+=" Process review · "+process.status+".";
        const signal=state.result.elf_signal;
        if(signal) status.textContent+=signal.status==="Recorded"?" Signal fields available.":" Signal review · "+signal.status+".";
        if(state.result.elf_entry) status.textContent+=" Program entry · "+state.result.elf_entry.status+".";
        if(state.result.elf_mapping) status.textContent+=" File mapping · "+state.result.elf_mapping.status+".";
        const region=state.result.minidump_region;
        if(region) status.textContent+=" Minidump region · "+(region.review || region.status)+".";
        const module=state.result.minidump_module;
        if(module && region?.address) status.textContent+=" Module range · "+(module.review || module.status)+".";
        const threads=state.result.elf_threads || state.result.minidump_threads || state.result.mach_threads;
        if(threads) status.textContent+=" Thread review · "+threads.status+".";
        const coverage=state.result.range?.coverage;
        if(coverage) status.textContent+=" Range coverage · "+coverage+".";
        status.classList.toggle("warning",state.result.result!=="Matched" || !!coverage && coverage!=="Complete");
        output.innerHTML=captureCheckResult(state.result,job);
        const journal=output.querySelector("[data-journal-pid]");
        if(journal) journal.onclick=()=>{
          if($("traceRun").disabled){
            status.textContent="Finish the current investigation before preparing a new search.";
            return;
          }
          $("combined").click();
          $("combinedControls").open=true;
          $("investigation").querySelector("details").open=true;
          const mode=$("traceMode"), value=$("traceValue");
          mode.value="linux-coredumps";
          mode.dispatchEvent(new Event("change",{bubbles:true}));
          $("traceStart").value=$("traceEnd").value="";
          value.value="PID "+process.pr_pid;
          value.focus();
          value.scrollIntoView({block:"center"});
        };
        setupThreadReview(output,threads,state.result.mach_threads?machThreadRows:
          state.result.minidump_threads?dumpThreadRows:elfThreadRows);
        output.hidden=false;
      }else throw new Error("Incomplete");
    }catch(error){
      clear();
      status.classList.add("warning");
      status.textContent=cancelled?"Verification cancelled. No report saved.":
        error===unavailable?unavailable.message:
        "Verification unavailable. Check the local file, saved source, range limits and any active verification.";
    }finally{
      working(false);
      if(document.activeElement===fields.cancel || document.activeElement===document.body) fields.run.focus();
    }
  };
  window.addEventListener("pagehide",()=>{
    cancelled=true;
    if(job) fetch("capture-check",{method:"POST",keepalive:true,
      headers:{"X-STRATA":"1","Content-Type":"application/json"},body:JSON.stringify({action:"clear",job})}).catch(()=>{});
    reset();
    job=null;
    output.hidden=true;
    output.replaceChildren();
    status.textContent="";
  });
}
