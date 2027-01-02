"use strict";

function machCommandLines(row){
  if(row.command_index==null) return [];
  const flags=Number(row.segment_flags);
  const names=[flags&1?"SG_HIGHVM":"",flags&4?"SG_NORELOC":""].filter(Boolean);
  const title=["LC_SEGMENT_64"];
  if(row.region_command_index==null) title.push("Command index "+row.command_index);
  return [title,["Flags "+row.segment_flags,...names],
    ["Declared file offset "+row.declared_file_offset,row.declared_file_bytes+(row.declared_file_bytes==="1"?" byte":" bytes")]];
}

function machCommandHTML(row){
  if(row.command_index==null) return "";
  const lines=machCommandLines(row).map(parts=>"<code>"+
    parts.map(value=>"<bdi>"+esc(value)+"</bdi>").join(" · ")+"</code>");
  return '<section class="machCommand">'+lines.join("")+'</section>';
}

function machProtectionLines(row){
  if(row.initprot==null) return [];
  return ["Initial · "+(row.initial_rwx || "Unresolved")+" · "+row.initprot,
          "Maximum · "+(row.maximum_rwx || "Unresolved")+" · "+row.maxprot];
}

function segmentProtection(row){
  if(row.permissions) return '<code>ELF flags '+esc(row.permissions)+' · p_paddr '+esc(row.p_paddr)+' (recorded only)</code>';
  return machProtectionLines(row).map(text=>'<code>'+esc(text)+'</code>').join("")+
    (row.protection_warning?'<p class="warning">'+esc(row.protection_warning)+'</p>':"");
}

function machProtectionNote(coverage){
  if(!coverage.Layout?.startsWith("Mach-O core")) return "";
  if(!coverage["Mach-O protections"]) return '<p>Segment protections were not indexed in this case.</p>';
  return '<p>Mach-O header protections · initprot and maxprot. Verify actual access and execution separately.</p>'+
    (coverage["Mach-O command index SHA-256"]?"":"<p>Command inventory unavailable. Import into a new case for file coverage.</p>");
}

$("families").addEventListener("click",async event=>{
  const button=event.target.closest("button[data-map]");
  if(!button) return;
  const panel=button.closest(".memoryMap"), toggle=panel.firstElementChild, rows=panel.lastElementChild;
  const form=panel.querySelector(".mapLookup");
  if(panel.hasAttribute("aria-busy")) return;
  if(button===toggle && !rows.hidden){
    toggle.setAttribute("aria-expanded","false");
    form.hidden=true;
    form.reset();
    form.inventory=null;
    clearMemoryRange(form);
    rows.hidden=true;
    return;
  }
  const locateException=button.dataset.exception, revision=form.revision;
  const initialFocus=document.activeElement;
  panel.setAttribute("aria-busy","true");
  try {
    if(button.dataset.fileScope){
      const route={dump:"dump-file",lime:"lime-file",mach:"mach-file",elf:"elf-file",minidump:"minidump-file"}[button.dataset.core];
      rows.innerHTML=coreFileHTML(await api(route,{scope:button.dataset.fileScope,offset:button.dataset.map}));
      return;
    }
    if(button.dataset.gaps){
      rows.innerHTML=memoryGapHTML(await api("memory-gaps",{scope:button.dataset.gaps,offset:button.dataset.map}));
      return;
    }
    const {segments,total,offset,coverage}=await api("memory-map",{offset:button.dataset.map});
    if(locateException && (coverage.ExceptionStream?.status!=="Recorded" || coverage.ExceptionStream.address!==locateException))
      throw new Error("Exception address changed.");
    const header=memoryOffsetLabel(coverage);
    const end=offset+segments.length;
    const page=(label,start)=>'<button type="button" data-map="'+start+'">'+label+'</button>';
    const count=segments.length===1?"Segment "+num(end):"Segments "+num(offset+1)+"–"+num(end);
    rows.innerHTML=memoryMapCheck(coverage)+'<p tabindex="-1" role="status">'+count+" of "+num(total)+
      ' · Address ends are inclusive. File offsets are decimal.'+
      (coverage.Layout.startsWith("ELF32 core")?' ELF32 virtual addresses end at 0xffffffff.':'')+'</p>'+
      (coverage["Bitmap bits"]!=null?
       '<p>One bit per 4096-byte page. Bit 0 is the least significant. Clear bits have no stored bytes. '+
       'Offsets and start bits cite the first page in each run.</p>':
       coverage["Dump signature"]==="PAGEDU64"?
       '<p>Physical page runs in descriptor order · 4096 bytes per page. Gaps have no captured bytes.</p>':'')+
      machProtectionNote(coverage)+
      '<div class="mapExports"><span>Export all segments</span>'+
      '<a download href="memory-map.csv" aria-label="Export all segments as CSV">CSV</a>'+
      '<a download href="memory-map.json" aria-label="Export all segments as JSON">JSON</a></div>'+
      '<button type="button" data-map="0" data-gaps="all">Review address gaps</button>'+
      (coverage["Dump signature"]==="PAGEDU64"?'<button type="button" data-map="0" data-file-scope="all" data-core="dump">Review dump file coverage</button>':
       coverage.Layout==="LiME v1"?'<button type="button" data-map="0" data-file-scope="all" data-core="lime">Review LiME file coverage</button>':
       coverage["PT_NOTE index SHA-256"]?'<button type="button" data-map="0" data-file-scope="all" data-core="elf">Review ELF file coverage</button>':
       coverage["Minidump directory SHA-256"]?'<button type="button" data-map="0" data-file-scope="all" data-core="minidump">Review minidump file coverage</button>':
       coverage.Layout.startsWith("Minidump")?'<p>Stream directory unavailable. Import into a new case for file coverage.</p>':
       coverage["Mach-O command index SHA-256"]?'<button type="button" data-map="0" data-file-scope="all" data-core="mach">Review Mach-O file coverage</button>':"")+
      (offset?page("Previous",Math.max(0,offset-25)):"")+(end<total?page("Next",end):"")+
      elfLoadNote(coverage)+
      segments.map(r=>'<article><strong>Segment '+esc(String(r.segment))+'</strong>'+
        '<code>'+esc(r.address_start)+' – '+esc(r.address_end)+'</code>'+
        dumpRunLines(r)+elfLoadLines(r)+machCommandHTML(r)+
        segmentProtection(r)+
        '<p>'+header+' '+esc(r.header_offset)+' · '+esc(r.missing_bytes)+' unbacked bytes</p>'+
        (r.file_offset==null?'<p>No bytes in file</p>':
         '<p>File offset '+esc(r.file_offset)+' · '+esc(r.file_bytes)+(r.file_bytes==="1"?' byte':' bytes')+'</p>'+
         '<code>Starts at '+esc(r.mapped_start)+(r.high_vm && r.command_index==null?' · SG_HIGHVM':'')+'</code>')+
        '</article>').join("");
  } catch {
    form.inventory=null;
    clearMemoryRange(form);
    rows.innerHTML='<p role="alert" tabindex="-1">Unable to read the segment map. Verify the case.</p>';
  } finally {
    panel.removeAttribute("aria-busy");
    toggle.setAttribute("aria-expanded","true");
    rows.hidden=false;
    form.hidden=!!rows.querySelector('[role="alert"]');
    // Replacing a focused navigation button leaves focus on the body. If the
    // analyst moved to another control during the request, keep them there.
    if(document.activeElement===initialFocus || document.activeElement===document.body){
      if((button===toggle || locateException) && !form.hidden) form.elements.byte.focus();
      else rows.querySelector("[tabindex]").focus();
    }
    if(locateException && !form.hidden && revision===form.revision){
      form.elements.by.value="address";
      form.elements.byte.value=locateException;
      form.elements.count.value="1";
      form.inventory=null;
      form.requestSubmit();
    }
  }
});

function memoryOffsetLabel(coverage){
  if(coverage["Bitmap bits"]!=null) return "Bitmap byte offset";
  return coverage["Directory entry offset"]!=null || coverage["Run table offset"]!=null?"Descriptor offset":"Header offset";
}

function dumpRunLines(row){
  if(row.base_page==null) return "";
  const bit=row.bitmap_bit==null?"":"<code>Start bit "+esc(row.bitmap_bit)+"</code>";
  return "<code>Run base page "+esc(row.base_page)+" · Pages "+esc(row.page_count)+"</code>"+bit;
}

function elfLoadNote(coverage){
  if(!/^ELF(32|64) core/.test(coverage.Layout)) return "";
  if(coverage["ELF table offset"]==null) return "<p>Program header indices and alignment were not indexed in this case. Note locations are unavailable.</p>";
  return "<p>ELF header indices start at 0 and include non-load entries. Segment numbers start at 1 and count loads only. "+
    "A recorded p_offset alone does not establish file backing.</p>"+
    (coverage["PT_NOTE index SHA-256"]?"":"<p>Note locations were not indexed. Import into a new case for file coverage.</p>");
}

function dumpFileReference(row){
  if(row.segment==null) return "";
  if(row.kind==="Run descriptor") return "For segment "+row.segment;
  const ref=row.bitmap_bit==null?"Descriptor at "+row.header_offset:
    "Bitmap byte "+row.header_offset+" · Bit "+row.bitmap_bit;
  return "Segment "+row.segment+" · "+ref;
}

function coreFileHTML(data){
  const {coverage,scope,total,offset,intervals}=data, end=offset+intervals.length;
  const mach=coverage.Layout?.startsWith("Mach-O core"), mini=coverage.Layout?.startsWith("Minidump");
  const lime=coverage.Layout==="LiME v1", dump=coverage["Dump signature"]==="PAGEDU64";
  const format=dump?"dump":lime?"lime":mini?"minidump":mach?"mach":"elf";
  const title=dump?"Windows dump":lime?"LiME":mini?"Minidump":mach?"Mach-O":"ELF";
  const filters=dump?{all:"All bytes",outside:"Outside pages",
    index:coverage["Dump type"]===1?"Run descriptors":"Page bitmap",pages:"Page data"}:
    lime?{all:"All bytes",headers:"Headers",data:"Range data"}:
    mini?{all:"All bytes",outside:"Outside memory",directory:"Directory",streams:"Stream spans",
    memory:"Memory data",unclassified:"Unclassified"}:mach?{all:"All bytes",outside:"Outside segments",commands:"Commands",notes:"Note data",
    loads:"Segment data",unclassified:"Unclassified"}:
    {all:"All bytes",outside:"Outside loads",notes:"Notes",loads:"Loads",unclassified:"Unclassified"};
  const btn=(key,label,start,filter=false)=>'<button type="button" data-map="'+start+'" data-core="'+format+'" data-file-scope="'+esc(key)+
    '"'+(filter?' aria-pressed="'+(key===scope)+'"':'')+'>'+label+'</button>';
  const download=fmt=>'<a download href="'+format+'-file.'+fmt+'?scope='+encodeURIComponent(scope)+
    '" aria-label="Export matching file regions as '+fmt.toUpperCase()+'">'+fmt.toUpperCase()+'</a>';
  const headers=["File region","First offset","Last offset","Bytes",
    lime || dump?"Physical addresses":mini?"Entry index · offset":mach?"Command index · offset":"Header index · offset"];
  if(mach || mini) headers.push("Reference");
  const cell=(i,value)=>'<td'+(value==="—"?' class="noValue"':'')+'><span aria-hidden="true">'+headers[i]+'</span><bdi>'+esc(value)+'</bdi></td>';
  const rows=intervals.map(r=>{
    const index=r.directory_index??r.command_index??r.program_header_index;
    const physical=r.mapped_start?r.mapped_start+(r.mapped_end===r.mapped_start?"":" – "+r.mapped_end):"—";
    const citation=lime || dump?physical:index==null?"—":index+" · "+(r.directory_offset??r.command_offset??r.header_offset);
    const label=dump?dumpFileReference(r):
      lime?(r.mapped_start?"Segment "+r.segment+" · Header at "+r.header_offset:"For segment "+r.segment):
      r.segment!=null?"Segment "+r.segment+(r.high_vm?" · SG_HIGHVM":"")+
      (mini?" · Descriptor "+r.descriptor_offset:""):r.stream_type!=null?"Type "+r.stream_type:"";
    const length=r.stream_bytes??r.declared_file_bytes;
    const reference=r.mapped_start?"VA "+r.mapped_start+" – "+r.mapped_end:
      mini && r.kind!=="Directory entry"?r.stream_name??"—":
      length==="0"?"No stored bytes":
      ["LC_NOTE","LC_SEGMENT_64","Directory entry"].includes(r.kind)?
        "File offset "+(r.stream_offset??r.declared_file_offset)+" · "+length+(length==="1"?" byte":" bytes"):"—";
    return '<tr><th scope="row">'+esc(r.kind)+(label?'<small>'+esc(label)+'</small>':"")+'</th>'+
      cell(1,r.file_offset)+cell(2,r.file_end)+cell(3,r.bytes)+cell(4,citation)+(mach || mini?cell(5,reference):"")+'</tr>';
  }).join("");
  const empty=!lime && coverage[mini?"Empty minidump streams":mach?"Empty LC_NOTE commands":"Empty PT_NOTE headers"];
  const note=dump?"Only stored page data maps to physical memory. "+
    (coverage["Dump type"]===1?"Descriptors identify page runs.":"Clear bits have no stored pages. Alignment contents are unknown."):
    lime?"Each 32-byte header describes the following range. Only range data maps to physical memory.":
    mini?"Entry indexes start at zero. Stream names reflect declared types. Only memory data maps to virtual addresses (VA).":
    mach?"Only segment data maps to virtual addresses (VA). Thread state and note contents are excluded.":
    "Only PT_LOAD bytes map to virtual memory. Note contents are excluded.";
  const range=intervals.length===1?"Region "+num(end):"Regions "+num(offset+1)+"–"+num(end);
  const count=total===intervals.length?num(total)+(total===1?" region":" regions"):range+" of "+num(total);
  const amount=scope==="all"?esc(data.file_size)+" bytes":esc(data.total_bytes)+" of "+esc(data.file_size)+" bytes"+
    (total>intervals.length?" across all matches":"");
  return '<section class="coreFile" aria-label="'+title+' file coverage">'+
    '<div class="coreToolbar"><button type="button" data-map="0">Back to segments</button>'+
    '<div class="mapExports"><span>Export matches</span>'+download("csv")+download("json")+'</div></div>'+
    '<p tabindex="-1" role="status"><strong>'+title+' file coverage · '+esc(filters[scope])+'</strong> · '+
    (total?count+" · "+amount:"No matching file regions")+'</p>'+
    '<div role="group" aria-label="File region filter">'+Object.entries(filters).map(([k,label])=>btn(k,label,0,true)).join("")+'</div>'+
    '<p>Decimal file offsets are inclusive. '+note+
    (empty?(mini?" Empty streams · ":mach?" Empty LC_NOTE commands · ":" Empty PT_NOTE headers · ")+num(empty)+".":"")+'</p>'+
    (lime || dump?memoryMapCheck(coverage):"")+
    (rows?'<table class="'+format+'" aria-label="'+title+' file regions in file order"><thead><tr>'+
      headers.map(h=>'<th scope="col">'+h+'</th>').join("")+'</tr></thead><tbody>'+rows+'</tbody></table>':"")+
    (offset?btn(scope,"Previous regions",Math.max(0,offset-data.page_size)):"")+(end<total?btn(scope,"Next regions",end):"")+
    '</section>';
}

function elfLoadLines(row){
  if(row.program_header_index==null) return "";
  return "<code>PT_LOAD · Header index "+esc(String(row.program_header_index))+"</code>"+
    "<code>Recorded p_offset "+esc(row.p_offset)+"</code><code>p_align "+esc(row.p_align)+"</code>";
}

function memoryMapCheck(coverage){
  return coverage["Map check"]==="Checksum matched"?
    "<p><strong>Map checksum matched.</strong> The saved index matches its import checksum. Verify the original capture separately.</p>":
    "<p><strong>Structure only.</strong> This case has no saved map checksum. Verify the original capture separately.</p>";
}

function memoryGapHTML(data){
  const {coverage,scope,offset,intervals,total}=data;
  const end=offset+intervals.length, role=coverage["Address role"];
  const labels={all:"All gaps",between:"Between segments",unbacked:"Unbacked"};
  const button=(kind,label,index,filter=false)=>'<button type="button" data-map="'+index+
    '" data-gaps="'+esc(kind)+'"'+(filter?' aria-pressed="'+(kind===scope)+'"':'')+'>'+label+'</button>';
  const offsetName=data.offset_kind==="bitmap byte"?"bitmap byte":data.offset_kind==="descriptor"?"descriptor":"header";
  const cite=(n,pos,index)=>"Segment "+esc(n)+" · "+offsetName+" offset "+esc(pos)+
    (index==null?"":" · Command index "+esc(String(index)));
  const link=fmt=>'<a download href="memory-gaps.'+fmt+'?scope='+encodeURIComponent(scope)+
    '" aria-label="Export matching gaps as '+fmt.toUpperCase()+'">'+fmt.toUpperCase()+'</a>';
  return '<p tabindex="-1" role="status"><strong>'+esc(labels[scope])+'</strong> · '+
    (total?num(offset+1)+"–"+num(end)+" of "+num(total)+" · "+esc(data.total_bytes)+(data.total_bytes==="1"?" byte":" bytes")+" across all matches":
      "No matching intervals")+'</p>'+
    (data.offset_kind==="bitmap byte"?
     '<p>Clear bits appear under Unbacked. Every bit belongs to a segment, including omitted pages. '+
     'Byte offsets are decimal and start bits count from the least significant bit.</p>':
     '<p>Address ends are inclusive. Header and descriptor offsets are decimal. '+
     'Space between segments may be unused. Unbacked addresses are declared but have no stored bytes.</p>')+
    '<button type="button" data-map="0">Back to segments</button>'+
    '<div role="group" aria-label="Gap type">'+Object.entries(labels).map(([key,label])=>button(key,label,0,true)).join("")+'</div>'+
    '<div class="mapExports"><span>Export matching gaps</span>'+link("csv")+link("json")+'</div>'+
    (offset?button(scope,"Previous gaps",offset-10):"")+(end<total?button(scope,"Next gaps",end):"")+
    intervals.map(row=>'<article><strong>'+esc(labels[row.kind])+'</strong> · '+esc(row.bytes)+
      (row.bytes==="1"?" byte":" bytes")+'<code>'+esc(role)+" "+esc(row.address_start)+" – "+esc(row.address_end)+'</code>'+
      (row.kind==="between"?'<p>After '+cite(row.previous_segment,row.previous_header_offset,row.previous_command_index)+'</p><p>Before '+
       cite(row.next_segment,row.next_header_offset,row.next_command_index)+'</p>':'<p>'+cite(row.segment,row.header_offset)+'</p>')+
      dumpRunLines(row)+machCommandHTML(row)+
      '</article>').join("");
}

function memoryMapControls(coverage){
  const role=coverage["Address role"], exception=coverage.ExceptionStream;
  const locate=exception?.status==="Recorded" && /^0x[0-9a-f]{1,16}$/.test(exception.address)?
    '<button type="button" data-map="0" data-exception="'+esc(exception.address)+'">Locate exception byte</button>':"";
  return '<section class="memoryMap"><button type="button" aria-expanded="false" data-map="0">Review segments</button>'+locate+
    '<form class="mapLookup" hidden autocomplete="off"><fieldset><legend>Locate a byte or range</legend>'+
    '<label><input type="radio" name="by" value="address" checked> '+esc(role)+'</label>'+
    '<label><input type="radio" name="by" value="offset"> File offset</label></fieldset>'+
    '<div><label>Start<input name="byte" required maxlength="20" spellcheck="false" placeholder="Decimal or 0x hex"></label>'+
    '<label>Byte count<input name="count" maxlength="20" spellcheck="false" placeholder="1"></label>'+
    '<button type="submit">Locate</button></div><p>Leave the count blank for a single byte. Ends are inclusive.</p>'+
    '<output role="status"></output><section class="mapSelection" hidden aria-label="Range coverage"></section>'+
    '</form><div hidden></div></section>'+captureCheckControls(role,coverage);
}

function memoryNumber(raw){
  if(typeof raw!=="string" || !/^(?:0[xX][0-9a-fA-F]{1,16}|[0-9]{1,20})$/.test(raw))
    throw new RangeError("Enter a decimal number or hexadecimal with 0x.");
  const value=BigInt(raw);
  if(value>=1n<<64n) throw new RangeError("Value exceeds 64 bits.");
  return value;
}

// Walk two ordered lists once. A command referring to a segment is itself unmapped.
function splitCoreSelection(parts,regions){
  const selected=[], mini="directory_index" in regions[0], physical=["LiME header","Dump header"].includes(regions[0].kind);
  let i=0;
  for(const part of parts){
    let start=BigInt(part.file_offset);
    const end=BigInt(part.file_end);
    while(start<=end){
      while(i<regions.length && BigInt(regions[i].file_end)<start) i++;
      const r=part.status==="Outside capture"?null:regions[i];
      let last=end;
      if(part.status!=="Outside capture"){
        if(!r || BigInt(r.file_offset)>start) throw new RangeError("Incomplete file region coverage.");
        if(BigInt(r.file_end)<end) last=BigInt(r.file_end);
        if(r.mapped_start!=null){
          if(r.segment!==part.segment || last!==end || start!==BigInt(part.file_offset))
            throw new RangeError("Inconsistent mapped file region.");
        } else if(part.segment!=null) throw new RangeError("Unexpected mapping outside segment data.");
      }
      selected.push({...part,file_offset:String(start),file_end:String(last),bytes:String(last-start+1n),
        region_kind:r?.kind??null,region_offset:r?.file_offset??null,region_end:r?.file_end??null,
        region_command_index:r?.command_index??null,region_program_header_index:r?.program_header_index??null,
        region_header_offset:r?.directory_offset??r?.command_offset??r?.header_offset??null,
        ...(physical?{region_segment:r?.segment??null}:{}),
        ...(mini?{region_directory_index:r?.directory_index??null,region_stream_type:r?.stream_type??null}:{})});
      start=last+1n;
    }
  }
  return selected;
}

// Mirror memory_layout.lookup locally. Split at boundaries without visiting individual bytes.
function memoryRange(map,by,raw,count){
  const address=by==="address", start=memoryNumber(raw), stop=start+memoryNumber(count);
  if(stop<=start || stop>1n<<64n) throw new RangeError("Enter a positive byte count that stays within 64 bits.");
  if(address && map.coverage?.Layout?.startsWith("ELF32 core") && stop>1n<<32n)
    throw new RangeError("ELF32 virtual addresses must stay within 0x0–0xffffffff.");
  const intervals=[], parts=[], gap=address?"Outside declared ranges":"Outside file-backed segments";
  const hex=n=>"0x"+n.toString(16);
  function include(lo,hi,status,row){
    if(hi>lo && lo<stop && hi>start) intervals.push({lo:lo<start?start:lo,hi:hi>stop?stop:hi,status,row});
  }
  for(const row of map.segments){
    const n=BigInt(row.file_bytes);
    if(!address){
      if(n) include(BigInt(row.file_offset),BigInt(row.file_offset)+n,"File-backed",row);
      continue;
    }
    const lo=BigInt(row.address_start), hi=BigInt(row.address_end)+1n;
    const base=n?BigInt(row.mapped_start):lo;
    include(lo,base,"Unbacked",row);
    include(base,base+n,"File-backed",row);
    include(base+n,hi,"Unbacked",row);
  }
  if(!address) include(BigInt(map.file_size),1n<<64n,"Outside capture");
  let cursor=start, stored=0n;
  function append(end,status,row){
    const n=end-cursor;
    let addr=address?cursor:null, file=address?null:cursor;
    if(status==="File-backed"){
      const base=BigInt(row.mapped_start), pos=BigInt(row.file_offset);
      const delta=cursor-(address?base:pos);
      addr=base+delta;
      file=pos+delta;
      stored+=n;
    }
    parts.push({status,bytes:String(n),address_start:addr==null?null:hex(addr),
      address_end:addr==null?null:hex(addr+n-1n),file_offset:file==null?null:String(file),
      file_end:file==null?null:String(file+n-1n),segment:row?.segment??null,
      header_offset:row?.header_offset??null,high_vm:row?.high_vm??null,
      p_paddr:row?.p_paddr??null,permissions:row?.permissions??null,
      ...(map.coverage["Mach-O protections"]?{
        initprot:row?.initprot??null,maxprot:row?.maxprot??null,
        initial_rwx:row?.initial_rwx??null,maximum_rwx:row?.maximum_rwx??null,
        protection_warning:row?.protection_warning??null}:{}),
      ...(map.segments[0]?.command_index!=null?{
        command_index:row?.command_index??null,segment_flags:row?.segment_flags??null,
        declared_file_offset:row?.declared_file_offset??null,declared_file_bytes:row?.declared_file_bytes??null}:{}),
      ...(map.segments[0]?.base_page!=null?{
        base_page:row?.base_page??null,page_count:row?.page_count??null}:{}),
      ...(map.segments[0]?.bitmap_bit!=null?{bitmap_bit:row?.bitmap_bit??null}:{}),
      ...(map.segments[0]?.program_header_index!=null?{
        program_header_index:row?.program_header_index??null,p_offset:row?.p_offset??null,p_align:row?.p_align??null
      }:{})});
    cursor=end;
  }
  intervals.sort((a,b)=>a.lo<b.lo?-1:a.lo>b.lo?1:0);
  for(const {lo,hi,status,row} of intervals){
    if(lo<cursor) throw new RangeError("Ambiguous segment map. Verify the case.");
    if(lo>cursor) append(lo,gap);
    append(hi,status,row);
  }
  if(cursor<stop) append(stop,gap);
  const selected=!address && map.file_regions?.length?splitCoreSelection(parts,map.file_regions):parts;
  const format=address?hex:String;
  return {source:map.source,sha256:map.sha256,file_size:map.file_size,coverage:map.coverage,total:map.total,
    selection:{axis:address?"address":"file_offset",start:format(start),end:format(stop-1n),
      requested_bytes:String(stop-start),file_backed_bytes:String(stored)},continuity:memoryContinuity(selected),parts:selected};
}

function memoryContinuity(parts){
  // Positions are one-based in the UI and exports. Keep 64-bit coordinates exact.
  const omitted={"Unbacked":0n,"Outside declared ranges":0n,"Outside file-backed segments":0n,"Outside capture":0n};
  let runs=0, length=0n, longest=0n, runStart=null, previous=null;
  let firstGap=null, firstJump=null, longestStart=null, longestEnd=null;
  for(const [index,part] of parts.entries()){
    const number=index+1, size=BigInt(part.bytes);
    if(part.status!=="File-backed"){
      omitted[part.status]+=size;
      firstGap??=number;
      previous=null;
      continue;
    }
    if(!previous || BigInt(previous.address_end)+1n!==BigInt(part.address_start) ||
       BigInt(previous.file_end)+1n!==BigInt(part.file_offset)){
      if(previous) firstJump??=number;
      runs++;
      runStart=number;
      length=0n;
    }
    length+=size;
    if(length>longest){
      longest=length;
      longestStart=runStart;
      longestEnd=number;
    }
    previous=part;
  }
  return {mapping:!runs?"Unmapped":firstGap?"Partial":runs>1?"Split":"Contiguous",
    mapped_runs:runs,longest_run_bytes:String(longest),longest_start_part:longestStart,longest_end_part:longestEnd,
    first_unmapped_part:firstGap,first_jump_part:firstJump,unbacked_bytes:String(omitted.Unbacked),
    outside_declared_bytes:String(omitted["Outside declared ranges"]),
    outside_segments_bytes:String(omitted["Outside file-backed segments"]),
    outside_capture_bytes:String(omitted["Outside capture"])};
}

function memoryContinuityHTML(data){
  const c=data.continuity, axis=data.selection.axis==="address"?"file offset":"address";
  const messages={Contiguous:"Addresses and file offsets advance together across the entire selection.",
    Split:"All bytes are mapped, but the "+axis+" jumps between parts.",
    Partial:"Only some selected bytes map to both an address and a file offset.",
    Unmapped:"No selected byte maps to both an address and a file offset."};
  const bytes=n=>esc(n)+(n==="1"?" byte":" bytes");
  const missing=[["Unbacked",c.unbacked_bytes],["Outside declared ranges",c.outside_declared_bytes],
    ["Outside file-backed segments",c.outside_segments_bytes],["Outside capture",c.outside_capture_bytes]];
  const jump=(label,n)=>n?'<button type="button" data-jump="'+n+'">'+label+' · <span>Part '+num(n)+'</span></button>':"";
  const span=!c.mapped_runs?"":c.longest_start_part===c.longest_end_part?"Part "+num(c.longest_start_part):
    "Parts "+num(c.longest_start_part)+"–"+num(c.longest_end_part);
  return '<section class="mapContinuity"><strong>'+esc(c.mapping)+' mapping</strong><p>'+messages[c.mapping]+'</p>'+
    (c.mapped_runs>0 && c.mapping!=="Contiguous"?'<p>'+num(c.mapped_runs)+(c.mapped_runs===1?" mapped run":" mapped runs")+
      ' · Longest '+bytes(c.longest_run_bytes)+' · '+span+'</p>':"")+
    (c.mapping==="Partial" || c.mapping==="Split"?"<p>A run spans consecutive addresses and file offsets.</p>":"")+
    missing.filter(([,n])=>n!=="0").map(([label,n])=>'<p>'+label+' · '+bytes(n)+'</p>').join("")+
    '<span>'+jump("First unmapped",c.first_unmapped_part)+jump("First "+axis+" jump",c.first_jump_part)+
    (c.longest_start_part>1?jump("Longest run",c.longest_start_part):"")+'</span></section>';
}

function dumpBitmapPages(map,pos){
  const first=(pos-BigInt(map.coverage["Bitmap offset"]))*8n;
  if(first<0n || first>=BigInt(map.coverage["Bitmap bits"])) return [];
  const size=BigInt(map.coverage["Page bytes"]), pages=[];
  for(const run of map.segments){
    const base=BigInt(run.base_page);
    if(base>=first+8n) break;
    const end=base+BigInt(run.page_count);
    for(let page=base>first?base:first;page<end && page<first+8n;page++){
      pages.push({bit:String(page-first),page:String(page),address:"0x"+(page*size).toString(16),
        offset:run.file_offset==null?null:String(BigInt(run.file_offset)+(page-base)*size)});
    }
  }
  return pages;
}

function showBitmapPages(output,pages){
  for(const p of pages){
    const row=document.createElement("span"), info=document.createElement("span"), status=document.createElement("span");
    row.className="bitmapPage";
    info.textContent="Bit "+p.bit+" · Page "+p.page+"\n"+p.address;
    status.textContent=p.offset==null?"Omitted":"File offset\n"+p.offset;
    row.append(info,status);
    output.append(row);
  }
}

function memoryByte(map,by,raw){
  try {
    const [p]=memoryRange({...map,file_regions:null},by,raw,"1").parts, label="Segment "+p.segment+" · "+
      (p.program_header_index!=null?"Header index "+p.program_header_index+" · ":"");
    const extra=[...machCommandLines(p).map(parts=>parts.join(" · ")),...machProtectionLines(p)];
    if(p.command_index!=null) extra[0]+=" at offset "+p.header_offset;
    if(p.protection_warning) extra.push(p.protection_warning);
    const separator=p.command_index==null?" · ":"\n";
    const suffix=extra.length?separator+extra.join(separator):"";
    const pos=by==="offset"?BigInt(p.file_offset):null;
    const r=pos==null?null:map.file_regions?.find(row=>BigInt(row.file_offset)<=pos && pos<=BigInt(row.file_end));
    if(r && map.coverage["Dump signature"]==="PAGEDU64"){
      const bounds=r.kind+" · File offsets "+r.file_offset+"–"+r.file_end;
      const target=r.mapped_start?"Physical address "+p.address_start+" · File offset "+p.file_offset:
        "No physical address for these bytes.";
      if(r.kind==="Page bitmap")
        return "Bitmap byte "+pos+" · No physical address\nPage starts · Least significant bit first";
      return [bounds,dumpFileReference(r),target].filter(Boolean).join("\n");
    }
    if(r?.kind==="LiME header"){
      const base=BigInt(r.header_offset);
      const [name,first,last]=map.lime_fields.find(([,a,b])=>base+BigInt(a)<=pos && pos<=base+BigInt(b));
      return "LiME header for segment "+r.segment+" · File offsets "+r.file_offset+"–"+r.file_end+
        "\n"+name+" field · File offsets "+(base+BigInt(first))+"–"+(base+BigInt(last))+
        "\nNo physical address for header bytes.";
    }
    const command=r?.kind==="Range data"?" · Header offset "+r.header_offset:
      r?.directory_index!=null?" · Entry index "+r.directory_index+" at offset "+r.directory_offset+
      " · Type "+r.stream_type+(r.stream_name?" · "+r.stream_name:""):r?.command_index==null?"":" · Command index "+r.command_index+" at offset "+r.command_offset;
    if(p.status==="File-backed")
      return label+map.coverage["Address role"]+" "+p.address_start+" · File offset "+p.file_offset+(p.command_index==null?command:"")+suffix;
    if(r && p.status==="Outside file-backed segments")
      return r.kind+" · File offsets "+r.file_offset+"–"+r.file_end+command+
        (r.program_header_index==null?"":" · Header index "+r.program_header_index+" at offset "+r.header_offset)+
        " · No virtual address.";
    return p.status==="Unbacked"?label+"Unbacked. No file offset for this address."+suffix:p.status+".";
  } catch(error){
    if(error instanceof RangeError) return error.message;
    throw error;
  }
}

function memoryRangeCSV(data){
  const common={source:data.source,sha256:data.sha256,file_size:data.file_size,layout:data.coverage.Layout,
    address_role:data.coverage["Address role"],...data.selection,...data.continuity};
  common.map_check=data.coverage["Map check"];
  common.map_sha256=data.coverage["Map SHA-256"];
  if(data.coverage["Mach-O command index SHA-256"]) common.command_index_sha256=data.coverage["Mach-O command index SHA-256"];
  if(data.coverage["Minidump directory SHA-256"]) common.directory_sha256=data.coverage["Minidump directory SHA-256"];
  if(data.coverage.SystemInfoStream) common.system_info_json=JSON.stringify(data.coverage.SystemInfoStream);
  if(data.coverage.MiscInfoStream) common.misc_info_json=JSON.stringify(data.coverage.MiscInfoStream);
  if(data.coverage.ExceptionStream) common.exception_json=JSON.stringify(data.coverage.ExceptionStream);
  const lines=[Object.keys({...common,part_number:1,...data.parts[0]}).join(",")];
  for(const [i,part] of data.parts.entries()) lines.push(Object.values({...common,part_number:i+1,...part}).map(localCSVCell).join(","));
  return "\ufeff"+lines.join("\r\n")+"\r\n";
}

function downloadMemoryRange(data,format,controls){
  const csv=format==="csv", text=csv?memoryRangeCSV(data):JSON.stringify(data,null,2)+"\n";
  downloadLocal("memory-range",format,text,controls);
}

function coreRegionCitation(p){
  if(!p.region_kind) return "";
  const index=p.region_directory_index??p.region_command_index??p.region_program_header_index;
  const kind=p.region_directory_index!=null?"Entry ":p.region_command_index!=null?"Command ":"Program header ";
  const ref=p.region_segment!=null?
    (p.segment==null?"For segment "+esc(p.region_segment):
      (p.bitmap_bit!=null?"Bitmap byte offset ":p.base_page!=null?"Descriptor offset ":"Header at offset ")+
      esc(p.region_header_offset)):
    index==null?"":kind+esc(String(index))+" at offset "+esc(p.region_header_offset)+
    (p.region_stream_type!=null?" · Type "+esc(p.region_stream_type):"");
  const bounds=p.region_offset===p.file_offset && p.region_end===p.file_end?"":
    "Full region "+esc(p.region_offset)+"–"+esc(p.region_end);
  const citation=[ref,bounds].filter(Boolean).join(" · ");
  return citation?'<span class="regionCitation">'+citation+'</span>':"";
}

function coreRangePart(p,number){
  const offsets=esc(p.file_offset)+(p.file_offset===p.file_end?"":"–"+esc(p.file_end));
  const mapped=p.address_start!=null;
  const description=mapped?"Segment "+esc(p.segment)+(p.high_vm && p.command_index==null?" · SG_HIGHVM":"")+
    (p.region_directory_index!=null?" · Descriptor offset "+esc(p.header_offset):""):
    !p.region_kind?"Beyond end of file":"region_segment" in p?"No physical address":"No virtual address";
  return '<article class="corePart"><div><strong>Part '+num(number)+' · '+esc(p.region_kind||p.status)+'</strong>'+
    '<code>File offset '+offsets+'</code><bdi>'+esc(p.bytes)+(p.bytes==="1"?" byte":" bytes")+'</bdi></div>'+
    '<div>'+coreRegionCitation(p)+'<span>'+description+'</span></div>'+
    (mapped?'<code>'+(p.region_segment!=null?"Physical":"Virtual")+' address '+esc(p.address_start)+
      (p.address_start===p.address_end?"":" – "+esc(p.address_end))+'</code>'+
      (p.program_header_index==null?"":'<code>Recorded p_offset '+esc(p.p_offset)+' · p_align '+esc(p.p_align)+'</code>')+
      dumpRunLines(p)+machCommandHTML(p)+segmentProtection(p):"")+'</article>';
}

function showMemoryRange(panel,data,offset=0){
  const {parts,coverage}=data, end=Math.min(offset+10,parts.length);
  const header=memoryOffsetLabel(coverage);
  const button=(text,index)=>'<button type="button" data-part="'+index+'">'+text+'</button>';
  const line=(label,start,last)=>start==null?"":'<code>'+esc(label)+" "+esc(start)+(last===start?"":" – "+esc(last))+'</code>';
  panel.hidden=false;
  panel.innerHTML=memoryContinuityHTML(data)+'<div class="mapExports"><span>Export selected range</span>'+
    '<button type="button" data-format="csv" aria-label="Export selected range as CSV">CSV</button>'+
    '<button type="button" data-format="json" aria-label="Export selected range as JSON">JSON</button></div>'+
    '<p tabindex="-1" role="status">Parts '+num(offset+1)+"–"+num(end)+" of "+num(parts.length)+'</p>'+
    machProtectionNote(coverage)+
    (offset?button("Previous parts",offset-10):"")+(end<parts.length?button("Next parts",end):"")+
    elfLoadNote(coverage)+
    parts.slice(offset,end).map((p,i)=>"region_kind" in p?coreRangePart(p,offset+i+1):'<article><strong>Part '+num(offset+i+1)+' · '+esc(p.status)+'</strong> · '+esc(p.bytes)+
      (p.bytes==="1"?" byte":" bytes")+line(coverage["Address role"],p.address_start,p.address_end)+
      line("File offset",p.file_offset,p.file_end)+
      (p.segment?'<p>Segment '+esc(p.segment)+' · '+header+' '+esc(p.header_offset)+(p.high_vm && p.command_index==null?" · SG_HIGHVM":"")+'</p>':"")+
      dumpRunLines(p)+elfLoadLines(p)+machCommandHTML(p)+
      segmentProtection(p)+
      '</article>').join("");
  panel.onclick=event=>{
    const b=event.target.closest("button");
    if(!b) return;
    if(b.dataset.format) downloadMemoryRange(data,b.dataset.format,b.parentElement);
    if(b.dataset.jump!=null){
      const index=Number(b.dataset.jump)-1;
      showMemoryRange(panel,data,index-index%10);
      const target=panel.querySelectorAll("article")[index%10];
      target.tabIndex=-1;
      target.focus();
    }
    if(b.dataset.part!=null){
      showMemoryRange(panel,data,Number(b.dataset.part));
      panel.querySelector("[tabindex]").focus();
    }
  };
}

function clearMemoryRange(form){
  form.revision=(form.revision||0)+1;
  const panel=form.querySelector(".mapSelection");
  form.querySelector("output").textContent="";
  panel.hidden=true;
  panel.onclick=null;
  panel.replaceChildren();
}

$("families").addEventListener("input",event=>{
  const form=event.target.closest(".mapLookup");
  if(form) clearMemoryRange(form);
});
$("families").addEventListener("submit",async event=>{
  const form=event.target;
  if(!form.matches(".mapLookup")) return;
  event.preventDefault();
  clearMemoryRange(form);
  const result=form.querySelector("output"), revision=form.revision;
  const by=form.elements.by.value, raw=form.elements.byte.value, count=form.elements.count.value;
  result.textContent="Checking segments…";
  try {
    // Fetch only the bounded map. Never send the analyst's lookup values.
    const map=await (form.inventory ??= api("memory-map",{all:"1"}));
    if(revision!==form.revision) return;
    if(!count){
      result.textContent=memoryByte(map,by,raw);
      if(by==="offset" && map.coverage["Bitmap bits"]!=null)
        showBitmapPages(result,dumpBitmapPages(map,memoryNumber(raw)));
      return;
    }
    const data=memoryRange(map,by,raw,count), s=data.selection;
    result.textContent="File-backed bytes · "+s.file_backed_bytes+" of "+s.requested_bytes;
    showMemoryRange(form.querySelector(".mapSelection"),data);
  } catch(error){
    if(revision!==form.revision) return;
    if(error instanceof RangeError) result.textContent=error.message;
    else {
      form.inventory=null;
      result.textContent="Unable to read the segment map. Verify the case.";
    }
  }
});
