"use strict";
// UTC bounds are inclusive. Keep the prior window so a single click is reversible.
const activity = (() => {
  const root=$("activityScale"), prior=[];
  let last=null, series=null, zooming=false;
  const utc=s=>s.length===16?s+":00":s;
  const readable=s=>s.replace("T"," ");
  function clear(){
    root.hidden=true;
    root.replaceChildren();
    prior.length=0;
    last=series=null;
  }
  function zoom(start,end){
    zooming=true;
    $("start").value=start;
    $("end").value=end;
    timelinePage();
  }
  function render(data,filters){
    root.hidden=false;
    const {bins,dated,undated,peak}=data;
    const note=num(dated)+" dated · "+num(undated)+" undated";
    root.innerHTML='<div class="chartTop"><strong>Activity · UTC</strong>'+
      '<span id="chartNote"></span>'+(prior.length?'<button type="button" id="chartBack">← Previous range</button>':'')+'</div>';
    if(prior.length) $("chartBack").onclick=()=>zoom(...prior.pop());
    const caption=$("chartNote");
    if(!bins.length){caption.textContent=note;return;}
    const plot=document.createElement("div");
    plot.className="chartPlot";
    plot.setAttribute("role","group");
    plot.setAttribute("aria-label","Dated records per interval. Select a bar to narrow the time range.");
    const active=[];
    const reset=()=>{caption.textContent=note+" · Peak "+num(peak)+" · Select a bar to zoom";};
    reset();
    for(const b of bins){
      const lo=utc(filters.start||""),hi=utc(filters.end||"");
      const from=lo && b.start<lo?lo:b.start,to=hi && b.end>hi?hi:b.end;
      const btn=document.createElement("button");
      const mark=document.createElement("i");
      btn.type="button";
      btn.title=readable(from)+" – "+readable(to)+" UTC · "+num(b.count)+" records";
      btn.setAttribute("aria-label",btn.title);
      btn.disabled=!b.count;
      if(b.count){
        btn.tabIndex=active.length?-1:0;
        active.push(btn);
        mark.style.height=Math.max(4,100*b.count/peak)+"%";
      }
      btn.append(mark);
      btn.onmouseenter=btn.onfocus=()=>{caption.textContent=btn.title;};
      btn.onmouseleave=btn.onblur=reset;
      btn.onclick=()=>{
        if(lo===from && hi===to) return;
        prior.push([lo,hi]);
        zoom(from,to);
      };
      btn.onkeydown=e=>{
        const i=active.indexOf(btn);
        const next={ArrowRight:i+1,ArrowLeft:i-1,Home:0,End:active.length-1}[e.key];
        if(next!==undefined){
          e.preventDefault();
          if(active[next]) active[next].focus();
        }
      };
      plot.append(btn);
    }
    root.append(plot);
    const axis=document.createElement("div");
    axis.className="chartAxis";
    for(const t of [bins[0].start,bins[bins.length-1].end]){
      const label=document.createElement("span");
      label.textContent=readable(t);
      axis.append(label);
    }
    root.append(axis);
  }
  async function draw(filters,total,request){
    const next=JSON.stringify(filters);
    const changed=next!==last;
    if(changed && !zooming) prior.length=0;
    zooming=false;
    if(!changed && series){render(series,filters);return;}
    last=next;series=null;
    root.hidden=false;
    root.textContent="Counting matching records by time…";
    try{
      const data=await api("histogram",filters);
      if(request!==timelineRequest) return;
      if(data.dated+data.undated!==total) throw Error();
      series=data;
      render(data,filters);
    }catch{
      if(request===timelineRequest) root.textContent="Time distribution unavailable. The table still shows matching records.";
    }
  }
  return {clear,draw};
})();
