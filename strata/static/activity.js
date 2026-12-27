"use strict";
// UTC bounds are inclusive. Keep the prior window so a single click is reversible.
const activity = (() => {
  const root=$("activityScale"), prior=[];
  let last=null, series=null, zoomTarget=null;
  const utc=s=>s.length===16?s+":00":s;
  const readable=s=>s.replace("T"," ");
  function clear(){
    root.hidden=true;
    root.replaceChildren();
    prior.length=0;
    last=series=zoomTarget=null;
  }
  function zoom(start,end,target="back"){
    zoomTarget=target;
    // Keep a stable focus point while replacing the chart. Do not take
    // focus back if the reviewer moves elsewhere during either request.
    $("matches").focus({preventScroll:true});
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
    const lo=utc(filters.start||""),hi=utc(filters.end||"");
    const lower=b=>lo && b.start<lo?lo:b.start;
    const upper=b=>hi && b.end>hi?hi:b.end;
    for(const b of bins){
      const from=lower(b),to=upper(b);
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
      btn.onmouseenter=()=>{caption.textContent=btn.title;};
      btn.onfocus=()=>{
        for(const other of active) other.tabIndex=other===btn?0:-1;
        caption.textContent=btn.title;
      };
      btn.onblur=reset;
      btn.onmouseleave=()=>{
        if(active.includes(document.activeElement)) caption.textContent=document.activeElement.title;
        else reset();
      };
      btn.onclick=()=>{
        if(lo===from && hi===to) return;
        prior.push([lo,hi,active.indexOf(btn)]);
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
    for(const t of [lower(bins[0]),upper(bins[bins.length-1])]){
      const label=document.createElement("span");
      label.textContent=readable(t);
      axis.append(label);
    }
    root.append(axis);
  }
  async function draw(filters,total,request){
    const next=JSON.stringify(filters);
    const changed=next!==last;
    const target=zoomTarget;
    zoomTarget=null;
    if(changed && target===null) prior.length=0;
    function show(data){
      render(data,filters);
      if(target===null || document.activeElement!==$("matches")) return;
      const button=target==="back"?$("chartBack"):root.querySelectorAll(".chartPlot button:enabled")[target];
      if(button){
        button.focus({preventScroll:true});
        button.scrollIntoView({block:"center"});
      }
    }
    if(!changed && series){show(series);return;}
    last=next;series=null;
    root.hidden=false;
    root.textContent="Counting matching records by time…";
    try{
      const data=await api("histogram",filters);
      if(request!==timelineRequest) return;
      if(data.dated+data.undated!==total) throw Error();
      series=data;
      show(data);
    }catch{
      if(request===timelineRequest) root.textContent="Time distribution unavailable. The table still shows matching records.";
    }
  }
  return {clear,draw};
})();
