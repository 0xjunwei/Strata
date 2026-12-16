"use strict";
(() => {
  const rail=$("ftRail"), toggle=$("ftToggle"), scrim=$("ftScrim");
  const overlay=matchMedia("(max-width: 920px)");
  let folded=false;
  function setVisible(shown,manual=false){
    const floating=shown && overlay.matches;
    if(manual && !overlay.matches) folded=!shown;
    document.body.classList.toggle("railClosed",!shown);
    rail.hidden=!shown;
    scrim.hidden=!floating;
    toggle.setAttribute("aria-expanded",String(shown));
    if(floating && manual) rail.querySelector("button:not([hidden]):not(:disabled)")?.focus();
  }
  const resize=()=>setVisible(!overlay.matches && !folded);
  resize();
  overlay.addEventListener("change",resize);
  toggle.onclick=()=>setVisible(rail.hidden,true);
  scrim.onclick=()=>{setVisible(false);toggle.focus();};
  rail.addEventListener("click",e=>{
    if(overlay.matches && e.target.closest("button:not(.forget)")) setVisible(false);
  });
  document.addEventListener("focusin",e=>{
    if(!scrim.hidden && !rail.contains(e.target) && e.target!==toggle) setVisible(false);
  });
  document.addEventListener("keydown",e=>{
    if(e.key==="Escape" && !scrim.hidden){setVisible(false);toggle.focus();return;}
    if(e.key!=="/" || e.ctrlKey || e.metaKey || e.altKey || document.querySelector("dialog[open]") ||
      e.target.closest("input,textarea,select,[contenteditable],[role=combobox]")) return;
    const search=[...document.querySelectorAll('main input[type="search"]')].find(el=>el.getClientRects().length);
    if(search){e.preventDefault();search.focus();search.select();}
  });
  if($("newFocus")) $("newFocus").onclick=()=>{$("name").focus();};
})();
