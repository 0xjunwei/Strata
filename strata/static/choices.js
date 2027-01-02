"use strict";

// Only opt-in catalogs can be filtered. Never search case values or alter
// recorded whitespace in ordinary selectors.
function choiceFilter(query) {
  const normalize = text => text.toLowerCase().replace(/[-_]/g, "");
  const words = normalize(query).trim().split(/\s+/);
  return (group, label, id, keywords) => {
    const text = normalize([group, label, id, keywords].join(" "));
    return words.every(word => text.includes(word));
  };
}

// The original select remains the source of truth for
// form submission, validation, application event listeners and option updates.
(() => {
  if (!window.MutationObserver || !window.HTMLSelectElement) return;
  const controls = new WeakMap(), sources = new WeakMap();
  const menu = document.createElement("div");
  menu.className = "ftChoiceMenu";
  menu.id = "ftChoiceList";
  menu.setAttribute("role", "listbox");
  menu.hidden = true;
  document.body.append(menu);
  let current = null, items = [], active = -1, prefix = "", lastKey = 0, frame = 0;

  function labelText(select) {
    function text(node) {
      if (node.nodeType === Node.TEXT_NODE) return node.textContent;
      if (node.nodeType !== Node.ELEMENT_NODE || node.matches("select,.ftChoice")) return "";
      return Array.from(node.childNodes, text).join("");
    }
    return select.getAttribute("aria-label") || Array.from(select.labels || [], text).join(" ").trim()
      || select.name || "Choose an option";
  }

  function close() {
    if (!current) return;
    const trigger = controls.get(current);
    if (current.dataset.search) {
      trigger.readOnly = true;
      trigger.value = optionText(current.selectedOptions[0]);
      trigger.scrollLeft = 0;
    }
    trigger.setAttribute("aria-expanded", "false");
    trigger.removeAttribute("aria-activedescendant");
    menu.hidden = true;
    menu.replaceChildren();
    current = null;
    items = [];
    active = -1;
    prefix = "";
  }

  // The native option.label getter collapses whitespace in the fallback
  // text. Distinct recorded paths can differ only in their spacing.
  function optionText(option) {
    return option?.getAttribute("label") || option?.textContent || "";
  }

  function sync(select) {
    const trigger = controls.get(select);
    if (!trigger) return;
    const native = select.multiple || select.size > 1;
    const value = optionText(select.options[select.selectedIndex]);
    const disabled = select.matches(":disabled") || !select.options.length;
    if (select.dataset.search) {
      if (current !== select) trigger.value = value;
    } else trigger.firstChild.textContent = value;
    trigger.title = value;
    trigger.hidden = native || select.hidden;
    trigger.tabIndex = disabled ? -1 : select.tabIndex;
    trigger.setAttribute("aria-disabled", String(disabled));
    trigger.setAttribute("aria-label", labelText(select));
    for (const attr of ["aria-labelledby", "aria-describedby", "aria-invalid"]) {
      if (select.hasAttribute(attr)) trigger.setAttribute(attr, select.getAttribute(attr));
      else trigger.removeAttribute(attr);
    }
    trigger.setAttribute("aria-required", String(select.required));
    select.classList.toggle("ftChoiceSource", !native);
    if (current === select) {
      if (disabled || trigger.hidden || !select.isConnected) close();
      else populate();
    }
  }

  // Setting .value or .selectedIndex dispatches no event and changes no
  // attribute. Observe only these controls, never change a DOM prototype.
  function watch(element, key) {
    if (Object.prototype.hasOwnProperty.call(element, key)) return;
    const property = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(element), key);
    if (!property?.set) return;
    try {
      Object.defineProperty(element, key, {...property, set(value) {
        property.set.call(this, value);
        const select = this.closest("select");
        if (select) sync(select);
      }});
    } catch {
      // Some embedded browsers expose non-configurable DOM properties.
      // Native events and option mutations still refresh these controls.
    }
  }

  function enhance(select) {
    if (!select.isConnected) return;
    let trigger = controls.get(select);
    if (!trigger) {
      const search = select.dataset.search;
      trigger = document.createElement(search ? "input" : "span");
      trigger.className = "ftChoice";
      trigger.setAttribute("role", "combobox");
      trigger.setAttribute("aria-expanded", "false");
      trigger.setAttribute("aria-haspopup", "listbox");
      trigger.setAttribute("aria-controls", menu.id);
      if (search) {
        trigger.type = "search";
        trigger.placeholder = search;
        trigger.readOnly = true;
        trigger.maxLength = 96;
        trigger.autocomplete = "off";
        trigger.spellcheck = false;
        trigger.setAttribute("aria-autocomplete", "list");
        // Browsing a catalog must not invalidate a reviewed timeline or its
        // exports. Only commit() dispatches form events from the named select.
        trigger.addEventListener("input", event => {
          event.stopPropagation();
          if (current === select) populate();
        });
        trigger.addEventListener("change", event => event.stopPropagation());
      } else trigger.append(document.createElement("span"));
      controls.set(select, trigger);
      sources.set(trigger, select);
      watch(select, "value");
      watch(select, "selectedIndex");
      for (const type of ["input", "change"]) select.addEventListener(type, () => sync(select));
    }
    if (select.nextElementSibling !== trigger) select.after(trigger);
    for (const option of select.options) watch(option, "selected");
    sync(select);
  }

  function position() {
    if (!current) return;
    const r = controls.get(current).getBoundingClientRect(), view = window.visualViewport;
    const left = (view?.offsetLeft || 0) + 8, top = (view?.offsetTop || 0) + 8;
    const width = Math.max(1, (view?.width || document.documentElement.clientWidth) - 16);
    const bottom = top + (view?.height || document.documentElement.clientHeight) - 16;
    if (!r.width || r.bottom < top || r.top > bottom || r.right < left || r.left > left + width) {
      close();
      return;
    }
    // Bounding rectangles include CSS zoom. Fixed positioning, offset
    // sizes and scrollTop use the menu's own CSS pixels.
    const zoom = menu.currentCSSZoom || 1;
    const style = menu.style;
    const oldWidth = menu.clientWidth, oldHeight = menu.clientHeight;
    style.minWidth = Math.min(r.width, width) / zoom + "px";
    style.maxWidth = Math.min(width / zoom, Math.max(400, r.width * 1.5 / zoom)) + "px";
    const above = (r.top - top - 4) / zoom, below = (bottom - r.bottom - 4) / zoom;
    const up = below < Math.min(326, menu.scrollHeight + 2) && above > below;
    style.maxHeight = Math.max(40, Math.min(326, up ? above : below)) + "px";
    const x = Math.min(r.left / zoom, (left + width) / zoom - menu.offsetWidth);
    const y = up ? (r.top - 4) / zoom - menu.offsetHeight : (r.bottom + 4) / zoom;
    style.left = Math.max(left / zoom, x) + "px";
    style.top = Math.max(top / zoom, Math.min(y, bottom / zoom - menu.offsetHeight)) + "px";
    if (active >= 0 && (oldWidth !== menu.clientWidth || oldHeight !== menu.clientHeight)) {
      revealOption(items[active], true);
    }
  }

  function schedulePosition(event) {
    if (!current || frame || event.target === menu) return;
    frame = requestAnimationFrame(() => {frame = 0; position();});
  }

  function highlight(index, reveal = true) {
    if (!current || !items[index]) return;
    items[active]?.classList.remove("ftActive");
    const item = items[active = index];
    item.classList.add("ftActive");
    controls.get(current).setAttribute("aria-activedescendant", item.id);
    if (reveal) revealOption(item);
  }

  function revealOption(item, resizing = false) {
    const list = menu.getBoundingClientRect(), row = item.getBoundingClientRect();
    const zoom = menu.currentCSSZoom || 1;
    const above = (row.top - list.top) / zoom - 5;
    const below = (row.bottom - list.bottom) / zoom + 5;
    // Keep the current reading position inside an oversized, paged option.
    if (resizing && above <= 0 && below >= 0) return;
    if (above < 0 || row.height > list.height - 10 * zoom) menu.scrollTop += above;
    else if (below > 0) menu.scrollTop += below;
  }

  // Let keyboard users read all of an option taller than the popup.
  function pageOption(direction) {
    const list = menu.getBoundingClientRect(), row = items[active].getBoundingClientRect();
    const zoom = menu.currentCSSZoom || 1;
    if (row.height <= list.height - 10 * zoom) return false;
    const remaining = (direction > 0 ? row.bottom - list.bottom : list.top - row.top) / zoom + 5;
    if (remaining <= 1) return direction > 0 ? active === items.length - 1 : active === 0;
    menu.scrollTop += direction * Math.min(remaining, Math.max(1, menu.clientHeight - 32));
    return true;
  }

  function populate() {
    items = [];
    active = -1;
    let selected = 0, container = menu, previousGroup;
    const trigger = controls.get(current);
    trigger.removeAttribute("aria-activedescendant");
    const query = current.dataset.search ? trigger.value.trim().toLowerCase() : "";
    const matches = query && choiceFilter(query);
    menu.replaceChildren();
    menu.setAttribute("aria-label", labelText(current));
    for (const option of current.options) {
      const group = option.closest("optgroup");
      if (option.hidden || group?.hidden) continue;
      if (matches && !matches(group?.label, optionText(option), option.value, option.dataset.keywords)) continue;
      if (group !== previousGroup) {
        container = menu;
        if (group) {
          container = document.createElement("div");
          container.setAttribute("role", "group");
          container.setAttribute("aria-label", group.label);
          const heading = document.createElement("div");
          heading.className = "ftChoiceGroup";
          heading.setAttribute("aria-hidden", "true");
          heading.textContent = group.label;
          container.append(heading);
          menu.append(container);
        }
        previousGroup = group;
      }
      const row = document.createElement("div");
      row.id = menu.id + "-" + option.index;
      row.className = "ftChoiceOption";
      row.setAttribute("role", "option");
      row.setAttribute("aria-selected", String(option.selected));
      row.textContent = optionText(option);
      if (option.disabled || group?.disabled) {
        row.setAttribute("aria-disabled", "true");
      } else {
        if (option.selected) selected = items.length;
        row.dataset.option = option.index;
        items.push(row);
      }
      container.append(row);
    }
    if (matches) {
      // Preserve quick initial-letter jumps even when other labels contain
      // the same letter. Arrow keys still follow the visible group order.
      selected = Math.max(0, items.findIndex(item => item.textContent.toLowerCase().startsWith(query)));
      if (!items.length) {
        const empty = document.createElement("div");
        empty.className = "ftChoiceEmpty";
        empty.setAttribute("role", "option");
        empty.setAttribute("aria-disabled", "true");
        empty.id = menu.id + "-empty";
        empty.textContent = current.dataset.empty;
        menu.append(empty);
        trigger.setAttribute("aria-activedescendant", empty.id);
      }
    } else if (!items.length) return close();
    menu.scrollTop = 0;
    position();
    highlight(selected);
  }

  function open(select, initial = "") {
    close();
    const trigger = controls.get(select);
    if (trigger.hidden || trigger.getAttribute("aria-disabled") === "true") return;
    if (select.dataset.search) {
      trigger.readOnly = false;
      trigger.value = initial;
    }
    trigger.focus({preventScroll:true});
    current = select;
    const layer = trigger.closest("dialog[open]") || document.body;
    if (menu.parentElement !== layer) layer.append(menu);
    menu.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    populate();
  }

  function commit() {
    const select = current, index = Number(items[active]?.dataset.option);
    close();
    if (!select || select.matches(":disabled") || index === select.selectedIndex) return;
    const option = select.options[index];
    if (!option || option.matches(":disabled") || option.closest("[hidden]")) return;
    select.selectedIndex = index;
    select.dispatchEvent(new Event("input", {bubbles:true}));
    select.dispatchEvent(new Event("change", {bubbles:true}));
  }

  function keydown(event) {
    const select = sources.get(event.target);
    if (!select || event.ctrlKey || event.metaKey || event.isComposing) return;
    const key = event.key, visible = current === select;
    if (key === "Tab") {
      if (visible) select.dataset.search ? close() : commit();
      return;
    }
    if (key === "Escape" && !visible) return;
    const typing = key.length === 1 && !event.altKey && key !== " ";
    if (select.dataset.search && visible) {
      if (key === "Enter" || key === "ArrowUp" && event.altKey) {
        event.preventDefault();
        if (active >= 0) commit();
        return;
      }
      // Leave editing keys (including spaces) and the caret to the input.
      if (typing || key === " " || (event.target.value && ["Home", "End"].includes(key))) return;
      if (!items.length && key !== "Escape") return;
    }
    if (!typing && !["ArrowDown","ArrowUp","Home","End","PageDown","PageUp"," ","Enter","Escape"].includes(key)) return;
    event.preventDefault();
    if (key === "Escape") {event.stopPropagation();close();return;}
    if (visible && (key === " " || key === "Enter" || key === "ArrowUp" && event.altKey)) {
      commit();
      return;
    }
    if (!visible && typing && select.dataset.search) {
      open(select, key);
      return;
    }
    if (!visible) open(select);
    if (!current) return;
    if (typing) {
      const character = key.toLocaleLowerCase(), now = Date.now();
      if (now-lastKey >= 750) prefix = "";
      lastKey = now;
      // A repeated initial can be part of a computer name. Only cycle
      // through single-letter matches if no option has the typed prefix.
      prefix += character;
      const matches = (item, text) => item.textContent.trim().toLocaleLowerCase().startsWith(text);
      if (prefix.length > 1 && prefix === character.repeat(prefix.length) &&
          !items.some(item => matches(item, prefix))) prefix = character;
      for (let i = 0; i < items.length; i++) {
        const index = (active + i + (prefix.length === 1 ? 1 : 0)) % items.length;
        if (matches(items[index], prefix)) {
          highlight(index);
          break;
        }
      }
      return;
    }
    prefix = "";
    if (key === "Home") highlight(0);
    else if (key === "End") highlight(items.length - 1);
    else if (key === "PageUp" && !pageOption(-1)) highlight(Math.max(0, active - 8));
    else if (key === "PageDown" && !pageOption(1)) highlight(Math.min(items.length - 1, active + 8));
    else if (visible && key === "ArrowDown") highlight(active + 1);
    else if (visible && key === "ArrowUp") highlight(active - 1);
  }

  function choiceFor(target) {
    const control = target.closest?.(".ftChoice");
    return sources.get(control) || target.closest?.("label")?.control;
  }
  function outside(event) {
    if (current && !menu.contains(event.target) && current !== choiceFor(event.target)) close();
  }
  document.addEventListener("keydown", keydown, true);
  document.addEventListener("pointerdown", outside, true);
  document.addEventListener("focusin", outside, true);
  document.addEventListener("click", outside, true);
  document.addEventListener("click", event => {
    const select = choiceFor(event.target);
    if (!controls.has(select) || controls.get(select).hidden) return;
    if (current === select && select.dataset.search && event.target === controls.get(select)) return;
    event.preventDefault(); // A wrapping label would otherwise activate the hidden select.
    if (current === select) close();
    else open(select);
  });
  menu.addEventListener("mousedown", event => event.preventDefault());
  menu.addEventListener("pointermove", event => {
    if (event.pointerType !== "touch") highlight(items.indexOf(event.target), false);
  });
  menu.addEventListener("click", event => {
    const index = items.indexOf(event.target);
    if (index < 0) return;
    highlight(index, false);
    commit();
  });
  window.addEventListener("blur", close);
  window.addEventListener("scroll", schedulePosition, true);
  window.addEventListener("resize", schedulePosition);
  window.visualViewport?.addEventListener("resize", schedulePosition);
  window.visualViewport?.addEventListener("scroll", schedulePosition);
  document.addEventListener("reset", event => {
    close();
    // Let native reset finish, including resets initiated by browser UI.
    setTimeout(() => event.target.querySelectorAll("select").forEach(sync), 0);
  }, true);

  document.querySelectorAll("select").forEach(enhance);
  new MutationObserver(changes => {
    const changed = new Set();
    for (const change of changes) {
      const target = change.target.nodeType === Node.TEXT_NODE ? change.target.parentElement : change.target;
      const select = target?.closest("select");
      if (select) {changed.add(select);continue;}
      if (target?.matches("fieldset") && change.attributeName === "disabled") {
        target.querySelectorAll("select").forEach(s => changed.add(s));
      }
      for (const node of change.addedNodes) {
        if (node.nodeType !== Node.ELEMENT_NODE || menu.contains(node)) continue;
        if (node.matches("select")) changed.add(node);
        else node.querySelectorAll("select").forEach(s => changed.add(s));
      }
      for (const node of change.removedNodes) controls.get(node)?.remove();
    }
    changed.forEach(enhance);
    if (current && (!current.isConnected || current.closest("[hidden]"))) close();
  }).observe(document.body, {subtree:true,childList:true,characterData:true,attributes:true,
    attributeFilter:["disabled","selected","hidden","label","value","size","multiple","required",
      "aria-label","aria-labelledby","aria-describedby","aria-invalid"]});
})();
