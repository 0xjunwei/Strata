"use strict";

// Shared by the image inspector and the saved case. Keep byte positions as decimal strings.
function gptDetails(report) {
  function node(tag, text, cls) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text != null) el.textContent = String(text);
    return el;
  }
  function partitionReview(row) {
    const layout = row.layout;
    const panel = node("div", null, "gptSlots");
    if (layout == null) {
      panel.append(node("span", row.status === "Deferred until import" ?
        "Partition checks deferred" : "Partition checks unavailable"));
      return panel;
    }
    const bounds = value => typeof value === "string" && /^[0-9]{1,20}$/.test(value);
    const count = n => Number.isInteger(n) && n > 0 && n <= layout.slots;
    const sample = s => count(s?.slot) && bounds(s.offset) && bounds(s.first) && bounds(s.last);
    const issue = item => typeof item?.reason === "string" && count(item.affected) && item.affected <= layout.used &&
      (item.reason !== "Overlapping ranges" || (bounds(item.shared_first) && bounds(item.shared_last))) &&
      Array.isArray(item.example) && [1, 2].includes(item.example.length) && item.example.every(sample);
    if (!Number.isInteger(layout.slots) || layout.slots < 1 || layout.slots > 65536 ||
        !(layout.used === 0 || count(layout.used)) || !Number.isInteger(layout.entry_bytes) ||
        !bounds(layout.first_usable) || !bounds(layout.last_usable) ||
        !Array.isArray(layout.issues) || layout.issues.length > 5 || !layout.issues.every(issue)) {
      panel.append(node("span", "Unreadable partition checks", "gptIssue"));
      return panel;
    }
    panel.append(node("strong", layout.used + " of " + layout.slots + " slots used"),
                 node("span", layout.entry_bytes + " bytes per slot · Usable LBAs " +
                      layout.first_usable + "–" + layout.last_usable));
    const range = (first, last) => first === last ? "LBA " + first : "LBAs " + first + "–" + last;
    for (const item of layout.issues) {
      const group = node("div", null, "gptConflict");
      const example = item.affected > item.example.length ? " · Example" : "";
      const shared = item.reason === "Overlapping ranges" ? " · Shared " + range(item.shared_first, item.shared_last) : "";
      group.append(node("strong", item.reason, "gptIssue"),
                   node("span", item.affected + (item.affected === 1 ? " slot affected" : " slots affected") +
                     example + shared));
      for (const slot of item.example) {
        const entry = node("div");
        entry.append(node("span", "Slot " + slot.slot + " at byte " + slot.offset),
                     node("span", range(slot.first, slot.last)));
        group.append(entry);
      }
      panel.append(group);
    }
    return panel;
  }
  const details = node("details", null, "gptCheck");
  const summary = node("summary");
  details.append(summary);
  summary.append(node("strong", "GPT checks"));
  if (!Array.isArray(report?.checks) || report.checks.length !== 4 ||
      !report.checks.every(row => typeof row?.status === "string")) {
    summary.append(node("span", "Unreadable metadata"));
    return details;
  }
  if (report.status === "Review required") details.classList.add("gptReview");
  summary.append(node("span", report.status));
  const body = node("div", null, "gptBody");
  body.append(node("div", report.sector_bytes + " bytes per sector · CRC-32 and partition checks"));
  for (const row of report.checks) {
    const entry = node("div", null, "gptRow");
    const label = node("div");
    label.append(node("strong", row.copy + " " + String(row.region).toLowerCase()),
                 node("span", row.status, row.status === "Matched" ? "" : "gptIssue"));
    const range = node("div");
    if (row.offset != null) range.append(node("span", "Byte " + row.offset));
    if (row.bytes != null) range.append(node("span", row.bytes + " bytes"));
    const crc = node("div");
    if (row.stored != null) {
      crc.append(node("span", "Stored CRC-32 "), node("code", row.stored),
                 node("span", "Computed "), node("code", row.computed ?? "—"));
    }
    entry.append(label, range, crc);
    body.append(entry);
    if (row.region === "Entry array") body.append(partitionReview(row));
  }
  body.append(node("div", "Shared header fields · " + report.shared_fields +
                   " / Entry arrays · " + report.entry_arrays, "gptCompare"));
  body.append(node("div", report.limits));
  details.append(body);
  return details;
}
