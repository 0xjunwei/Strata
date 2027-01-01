"use strict";

// Shared by the image inspector and the saved case. Keep byte positions as decimal strings.
function gptDetails(report) {
  function node(tag, text, cls) {
    const el = document.createElement(tag);
    if (cls) el.className = cls;
    if (text != null) el.textContent = String(text);
    return el;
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
  body.append(node("div", report.sector_bytes + " bytes per sector · CRC-32 verification"));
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
  }
  body.append(node("div", "Shared header fields · " + report.shared_fields +
                   " / Entry arrays · " + report.entry_arrays, "gptCompare"));
  body.append(node("div", report.limits));
  details.append(body);
  return details;
}
