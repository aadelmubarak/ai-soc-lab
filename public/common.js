"use strict";
// Log text is written by attackers, so it is only ever added as text, never as HTML.
function el(tag, props, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (k === "class") n.className = v;
    else if (k.startsWith("on")) n.addEventListener(k.slice(2), v);
    else n.setAttribute(k, v);
  }
  n.append(...kids.filter(k => k !== null && k !== undefined));
  return n;
}
const $ = id => document.getElementById(id);
const cap = s => s[0].toUpperCase() + s.slice(1);
const when = (iso, sec) => new Date(iso).toLocaleString("en", {month: "short", day: "numeric", hour: "2-digit",
  minute: "2-digit", second: sec ? "2-digit" : undefined, hour12: false, timeZone: "UTC"}) + " UTC";
const sev = s => el("span", {class: "sev " + s}, cap(s));
