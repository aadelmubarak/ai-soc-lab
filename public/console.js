"use strict";
const KEY = "soc-reviewed";
let reviewed;
try { reviewed = new Set(JSON.parse(localStorage.getItem(KEY)) || []); } catch { reviewed = new Set(); }
let current = null;
const byHash = () => SOC.alerts.find(a => a.id === location.hash.slice(1));

function visible() {
  const q = $("q").value.trim().toLowerCase(), fs = $("fs").value, fr = $("fr").value;
  return SOC.alerts.filter(a => (!fs || a.severity === fs) && (!fr || (fr === "done") === reviewed.has(a.id)) &&
    (!q || [a.id, a.title, a.host, a.technique, ...a.events.flatMap(e => Object.values(e.data))].join(" ").toLowerCase().includes(q)));
}

function select(a, move) {
  current = a;
  history.replaceState(null, "", "#" + a.id);
  draw();
  $("detail").scrollTop = 0;
  if (move && matchMedia("(max-width:860px)").matches) { $("detail").focus({preventScroll: true}); $("detail").scrollIntoView(); }
}

function toggle() {
  reviewed.has(current.id) ? reviewed.delete(current.id) : reviewed.add(current.id);
  try { localStorage.setItem(KEY, JSON.stringify([...reviewed])); } catch { /* storage blocked */ }
  draw();
  $("toggle")?.focus();
}

function detail(a) {
  const done = reviewed.has(a.id);
  return [
    sev(a.severity), el("h2", {}, a.title),
    el("p", {class: "muted"}, `${a.id}, ${a.host}, ${when(a.time)}, ${a.technique}`),
    el("h3", {}, "Why it matters"), el("p", {}, a.why),
    el("h3", {}, "AI analyst"),
    el("div", {class: "box"}, el("p", {}, a.summary || (SOC.ai ? "The AI's answer was withheld." : "Not connected in this demo.")),
      a.summary ? el("p", {class: "muted"}, "Written by AI and may be wrong. Check it against the evidence.") : null,
      ...a.warnings.map(w => el("p", {class: "muted"}, w)),
      el("p", {class: "muted"}, `The guard keeps this alert at ${cap(a.floor)} or above, whatever the AI says.`)),
    el("h3", {}, "What to check"), el("ol", {}, ...a.steps.map(s => el("li", {}, s))),
    el("h3", {}, `Evidence (${a.events.length})`),
    el("div", {class: "scroll"}, el("table", {},
      el("thead", {}, el("tr", {}, ...["Time", "Event", "Data"].map(t => el("th", {}, t)))),
      el("tbody", {}, ...a.events.map(e => el("tr", {}, el("td", {}, e.time.slice(11, 19)), el("td", {}, String(e.code)),
        el("td", {class: "mono"}, Object.entries(e.data).map(([k, v]) => `${k}: ${v}`).join("; "))))))),
    el("h3", {}, "Review"),
    el("button", {class: "btn " + (done ? "" : "main"), id: "toggle", onclick: toggle}, done ? "Mark as not reviewed" : "Mark as reviewed")
  ];
}

function draw() {
  const list = visible(), scroll = $("queue").scrollTop;
  $("counts").replaceChildren(...[["To review", SOC.alerts.length - SOC.alerts.filter(a => reviewed.has(a.id)).length],
    ["Critical", SOC.alerts.filter(a => a.severity === "critical").length],
    ["High", SOC.alerts.filter(a => a.severity === "high").length]
  ].map(([k, v]) => el("div", {}, el("dt", {}, k), el("dd", {}, String(v)))));
  $("queue").replaceChildren(...list.map(a => el("button", {class: "alert", type: "button", id: "row-" + a.id,
    "aria-current": a === current, onclick: () => { select(a, true); if (!matchMedia("(max-width:860px)").matches) $("row-" + a.id)?.focus(); }},
    sev(a.severity), el("b", {}, a.title), el("small", {}, when(a.time)),
    reviewed.has(a.id) ? el("span", {class: "done"}, "Reviewed") : null)));
  if (!list.length) $("queue").append(el("p", {class: "empty"}, "No alerts match. Clear the search or choose All."));
  $("queue").scrollTop = scroll;
  $("detail").replaceChildren(...detail(current));
}

$("ai").textContent = SOC.ai ? `AI analyst: ${SOC.ai}.` : "AI analyst: not connected.";
for (const id of ["q", "fs", "fr"]) $(id).addEventListener("input", draw);
addEventListener("hashchange", () => { const a = byHash(); if (a) select(a); });
select(byHash() || SOC.alerts[0]);
