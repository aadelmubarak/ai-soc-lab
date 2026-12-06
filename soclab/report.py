"""HTML dashboard and Markdown incident reports. Logs are attacker-written, so all text is escaped."""
import re
from html import escape

from .detect import SEVERITIES

CSS = """body{font:16px/1.5 system-ui,sans-serif;max-width:1100px;margin:2rem auto;padding:0 1rem;
color:#1b1f24;background:#fff}table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:.6rem;border-bottom:1px solid #d5d9de;vertical-align:top}
.critical{color:#a40e26;font-weight:700}.high{color:#953800;font-weight:700}
.warn{color:#a40e26}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:.8rem}
.wrap{overflow-x:auto}.note{background:#f2f4f6;padding:.8rem}
@media(prefers-color-scheme:dark){body{color:#e6e9ec;background:#14171a}.note{background:#22272c}
th,td{border-color:#3a4047}.critical,.warn{color:#ff8a94}.high{color:#ffb27a}}"""


def evidence(alert):
    return "\n".join(f"{e.id} {e.time.isoformat()} event={e.event_id} {e.data!r}" for e in alert.events)


def ranked(results):
    return sorted(results, key=lambda r: (-SEVERITIES.index(r[1]["severity"]), r[0].events[0].time))


def dashboard(results, source, ai_name):
    rows = []
    for a, f in ranked(results):
        warn = "".join(f'<div class="warn">{escape(w)}</div>' for w in f["warnings"])
        rows.append(
            f'<tr><td class="{f["severity"]}">{f["severity"].title()}</td>'
            f'<td>{escape(a.events[0].time.strftime("%Y-%m-%d %H:%M:%S %Z"))}</td><td>{escape(a.host)}</td>'
            f'<td><b>{escape(a.title)}</b><div>{escape(f["summary"])}</div>{warn}'
            f'<details><summary>Evidence ({len(a.events)})</summary><pre>{escape(evidence(a))}</pre></details></td>'
            f'<td>{escape(a.technique)}</td><td>{escape(", ".join(f["actions"]).replace("_", " "))}</td></tr>')
    crit = sum(f["severity"] == "critical" for _, f in results)
    return (f'<!doctype html><html lang="en"><meta charset="utf-8">'
            f'<meta name="viewport" content="width=device-width"><title>AI SOC Lab</title><style>{CSS}</style>'
            f'<h1>AI SOC Lab</h1><p>{len(results)} alerts, {crit} critical. All need human review.</p>'
            f'<p class="note">Source: {escape(source)}. AI analyst: {escape(ai_name)}.</p>'
            f'<div class="wrap"><table><thead><tr><th>Severity<th>Time<th>Host<th>What happened<th>MITRE'
            f'<th>Suggested</tr></thead><tbody>{"".join(rows)}</tbody></table></div></html>')


def incident(alert, final, number, source):
    def one_line(text):
        return re.sub(r"([\\`*_\[\]<>#|!])", r"\\\1", " ".join(text.split()))
    body = "\n".join("    " + line for line in evidence(alert).splitlines())  # indented = inert code
    warnings = "\n".join(f"- {one_line(w)}" for w in final["warnings"]) or "- None"
    return (f"# Incident {number}: {alert.title}\n\n- Source: {one_line(source)}\n- Severity: {final['severity']}\n"
            f"- Host: {one_line(alert.host)}\n- MITRE ATT&CK: {alert.technique}\n- Status: {final['status']}\n\n"
            f"## Summary\n\n{one_line(final['summary']) or 'No AI summary. Review the evidence below.'}\n\n"
            f"## Suggested actions\n\n{', '.join(final['actions']).replace('_', ' ')}\n\n"
            f"## Warnings\n\n{warnings}\n\n## Evidence\n\n{body}\n")
