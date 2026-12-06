"""Data for the public website. Never call this with real logs: the output is published."""
import json

from . import guard

# rule: (why it matters, what a person should check)
PLAYBOOK = {
    "password_guessing": ("Many wrong passwords in a short time suggest someone is guessing a password.",
                          ["Ask the account owner if it was them", "Check where the logons came from",
                           "Reset the password if any guess worked"]),
    "new_admin": ("Administrators control the whole computer, so attackers add accounts to keep access.",
                  ["Confirm the change was approved", "Find out who made it", "Remove the account if not approved"]),
    "suspicious_powershell": ("Attackers often use hidden or encoded PowerShell to run code without leaving files.",
                              ["Decode and read the command", "Find the program that started it",
                               "Isolate the computer if it is malicious"]),
    "suspicious_service": ("Services can start with Windows, so attackers use them to survive a restart.",
                           ["Check the file's location and signature", "Find out who installed it",
                            "Disable it if nobody recognizes it"]),
    "log_cleared": ("Clearing logs destroys evidence and is rarely part of normal work.",
                    ["Find out who cleared the log", "Use the copies stored off this computer",
                     "Look for other alerts just before it"]),
}


def build(results, scores, ai_name):
    alerts = []
    for n, (a, f) in enumerate(results, 1):
        why, steps = PLAYBOOK[a.rule]
        alerts.append({
            "id": f"INC-{n:03d}", "title": a.title, "technique": a.technique, "host": a.host,
            "severity": f["severity"], "floor": a.severity, "summary": f["summary"],
            "warnings": f["warnings"], "time": a.events[0].time.isoformat(), "why": why, "steps": steps,
            "events": [{"id": e.id, "time": e.time.isoformat(), "code": e.event_id, "data": e.data}
                       for e in a.events]})
    data = {"alerts": alerts, "scores": scores, "ai": ai_name,
            "patterns": [p.pattern for p in guard.PATTERNS]}
    return "window.SOC = " + json.dumps(data, indent=1) + ";\n"
