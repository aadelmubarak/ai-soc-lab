"""Load Windows events in Wazuh archives.json format and detect five attack techniques."""
import json
import re
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta

SEVERITIES = ["low", "medium", "high", "critical"]
ADMIN_GROUP_SID = "S-1-5-32-544"  # same on every Windows PC, whatever the language

FAIL_LIMIT, FAIL_WINDOW = 5, timedelta(minutes=2)
SUCCESS_WINDOW = timedelta(minutes=10)

PS_IMAGE = re.compile(r"(?:^|\\)(?:powershell|pwsh)\.exe$", re.I)
PS_BAD = re.compile(
    r"\s[-/]e(?:c|nc|ncodedcommand)?\s+[a-z0-9+/=]{16,}"
    r"|downloadstring|downloadfile|\biex\b|invoke-expression"
    r"|\s[-/]w(?:in|indowstyle)?\s+hidden", re.I)
SVC_BAD = re.compile(r"\\users\\|\\temp\\|\bcmd(?:\.exe)?\W+/c|powershell", re.I)


@dataclass
class Event:
    id: str
    time: datetime
    host: str
    event_id: int
    channel: str
    data: dict


@dataclass
class Alert:
    rule: str
    title: str
    technique: str
    severity: str
    events: list = field(default_factory=list)

    @property
    def host(self):
        return self.events[0].host


def load_events(path):
    """Return (events sorted by time, number of unreadable lines)."""
    events, bad = [], 0
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                raw = json.loads(line)
                win = raw.get("data", {}).get("win")
                if not win:
                    continue  # not a Windows event
                data = {}
                for key, value in win.items():
                    if key != "system" and isinstance(value, dict):
                        data.update({k: str(v) for k, v in value.items()})
                events.append(Event(
                    str(raw["id"]), datetime.fromisoformat(raw["timestamp"]),
                    raw["agent"]["name"], int(win["system"]["eventID"]),
                    win["system"].get("channel", ""), data))
            except (ValueError, KeyError, TypeError, AttributeError):
                bad += 1
    return sorted(events, key=lambda e: e.time), bad


def detect(events):
    alerts, fails, recent = [], defaultdict(deque), {}
    for e in events:
        d, sec = e.data, e.channel == "Security"
        user = (e.host, d.get("targetUserName", "").lower())

        if sec and e.event_id == 4625:
            q = fails[user]
            q.append(e)
            while e.time - q[0].time > FAIL_WINDOW:
                q.popleft()
            if len(q) >= FAIL_LIMIT:
                old = recent.get(user)
                if old and e.time - old.events[-1].time <= SUCCESS_WINDOW:
                    old.events.extend(q)  # same attack continuing
                else:
                    recent[user] = Alert("password_guessing", "Repeated failed logons",
                                         "T1110.001", "high", list(q))
                    alerts.append(recent[user])
                q.clear()
        elif sec and e.event_id == 4624 and user in recent:
            a = recent.pop(user)
            if e.time - a.events[-1].time <= SUCCESS_WINDOW:
                a.severity, a.title = "critical", "Failed logons, then a successful logon"
                a.events.append(e)
        elif sec and e.event_id == 4732 and d.get("targetSid") == ADMIN_GROUP_SID:
            alerts.append(Alert("new_admin", "Account added to Administrators",
                                "T1098", "high", [e]))
        elif (e.channel.startswith("Microsoft-Windows-Sysmon") and e.event_id == 1
              and PS_IMAGE.search(d.get("image", "")) and PS_BAD.search(d.get("commandLine", ""))):
            alerts.append(Alert("suspicious_powershell", "Suspicious PowerShell command",
                                "T1059.001", "high", [e]))
        elif e.channel == "System" and e.event_id == 7045 and SVC_BAD.search(d.get("imagePath", "")):
            alerts.append(Alert("suspicious_service", "Suspicious new service",
                                "T1543.003", "high", [e]))
        elif (sec and e.event_id == 1102) or (e.channel == "System" and e.event_id == 104):
            alerts.append(Alert("log_cleared", "Event log cleared", "T1070.001", "critical", [e]))
    return alerts
