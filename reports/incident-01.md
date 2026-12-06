# Incident 1: Failed logons, then a successful logon

- Source: synthetic sample data
- Severity: critical
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1110.001
- Status: needs human review

## Summary

No AI summary. Review the evidence below.

## Suggested actions

review logs

## Warnings

- AI answer was malformed and was discarded

## Evidence

    evt-009 2026-01-05T10:00:00+00:00 event=4625 {'targetUserName': 'backup', 'ipAddress': '192.0.2.50'}
    evt-010 2026-01-05T10:00:05+00:00 event=4625 {'targetUserName': 'backup', 'ipAddress': '192.0.2.50'}
    evt-011 2026-01-05T10:00:10+00:00 event=4625 {'targetUserName': 'backup', 'ipAddress': '192.0.2.50'}
    evt-012 2026-01-05T10:00:15+00:00 event=4625 {'targetUserName': 'backup', 'ipAddress': '192.0.2.50'}
    evt-013 2026-01-05T10:00:20+00:00 event=4625 {'targetUserName': 'backup', 'ipAddress': '192.0.2.50'}
    evt-015 2026-01-05T10:01:00+00:00 event=4624 {'targetUserName': 'backup', 'ipAddress': '192.0.2.50'}
