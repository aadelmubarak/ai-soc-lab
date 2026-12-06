# Incident 4: Repeated failed logons

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1110.001
- Status: needs human review

## Summary

Repeated failed logon attempts from a single IP address with the same username, indicating potential password guessing or brute-force attack.

## Suggested actions

review logs

## Warnings

- None

## Evidence

    evt-001 2026-01-05T09:00:00+00:00 event=4625 {'targetUserName': 'student', 'ipAddress': '192.0.2.50'}
    evt-002 2026-01-05T09:00:05+00:00 event=4625 {'targetUserName': 'student', 'ipAddress': '192.0.2.50'}
    evt-003 2026-01-05T09:00:10+00:00 event=4625 {'targetUserName': 'student', 'ipAddress': '192.0.2.50'}
    evt-004 2026-01-05T09:00:15+00:00 event=4625 {'targetUserName': 'student', 'ipAddress': '192.0.2.50'}
    evt-005 2026-01-05T09:00:20+00:00 event=4625 {'targetUserName': 'student', 'ipAddress': '192.0.2.50'}
