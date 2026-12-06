# Incident 9: Suspicious new service

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1543.003
- Status: needs human review

## Summary

A new service named 'Updater' was created with an unusual image path, indicating potential malicious activity. This may be a sign of a fileless malware or a suspicious system process.

## Suggested actions

isolate host, collect evidence, review logs, contact owner

## Warnings

- None

## Evidence

    evt-031 2026-01-05T17:00:00+00:00 event=7045 {'serviceName': 'Updater', 'imagePath': 'C:\\Windows\\Temp\\u.exe'}
