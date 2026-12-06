# Incident 2: Event log cleared

- Source: synthetic sample data
- Severity: critical
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1070.001
- Status: needs human review

## Summary

A critical alert has been triggered due to a potential log clearing event, which may indicate an attempt to cover up malicious activity. The attacker may have attempted to delete logs related to a user with the username 'student'.

## Suggested actions

review logs

## Warnings

- None

## Evidence

    evt-033 2026-01-05T19:00:00+00:00 event=1102 {'subjectUserName': 'student'}
