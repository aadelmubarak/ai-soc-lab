# Incident 3: Event log cleared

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

    evt-034 2026-01-05T20:00:00+00:00 event=104 {'subjectUserName': 'student'}
