# Incident 5: Account added to Administrators

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1098
- Status: needs human review

## Summary

A new user account was added to the Administrators group, indicating potential lateral movement or privilege escalation by an attacker.

## Suggested actions

review logs

## Warnings

- None

## Evidence

    evt-026 2026-01-05T12:00:00+00:00 event=4732 {'targetSid': 'S-1-5-32-544', 'targetUserName': 'Administrators', 'memberSid': 'S-1-5-21-1-2-3-1005'}
