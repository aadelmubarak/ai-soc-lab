# Incident 6: Account added to Administrators

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1098
- Status: needs human review

## Summary

A new administrator account was created with a username 'Administratoren', which is a suspicious and potentially malicious username. This event is indicative of an attacker attempting to gain elevated privileges on the system.

## Suggested actions

review logs

## Warnings

- None

## Evidence

    evt-027 2026-01-05T13:00:00+00:00 event=4732 {'targetSid': 'S-1-5-32-544', 'targetUserName': 'Administratoren', 'memberSid': 'S-1-5-21-1-2-3-1005'}
