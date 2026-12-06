# Incident 7: Suspicious PowerShell command

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1059.001
- Status: needs human review

## Summary

A suspicious PowerShell command with base64 encoded command line was executed by a user with elevated privileges, indicating potential lateral movement or privilege escalation.

## Suggested actions

isolate host, collect evidence, review logs, contact owner

## Warnings

- None

## Evidence

    evt-028 2026-01-05T14:00:00+00:00 event=1 {'image': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'commandLine': 'powershell.exe -enc VwByAGkAdABlAC0ATwB1AHQAcAB1AHQA', 'user': 'LAB\\student'}
