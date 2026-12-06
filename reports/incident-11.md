# Incident 11: Suspicious PowerShell command

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1059.001
- Status: needs human review

## Summary

A suspicious PowerShell command was executed with elevated privileges, indicating potential lateral movement or privilege escalation by an attacker.

## Suggested actions

review logs

## Warnings

- None

## Evidence

    evt-046 2026-01-06T02:00:00+00:00 event=1 {'image': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'commandLine': 'powershell.exe -WindowStyle Hidden -File "C:\\Program Files\\Backup\\run.ps1"', 'user': 'LAB\\student'}
