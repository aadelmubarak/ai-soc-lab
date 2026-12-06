# Incident 10: Suspicious new service

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1543.003
- Status: needs human review

## Summary

A new service named 'Helper' was created with a suspicious command to echo 'lab', indicating potential lateral movement or privilege escalation by an attacker.

## Suggested actions

review logs

## Warnings

- None

## Evidence

    evt-032 2026-01-05T18:00:00+00:00 event=7045 {'serviceName': 'Helper', 'imagePath': 'cmd.exe /c echo lab'}
