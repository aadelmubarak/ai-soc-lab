# Incident 12: Suspicious new service

- Source: synthetic sample data
- Severity: high
- Host: SOCLAB-WIN
- MITRE ATT&CK: T1543.003
- Status: needs human review

## Summary

A new service named 'ChatUpdate' was created with an executable file located in the user's AppData directory, indicating potential malicious activity.

## Suggested actions

isolate host, collect evidence, review logs, contact owner

## Warnings

- None

## Evidence

    evt-048 2026-01-06T04:00:00+00:00 event=7045 {'serviceName': 'ChatUpdate', 'imagePath': 'C:\\Users\\anna\\AppData\\Local\\Chat\\update.exe'}
