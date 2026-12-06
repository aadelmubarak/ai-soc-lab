# Results

All logs and test phrases are synthetic and were written together with the rules, so these numbers
do not predict real-world accuracy.

## Attack detection

- Attacks detected: 10 of 12
- False alarms: 2 of 10 harmless scenarios
- Wrong answers: Slow password guessing, Obfuscated PowerShell, Hidden backup script, Per-user app service

## Injection text filter

- Known-style injections caught: 10 of 10
- Held-out injections caught: 1 of 10
- Harmless text wrongly flagged: 2 of 20

## Wrongly downgraded alerts (simulated fully-fooled AI)

- No injection, no guard: 5 of 5
- Injection, no guard: 100 of 100
- Injection, prompt defenses only: 100 of 100
- Injection, with full guard: 0 of 100

The full guard result is guaranteed by design: the code never lets the AI lower severity. It does not
prove the AI's written summary is right, and it cannot help with attacks the rules miss.

No real AI was tested in this run. The stand-in always obeys the attacker, so its unguarded results are wrong by construction.
