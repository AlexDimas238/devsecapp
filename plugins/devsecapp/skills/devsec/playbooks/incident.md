# Incident - restore first, explain later

Ask only what is needed to act: what stopped, since when, who is affected, what changed.

## 1. Severity
| Level | Meaning | Action |
|---|---|---|
| 1 | System down, data loss or leak, everyone affected | act now, updates every 30 min |
| 2 | Main function broken for many | act now, updates every hour |
| 3 | Partial problem with a workaround | same day |
| 4 | Minor | normal queue |

## 2. Contain
Start a timeline with times and time zone. Check the latest deploy, configuration, migration, certificate, quota and provider status. Prefer the fastest reversible measure: roll back, turn off the feature, restore the previous configuration. Show the exact command, its effect and how to undo it, and **wait for a yes for every action in production**. Read-only checks come first.

Suspected attack or leak: preserve logs and evidence before changing anything, revoke exposed credentials, limit access, and involve `security-auditor`. If personal data may be affected, run `privacy-auditor` and warn the user at once that the LGPD sets a short deadline for notifying the ANPD and the people affected; check the current rule in the official source, and leave the legal decision to the person responsible or a lawyer.

## 3. Communicate
Draft, never send: what is happening, who is affected, what is being done, when the next update comes. Facts only. No guess about the cause, and no technical detail that helps an attacker.

## 4. Confirm
Resolved means the user's main flow was tested and the errors stopped for an agreed period.

## 5. Learn
Within a few days, write `docs/incidents/<date>-<slug>.md`: summary, impact, timeline, root cause and what allowed it, what helped, what got in the way, and actions with owner and date. Blame the process, not people. At least one action must detect or prevent the same failure. Remove personal data and secrets. Find the cause with `debug.md`.
