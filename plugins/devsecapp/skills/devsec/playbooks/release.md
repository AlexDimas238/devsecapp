# Release - repository standard and safe deploy

## A. Repository standard
Inspect, then show a table of what exists, what is missing and why it matters. Approval point: on a work branch, create the missing files and show them in the PR; adapt to the stack and keep files short.

| Item | Minimum |
|---|---|
| README | what it is, how to run, test and deploy, who maintains it |
| `.gitignore`, `.env.example` | no secrets or local files versioned; every variable listed without its value |
| `CHANGELOG.md` and version tags | one entry per release, semantic version |
| Automated checks | lint, types, tests and build on each push |
| Protected main branch | checks required before merging |
| Pre-commit | `devsec-ci` |
| Dependency updates | alerts on; updates approved by the user, never automatic |
| `docs/adr/`, `docs/specs/` | created when first needed |
| Backup and restore | where the backup is and when a restore was last tested |
| Licence and visibility | public repositories reviewed for secrets and personal data |

Settings on GitHub or on the host are changed only with an explicit yes for each one.

## B. Before a deploy
Answer each with evidence, or mark it "not checked":
1. What is going out: commits and changes since the last release.
2. Tests, types, lint and build pass on that exact commit.
3. `devsec-audit --diff --quick` has no open critical or high finding, and `stack_check.py` shows no P0 or P1 without a decision.
4. Migrations: reversible or with a written plan, tested on a copy, safe while the old version is still running, backup taken and restorable.
5. Environment variables exist in the target environment. Check names, never print values.
6. Behavior tested in a preview or staging environment.
7. Rollback: exact steps, how long it takes, who decides, and the signal that triggers it (error rate, response time or a main flow failing), with numbers taken from normal operation.
8. Feature flags: initial state, who can change them, and when they will be removed. Contract changes: consumers were identified and warned.
9. Timing: who is affected and whether they were told.

End with **go** or **no-go** and the reason. A missing rollback or backup for a data change is a no-go. Do not deploy: the user does it, or asks for it explicitly.

## C. After a deploy
Check the main flows, error rate and logs for the agreed period. Then record the version, date and result in the changelog. If something is wrong, roll back first (`incident.md`) and investigate afterwards with `debug.md`.
