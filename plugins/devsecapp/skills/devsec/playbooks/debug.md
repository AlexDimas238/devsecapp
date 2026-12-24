# Debug - reproduce first, theorize later

Guessing from reading the code is the failure this playbook prevents.

## 0. Collect the facts
Exact error text, expected and actual behavior, since when, who is affected, and what changed (deploy, configuration, dependency, data). If it works in one environment only, list the differences first. If production is down, use `incident.md` before this.

## 1. Get a signal that catches this bug
Build one command that fails because of this exact symptom. Try in order: a failing test, an HTTP call to a local server, a CLI run with fixed input, a headless browser script, a replay of a captured request, a minimal harness, `git bisect` between a good and a bad version, comparing two versions or configurations on the same input.

Then sharpen it: seconds instead of minutes, the user's symptom instead of "no crash", same result every time (fix clock, seed, network). For intermittent bugs, raise the failure rate by looping or adding load locally until it is workable.

Do not go on until you ran it and saw it fail. If you cannot build it, stop, list what you tried, and ask for the missing piece: access to an environment, a log or recording with secrets removed, or permission for temporary instrumentation. Never experiment in production.

## 2. Shrink it
Remove inputs, data and steps one at a time while it still fails. What remains points at the cause and becomes the regression test.

## 3. Rank hypotheses
Write three to five, most likely first, each with a prediction: "if X is the cause, changing Y makes it pass". Show the list; the user may know what changed recently, but do not wait for an answer.

## 4. Test one variable at a time
Prefer a debugger or a direct query to scattered logs. Mark temporary logs with one unique prefix such as `[DBG-7f3a]`. For slowness, measure a baseline first (profiler, `EXPLAIN ANALYZE`, timings), then change.

## 5. Fix with proof
See who else uses the same code (`map impact` and grep). If the mistake is in the shared part, correct it there: patching only the screen that complained leaves the others broken.

Regression test fails, minimal fix, test passes, original scenario passes, full suite passes. If no test can reach the real failure path, say so: that is an architecture finding for `architecture.md`. In guide mode, hand the fix to the user step by step.

## 6. Clean up
Search for the prefix and remove every temporary log and file. Look for the same mistake elsewhere. State the confirmed cause in one sentence, and what would have caught it earlier. If it was a vulnerability, continue with `devsec-fix`.

Redact credentials and personal data in every command, output and log you show.
