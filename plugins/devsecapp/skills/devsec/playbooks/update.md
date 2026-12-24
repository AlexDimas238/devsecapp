# Update - stack, versions, vulnerabilities and safe correction

Nothing reaches the main branch without the user: the merge is the approval. The result is a small, tested change on a work branch, not a list of numbers.

## 1. Check
```bash
python3 "$PLUGIN/scripts/stack_check.py"      # --recent 90 widens what counts as recent
```
It reads lockfiles, manifests, runtime files and container images, and asks OSV.dev, CISA KEV, EPSS, deps.dev and endoflife.date live. It writes `.devsecapp/stack/STACK.md` and `stack.json`, outside git, because the list shows where the project is weak.

Read the warnings first. "Não verificado" is not "safe": say what could not be checked. If OSV or KEV failed, never answer that there is nothing new or nothing being exploited. When a source fails, use the ecosystem's own scanner (`npm audit`, `pip-audit`, `govulncheck`, `cargo audit`, `composer audit`, `bundler-audit`, `dotnet list package --vulnerable`) or fetch the official page. With no lockfile, propose creating one first. Look up CVEs and versions live; never from memory.

## 2. Find out what really affects this project
For P0 and P1, and anything recent or exploited:
- open the official advisory: affected feature, conditions, fixed versions, workaround;
- find the use with `project_map.py find` and grep: imports, configuration, exposed routes. For an indirect package, `npm ls <pkg>` or the equivalent shows the path;
- check conditions such as operating system, server mode, or development-only use;
- classify: **affected** (with `file:line`), **not affected** (with the reason) or **not determined**. "Not affected" lowers urgency; it does not remove the update. A flaw in the KEV catalog stays at the top.

## 3. Propose the plan
Show at most ten rows, most urgent first:

| Order | What | From -> to | Why | Changes in the code | Risk | Decision |
|---|---|---|---|---|---|---|

Group what must move together (a framework and its adapters). Rules:
- Prefer the **smallest version with no known flaw** in the same line. Going to the newest is a separate decision.
- Show how long ago each version came out and how often the project releases (`devsec-freshness` keeps the decisions).
- A version published less than 7 days ago waits, unless it fixes an exploited or critical flaw: compromised releases are usually caught in the first days. Check new install scripts and a change of maintainer.
- A main version change is its own item, with its own branch and PR.
- End of support counts as a risk even without a CVE.
- No fixed version: propose the official workaround, turning the feature off, replacing the package, or accepting the risk with a reason and review date in `accepted.json`.

Approval point. On a work branch with `autonomy: auto`:
- **same line, with a known flaw**: correct it now, one commit per item, and put age, release frequency and reason in the PR;
- **main version change with a known flaw or no support**: a separate branch and PR, after the challenge in `references/decisions.md`;
- **new version with no flaw involved**: only list it. Newer is not a reason by itself;
- a refusal already recorded in `knowledge-overrides.json` still counts.

With `autonomy: ask`, wait for the choice item by item. Record refusals in `knowledge-overrides.json`.

## 4. Correct according to the official documentation
For each item, on a work branch (`references/git-policy.md`):
1. Baseline: tests, types and build pass before touching anything. No tests on the affected path: write them first with `system-tester`.
2. Read the official changelog and migration guide for **every** version crossed, and list the breaking changes that touch this project. Cite the page used.
3. Update with the package manager, only that item. Never `npm audit fix --force`, never edit a lockfile by hand. Indirect package: update the parent first; use `overrides`, `resolutions` or `constraints` only if there is no parent release, and note when it can be removed.
4. Adapt the code to the new specification: renamed calls, changed defaults, removed options. Official codemods may help; review their diff.
5. Prove it: tests, types, lint, build, main flow running, and `stack_check.py` again showing the flaw gone and no new one. For an affected flaw, add a regression test through `devsec-fix`.
6. Commit that item alone, with versions and advisory in the message. If it fails and has no quick solution, revert only that item and report.

In `guide` mode, give the commands and the exact code for the user to type, and verify after each step.

**Runtime and database versions** (Node, Python, PostgreSQL...) change the environment, not only the code: list every place that names the version (container, CI, host, local file), test on a copy, and give a written plan with backup and rollback. A main database version needs data migration. Production is changed only by the user, or with an explicit yes for that action.

## 5. Report
What was corrected and proven, what waits for a decision, what has no fix, what was not verified, and the PR. Suggest repeating the check weekly and before each release, and offer to schedule it if the environment allows.
