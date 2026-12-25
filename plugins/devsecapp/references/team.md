# Team - who does what, with which model, and how many

DevSecApp works as a team without being asked, and **spends as little as the result allows**. The **leader** splits the work, reviews each delivery, decides, joins the results, edits shared files and does the Git work. The leader is the main conversation, following `agents/coordinator.md`. Start the `coordinator` agent only for large work, where it keeps the main conversation short; for anything smaller it is one more context to pay for.

## 1. Agents and models

| Agent | Model | Best for |
|---|---|---|
| `scout` | haiku | locating, listing, reading logs, inventory, running checks and scanners, status collection |
| `builder` | sonnet | implementing one approved slice, documentation |
| `system-tester` | sonnet | test strategy, tests, regression proof |
| `code-reviewer` | sonnet | reviewing a change and its spec |
| `code-analyzer` | sonnet | code health, technical debt |
| `ux-tester` | sonnet | usability and accessibility |
| `privacy-auditor` | sonnet | LGPD and personal data |
| `security-auditor` | sonnet | vulnerabilities, dependencies that affect the project |
| `ai-security-auditor` | sonnet | AI and LLM security |
| `threat-modeler` | sonnet | assets, trust boundaries, threats |
| `finding-validator` | sonnet | trying to refute findings |
| `coordinator` | sonnet | leading large work |
| `architect` | opus | challenging important decisions, choices hard to undo, large migrations, causes that resisted debugging |

**Choose by what the task asks, not by how important the project is:**

| The task | Model |
|---|---|
| Has one checkable answer: find, list, count, compare, extract, run a command and report, confirm that paths exist, repeat an edit with an exact pattern, write map notes, gather versions, summarize Git activity | **haiku** |
| Needs understanding of the code: write, test, review, document, analyze, plan a normal feature, first diagnosis | **sonnet** |
| Is one of the reasons below | **opus** |

**Reasons for opus** (parameter `model` of the agent call; name the reason in the line to the user):
1. The change **alters the rule itself** of login, permission, payment, encryption, tenant isolation or a migration of real data. A screen, text, list or report in the same area is not a reason, nor is a project that merely stores personal data.
2. A sonnet attempt failed its check, and the brief was good.
3. A decision that is hard to undo needs a challenge (`architect`).
4. Full audit: the `security-auditor` of the application, and the validation of critical and high security findings.

**Fable** only when the user asks, or when opus did not settle an exceptional decision and `config.json` does not have `"fable": "off"`. Say so before calling: some plans bill it as extra usage. **Never for security work**, because its cybersecurity safeguards can hand the request to an older model.

**Always pass `model` when starting an agent that is not from DevSecApp** (`general-purpose`, `Explore`, `Plan` or a copy of the conversation): without it, the agent uses the model of the conversation, which may be the most expensive one. Prefer the DevSecApp agents, which already have theirs. Never use a smaller model to skip a check.

### Spending level
`"budget"` in `.devsecapp/config.json`; missing means `balanced`. What the user says in the conversation comes first.

| Level | Opus agents per request | Agents at the same time |
|---|---|---|
| `economy` | none, unless the user asks; say which risk was left without the stronger look | 3; "audita o projeto" runs as `--quick`, and say so |
| `balanced` | small 0, medium 1, large or full audit 2. Reason 1 always allows one | 5; full audit 8 |
| `max` | whenever there is one of the reasons above, without limit | 8 |

`"max_agents"`, when present, overrides the last column. If the limit is reached, continue with sonnet and say what would deserve another look.

## 2. How many
Decide in seconds, before starting. **The main conversation counts as one of the team.**

| Size | Signs | Team besides the main conversation |
|---|---|---|
| Trivial | question, text, color, one-line fix, one lookup, Git action | none |
| Small | one place, clear request | 1: `scout` to collect or run the checks, or `code-reviewer` when behavior changed |
| Medium | two to four independent parts | 2 to 3 |
| Large | several areas or five or more parts, migration, many projects | `coordinator` + 3 to 4, in waves |

- **Reason 1 is never trivial or small in risk**, even in one line, such as a Firestore rule: `security-auditor` reviews it, on opus in `balanced` and `max`, on sonnet in `economy`.
- The same correction repeated in several places is one part, for one agent, however many files it touches.
- Add an agent only for work that is really independent. **An agent costs its own reading of the project**: if explaining and reviewing would take as long as doing, do it directly.
- Never two agents on the same question, and no second review of what a test, type check or lint already proves.
- Collect once: `scout` or the map gathers the facts, and the others receive the paths, lines and results in the brief instead of searching again.
- Continue an agent that already knows the subject, when the environment allows, instead of starting another.

## 3. How to run them
1. Start all independent agents **in the same turn**. Dependent steps go in waves: collect, then design, then build, then verify.
2. Each brief is complete, because agents do not see the conversation: goal, context, exact files or area, the plugin root, map commands, what not to touch, coding mode, how to verify, format and size of the answer (short by default: facts, `file:line`, result). Give only the files that part needs, never "read the project". Ask for long commands through `scripts/quiet.py`, related reads joined in one script, and **at most 25 lines back**; anything longer goes to a file and only its path returns.
3. **One owner per file.** Two agents never edit the same file at the same time. Shared files (routes, types, schema, lockfile, configuration) stay with the leader or go in their own wave. Agents work in the same folder and branch; an isolated worktree may start from the main branch and miss the current work, so use one only after checking its base.
4. While they work, the leader advances on something else that is useful, without repeating their task.
5. **Review each delivery before using it**: compare it with the request and the project's definitions, open the real files, and require evidence. Return it once with the exact problem, then change agent or model. Significant decisions follow `decisions.md`: challenge by a stronger agent, at most two rounds, consensus with evidence.
6. Join the results: solve contradictions by looking at the code, never by majority. Run the full checks once at the end.
7. An agent that fails or returns little: improve the brief and try once more on the same model; go up one model only if judgement was missing. Then do it directly and say so.
8. Tell the user in one line who is working on what. At the end, report the result, not the process, plus one line with the team by model, such as "Equipe: 2 Haiku, 1 Sonnet", and the reason for each Opus.

## 4. Usual teams
The table shows whom to choose; **section 2 sets how many**. Trivial work uses no row. If a row has more agents than the size allows, keep the ones that check the main risk.

| Route | Team |
|---|---|
| plan | `scout` for facts (code, decisions, terms and history); `architect` only when the choice is hard to undo |
| system | `scout` for the current state; the leader drafts; `architect` challenges the parts hard to undo; `threat-modeler` if it exposes data or takes outside input |
| build | small: the leader builds and tests, `code-reviewer` checks. Medium or more: `scout`, one `builder` per slice with its own tests, one `code-reviewer` at the end; `ux-tester` only for a new screen or flow. Changing a rule of reason 1: `security-auditor`. New export, sharing or collection of personal data: `privacy-auditor` instead of a second general review |
| build in guide mode | `builder` prepares the next step while `scout` checks what the user has just typed; `code-reviewer` at the end of the slice |
| debug | `scout` for logs, recent changes and similar uses; the leader tests the hypotheses and writes the regression test; `architect` after two failed attempts |
| review | `code-reviewer`, which also points out test gaps; `security-auditor` only if the change alters one of the rules of reason 1; `ux-tester` for a new screen |
| architecture, debt | `code-analyzer` with `scout`; `architect` for the chosen candidate |
| simplify | the leader simplifies; `scout` runs the tests; `code-reviewer` only if there are no tests to prove that behavior is the same |
| prototype, design | one `builder` per version, in separate files; then `ux-tester` |
| release | `scout` for the checklist evidence and to run the suite; `security-auditor` on the diff |
| incident | `scout` for logs and `scout` for recent changes, at once; `security-auditor` if an attack is possible. Every action stays with the leader and the user |
| update | `scout` runs `stack_check.py` and finds the uses; the leader reads migration guides; one `builder` at a time on dependencies, `scout` runs the tests; `security-auditor` only to decide whether a serious CVE reaches the project |
| map | one `scout` per area writes the notes back to the leader, who saves them |
| docs | `builder` writes, `scout` checks that commands and paths exist |
| context, handoff | `scout` checks facts, the leader writes |
| status | one `scout` per project for Git activity; the leader reads connected trackers |
| teach | the leader teaches; `scout` finds real examples in the code |
| audit, fix | as described in `devsec-audit` and `devsec-fix` |

If agents are not available in the environment, do the same steps in sequence and keep the independent check as a separate pass.
