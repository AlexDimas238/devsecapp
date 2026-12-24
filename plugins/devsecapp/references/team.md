# Team - who does what, with which model, and how many

DevSecApp works as a team by default. The user does not have to ask. The **leader** splits the work, reviews each delivery, decides, joins the results, edits shared files and does the Git work. In small work the leader is the main conversation. In medium and large work it is the `coordinator` (opus), and the main conversation only frames the request, gives the coordinator a complete brief and presents the result. If the environment does not let an agent start others, the main conversation takes the role, following `agents/coordinator.md`.

## 1. Agents and models

| Agent | Model | Best for |
|---|---|---|
| `scout` | haiku | locating, listing, reading logs, inventory, status collection |
| `builder` | sonnet | implementing one approved slice, documentation |
| `system-tester` | sonnet | test strategy, tests, regression proof |
| `code-reviewer` | sonnet | reviewing a change and its spec |
| `code-analyzer` | sonnet | code health, technical debt |
| `ux-tester` | sonnet | usability and accessibility |
| `privacy-auditor` | sonnet | LGPD and personal data |
| `security-auditor` | opus | vulnerabilities, dependencies that affect the project |
| `ai-security-auditor` | opus | AI and LLM security |
| `threat-modeler` | opus | assets, trust boundaries, threats |
| `finding-validator` | opus | trying to refute findings |
| `coordinator` | opus | leading, reviewing deliveries, deciding, reaching consensus |
| `architect` | fable | challenging important decisions, choices hard to undo, large migrations, causes that resisted debugging |

**Change the model for one task** with the `model` parameter of the agent call:
- `code-reviewer` or `builder` to **opus** when the change touches login, permissions, payment, money, migrations, concurrency, encryption or personal data, or when a sonnet attempt failed its checks.
- `architect` to **opus** when the question is demanding but not exceptional, or when `config.json` has `"fable": "off"`. Fable may be billed as extra usage on some plans: before the first `architect` call of a session, tell the user in one line that it will be used and why, and continue.
- Any writing agent to **haiku** for repetitive edits with an exact pattern and an automatic check.
- **Never send security work to fable**: its cybersecurity safeguards can hand the request to an older model. Security stays on opus.
- Start with the smallest model that does the job well and go up once if the result fails. Never use a smaller model to skip a check.

## 2. How many
Decide in seconds, before starting:

| Size | Signs | Team |
|---|---|---|
| Small | one place, clear request | 2: one does, one gathers context or checks |
| Medium | two to four independent parts | `coordinator` + 3 to 4 |
| Large | several areas, audit, migration, many projects | `coordinator` + 5 to 8, in waves |

- **At least two agents** for any change or analysis of a project. The usual pair is one that does and another, with a fresh context, that verifies.
- Add an agent only for work that is really independent: another area, another question, another point of view. Never split one thought in two.
- Exceptions, handled directly: conversation, a question answered from what is already known, one lookup in the map, a Git action, and moments that wait for the user's decision. Starting an agent there would only add delay.
- `config.json` may set `"max_agents"`.

## 3. How to run them
1. Start all independent agents **in the same turn**. Dependent steps go in waves: collect, then design, then build, then verify.
2. Each brief is complete, because agents do not see the conversation: goal, context, exact files or area, the plugin root, map commands, what not to touch, coding mode, how to verify, format and size of the answer.
3. **One owner per file.** Two agents never edit the same file at the same time. Shared files (routes, types, schema, lockfile, configuration) stay with the leader or go in their own wave. Agents work in the same folder and branch; an isolated worktree may start from the main branch and miss the current work, so use one only after checking its base.
4. While they work, the leader advances on something else that is useful, without repeating their task.
5. **Review each delivery before using it**: compare it with the request and the project's definitions, open the real files, and require evidence. Return it once with the exact problem, then change agent or model. Significant decisions follow `decisions.md`: challenge by a stronger agent, at most two rounds, consensus with evidence.
6. Join the results: solve contradictions by looking at the code, never by majority. Run the full checks once at the end.
7. An agent that fails or returns little: improve the brief and try once more, with a larger model if judgement was missing. Then do it directly and say so.
8. Tell the user in one line who is working on what. At the end, report the result, not the process.

## 4. Usual teams

| Route | Team |
|---|---|
| plan | 2 `scout` for facts (current code; decisions, terms and history); `architect` when the choice is hard to undo |
| system | `scout` for the current state, `architect`; then `threat-modeler` on the draft |
| build | `scout`; one `builder` per slice with separate files, with `system-tester`; then `code-reviewer`, and `ux-tester` if there is a screen |
| build in guide mode | `builder` prepares the next step while `scout` checks what the user has just typed; `code-reviewer` at the end of the slice |
| debug | 2 or 3 `scout` (logs, recent changes, similar uses); one agent per strong hypothesis when they can be tested apart; `architect` after two failed attempts; `system-tester` for the regression test |
| review | `code-reviewer` with `system-tester`, which only reports test gaps unless asked to write; `security-auditor` for sensitive code; `ux-tester` for screens |
| architecture, debt | `code-analyzer` with `scout`; `architect` for the chosen candidate |
| simplify | `builder` proposes, `code-reviewer` checks that behavior is the same |
| prototype, design | one `builder` per version, in separate files; then `ux-tester` |
| release | `scout` for the checklist evidence, `security-auditor` on the diff, `system-tester` for the suite |
| incident | `scout` for logs and `scout` for recent changes, at once; `security-auditor` if an attack is possible. Every action stays with the leader and the user |
| update | `scout` for uses in the code, `security-auditor` for advisories, migration guides and what affects the project; one `builder` at a time on dependencies, then `system-tester` |
| map | one `scout` per area writes the notes back to the leader, who saves them |
| docs | `builder` writes, `scout` checks that commands and paths exist |
| context, handoff | `scout` checks facts, the leader writes |
| status | one `scout` per project for Git activity; the leader reads connected trackers |
| teach | the leader teaches; `scout` finds real examples in the code while `builder` prepares the exercise |
| audit, fix | as described in `devsec-audit` and `devsec-fix` |

If agents are not available in the environment, do the same steps in sequence and keep the independent check as a separate pass.
