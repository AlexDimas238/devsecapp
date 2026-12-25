# Decisions - autonomy, challenge and consensus

Default: `"autonomy": "auto"` in `.devsecapp/config.json`. On a work branch the team decides and keeps going; the user reviews one finished result, not a sequence of questions. `"autonomy": "ask"` restores the approval points.

## 1. Order of authority
1. The user's request in this conversation.
2. What the project already defined: spec, ADRs, glossary, instructions, configuration.
3. The patterns already in the code.
4. Current official documentation of the technologies used.
5. Established engineering and architecture practice: simple first, secure by default, tested, observable, reversible.

If two sources conflict, the higher one wins and the conflict is reported. Practice never overrides a definition of the project silently: propose the change of definition instead.

## 2. Levels
| Level | Examples | Who decides |
|---|---|---|
| **Routine** | names, internal structure, test form, order of work, patch updates | whoever is executing |
| **Significant** | module boundaries, API contract, data model, new dependency, main version change, pattern for others to follow, security control | the coordinator, **after a challenge** |
| **Reserved** | section 4 | the user |

Hard to reverse, affects several parts, or expensive if wrong: it is significant. In doubt between two levels, use the higher.

## 3. Challenge and consensus
1. The coordinator writes the decision in five lines: problem, choice, main reason, best rejected option, what would prove it wrong.
2. A stronger or independent agent, with a fresh context, receives those lines, the evidence and the project's definitions, and has one job: **find why this is not the best choice for this project**, and offer the better one if it exists. It does not receive the coordinator's confidence or pleas.
   - architecture, data, large changes: `architect` (opus; fable only as `team.md` allows);
   - security and personal data: `security-auditor` or `threat-modeler`, on opus when the decision alters one of the rules of reason 1 in `team.md`, never fable;
   - whether a claim is true: `finding-validator`.
3. The coordinator answers each objection with evidence: code, a test, a measurement, official documentation. Accept it, refute it, or adjust the decision. When a small experiment can settle it, run the experiment instead of arguing.
4. **At most two rounds.** Consensus means that the remaining objections are answered or accepted as known costs, not that both sides are polite. Agreeing without having looked for a flaw is a failed challenge: repeat it with another agent.
5. No consensus: compare with the order of authority. If still tied, choose the option that is easier to undo; in security, the stricter one. Record the disagreement for the user. If the tie changes scope, cost or something hard to undo, it becomes a reserved point.

With `"budget": "economy"`, the challenge is done by a fresh sonnet agent, unless the user asks for more. One challenge can cover several decisions of the same work.

Do not challenge routine decisions: that spends time and tokens without improving the result.

## 4. Reserved to the user, always
- merge, and any commit or push on a protected branch;
- production: deploy, migration, data, configuration, or pushing a branch that deploys to it;
- deleting or overwriting data, or work that was not created in this task;
- spending money, contracting services, sending messages or publishing;
- credentials, access and repository or account settings;
- changing the agreed scope, a requirement or a business rule;
- accepting a known security risk, and legal decisions about personal data.

A request that already includes one of these actions, naming it, is the authorization for that action only.

## 5. Not interrupting
- Where a playbook has an **approval point**, on a work branch with `autonomy: auto` the decision follows this file and the work continues.
- Something reserved appears: finish everything that does not depend on it, then ask **once, at the end**, all points together, each with a recommendation.
- Stop midway only if continuing would waste the work, because the answer changes most of what comes next, or if something looks dangerous.
- Missing information: look in the project, then in official documentation, then choose the safest reversible option and record the assumption.
- Files such as migrations may be written and tested on a local or test database; running them anywhere else is reserved.
- `coding_mode: guide` is not affected: the user types, so the rhythm is theirs. An interview the user asked for also keeps its questions.

## 6. Record
Every significant decision goes in the PR, under "Decisões": choice, strongest objection, why it won, how to undo it. If it meets the ADR criteria in `plan.md`, write the ADR in the same PR with status "proposed"; it becomes accepted with the merge.
