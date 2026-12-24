# Plan - question the idea, then record it

Goal: no silent assumption left before code is written. Output: shared understanding, plus a spec, terms and decisions when they are worth keeping.

## 1. Ground yourself
Read the relevant code, `GLOSSARY.md`, `docs/adr/` and existing specs. Anything the repository can answer is looked up, not asked.

## 2. Interview in rounds
Treat the plan as a tree of decisions where some depend on others.
- Each round asks only decisions whose prerequisites are settled, at most five, numbered, in plain language.
- Every question carries your recommended answer and its reason, worded so that "sim" accepts it. The user may answer "1 sim, 2 não, 3 ...".
- Wait for the answers, then work out which decisions opened or disappeared, and ask the next round.
- Cover what applies: problem and user, scope and explicit non-goals, data and its owner, permissions, failure and empty states, limits and volume, migration of existing data, security and personal data, how success is checked, rollback.
- Probe with concrete cases ("two managers edit the same record at once: who wins?").
- Point out contradictions with the code, the glossary or an earlier answer immediately.
- Challenge weak ideas honestly, including the user's favorite. If something is a bad trade, say so and why.

The user can stop at any time. Then list what is still open and the default you would assume for each.

## 3. Keep terms consistent
When a word is vague or used with two meanings, propose one term. With the user's agreement, record it in `GLOSSARY.md` (created at the first term): the term in bold, one or two sentences saying what it is, and the words to avoid. Only terms specific to this project; no implementation details.

## 4. Record decisions sparingly
Offer an ADR in `docs/adr/NNNN-title.md` only when the decision is hard to reverse, would surprise a future reader **and** came from a real trade-off. Header with status (proposed, accepted, superseded), date and who decided. One paragraph is enough: context, decision, reason. Add the options considered, with why not, when someone would suggest them again, the costs accepted, and **"Rever quando"**: the measurable sign that would reopen the decision. When a decision changes, write a new ADR that says which one it replaces and mark the old one as superseded, so audits can follow the history.

## 5. Compare approaches when the shape is open
For a change that is large or hard to undo, show two or three real alternatives (smallest change, cleanest structure, middle ground) with cost, risk and what each makes harder later. Recommend one.

## 6. Close
Summarize the decisions and ask for confirmation. After it, offer to write `docs/specs/<slug>.md`: problem, goal, non-goals, numbered requirements (`R1`, `R2`...) that can each be checked, edge cases, data and permissions, acceptance criteria, rollback, open questions. The numbers let `code-reviewer` compare code with spec. Do not start building until the user says so.
