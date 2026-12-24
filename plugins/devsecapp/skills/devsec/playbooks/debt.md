# Debt - decide what is worth paying

1. **Collect** from evidence: `code-analyzer`, files that change and break most, slow or unstable tests, `TODO`/`FIXME`, conscious shortcuts (`git grep --untracked -nE '(#|//|/\*|--) ?shortcut:'`; skip notes about keyboard shortcuts, one row each with limit and when to redo; without a condition to redo, mark it as forgotten), outdated or abandoned dependencies (`devsec-freshness`), manual deploy steps, missing monitoring or backup, missing documentation.
2. **Classify**: code, architecture, tests, dependencies, documentation, infrastructure. Open vulnerabilities do not belong here: they go to `devsec-fix`.
3. **Score** 1 to 5: impact on daily work, risk of leaving it, effort to fix. Priority = (impact + risk) x (6 - effort). The score orders the discussion; it does not replace judgement.
4. **Show at most ten**: item, evidence (`file:line` or number), cost of leaving it, effort, priority.
5. **Plan in three groups**: now (small and risky), together with the next feature in that area, and accepted for now with the condition that would change the decision. Never propose a full rewrite without showing why smaller steps fail.

Then continue with `architecture.md` for structure or `simplify.md` for local cleanup.
