# Status - what moved, what is stuck, what is next

1. **Period and audience**: today, the week, or since the last report; for the user, the team or a manager. Default: since the last working day, for the user.
2. **Collect, read-only**: `git log --since` on all branches by the user, open branches and uncommitted work, PRs and failing checks with `gh` when available, latest audit grade, open handoffs. If a project tracker is connected (Trello, Jira, Linear, GitHub Issues), read what moved. For several repositories, repeat per project.
3. **Write by result, not by commit**: "login accepts CPF" instead of "updated auth.ts".

```
<Project> - <period>
Feito: ...
Em andamento: ... (o que falta)
Travado: ... (motivo, quem ou o que destrava)
Próximo: ... (uma prioridade)
```

4. **Be honest**: separate finished and verified from written and not tested. Commit times do not measure hours worked; never invent hours, dates or percentages. No activity is a valid report.
5. **Across projects**: a short table with project, situation, next step and deadline, then flag what has had no movement for over 30 days and suggest at most three priorities.

Updating a board, posting or sending the report needs a yes.
