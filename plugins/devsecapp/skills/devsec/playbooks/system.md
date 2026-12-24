# System - design a system, API or data model

1. **Requirements**: what it must do; how many users, records and requests now and at the target date; acceptable response time and downtime; budget, deadline, team, current stack. Mark each number as given or assumed. Settle the open ones with `plan.md` rounds.
2. **Do the arithmetic**: requests per second at peak, storage growth, connections, cost. Show the calculation. Design for the stated target with some margin, not for an imaginary scale.
3. **Draw the smallest design that meets it**: components, data flow, trust boundaries, one diagram. Each extra component (queue, cache, separate service) must name the requirement it serves.
4. **Data**: entities, relations, keys, constraints enforced by the database, indexes for the real queries, history and audit trail, retention, personal data and who may see it.
5. **Contracts**: operations with input, output, errors, permission, pagination, limits, and what happens when the same request arrives twice.
6. **Failure**: for each dependency, what the user sees when it is slow, down or returns nonsense. Timeouts, retries with limits, backup and restore time, what is monitored and who is alerted. A timeout after sending is "unknown", not "failed": check before repeating.
7. **Security**: run `threat-modeler` on the draft when it has login, personal data, payments, files or external integrations. The columns "Correct" of `skills/devsec-audit/references/web-app-checks.md` (plugin root) are requirements of the design, not only of the audit.
8. **Trade-offs**: at least one real alternative and why it lost, what becomes harder, and the sign that it is time to revisit.

When reviewing an existing design, use the same list and report only gaps and risks, ranked. Save to `docs/specs/` or offer an ADR only after the user agrees. Next step: `build.md`.
