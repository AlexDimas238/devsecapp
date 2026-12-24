# Handoff - continue somewhere else without starting over

Write `.devsecapp/handoffs/<YYYY-MM-DD>-<slug>.md`, or another folder the user chooses. Before saving inside a repository, make sure `.devsecapp/handoffs/` is ignored by git, or ask. Contents, one page at most:

1. Date, time, branch and commit; a note that the state may have changed since and must be checked.
2. Goal of the work and what the next session should do first.
3. Done, with how it was verified. In progress. Not started.
4. Decisions made by the user, and separately, suggestions not yet accepted.
5. Rules the next session must follow (coding mode, what must not be touched, conventions).
6. Problems, failed attempts and why they failed.
7. Open questions, each with a recommendation.
8. Links or paths to the spec, ADRs, audit report and changed files. Point to them, do not copy them.

No passwords, keys, personal data or production addresses that are not public. Finish by showing a short text the user can paste in the new chat, and the same content in the conversation if they will continue on another device.
