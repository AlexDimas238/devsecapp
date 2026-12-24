# Context - the project's instruction file

Covers `CLAUDE.md`, `AGENTS.md` and equivalents, which are read at the start of every session: each line must earn its place.

1. **Find** them all, including nested and local ones, and check whether each is tracked by git.
2. **Visibility**: a tracked file shows how the project is developed to everyone with access. If the user prefers it private, use the local variant (`CLAUDE.local.md`) or an entry in `.git/info/exclude` or `.gitignore`. If it is already tracked, explain that ignoring it does not erase it from the history.
3. **Check against reality**: run the documented commands that are safe, confirm the paths, look for things that changed.
4. **Report** before editing: what is wrong, outdated, missing, duplicated or obvious.
5. **Propose a diff** and treat it as an approval point: on a work branch, apply it and show it in the PR.

Worth keeping: exact commands, a short map of the code, rules that differ from the usual, traps that already cost time, what must never be touched. Remove general advice, long explanations, copies of what the code shows, one-off notes, and every secret. Move step-by-step procedures to documentation and link them.

After a session with useful discoveries, propose at most three new lines.
