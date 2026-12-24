# Git policy

Applies to every DevSecApp route that changes files in a project.

## 1. Check before the first change
```bash
git rev-parse --show-toplevel          # is there a repository?
git branch --show-current              # which branch? (empty = detached HEAD)
git symbolic-ref --short refs/remotes/origin/HEAD   # default branch, when known
git status --short                     # work that was already there
```
Protected branches: the default branch, plus `main`, `master`, `production` and any listed in `.devsecapp/config.json` `"protected_branches"`. If the current branch cannot be determined, treat it as protected.

## 2. What is allowed
| Situation | Commit, push, PR |
|---|---|
| No repository | Say so and offer to create one. Do not run `git init` without a yes. |
| Protected branch or detached HEAD | Do not commit or push here without an explicit yes. **Create a work branch first**, without asking, then follow the next row. |
| Work branch | Allowed without asking: commit, push that branch and open or update its PR. |

### Creating the work branch
- Do it before the first change: `git switch -c <name>`. Follow the naming the repository already uses (`git branch -a`); otherwise `<type>/<short-topic>`, such as `feat/filtro-data` or `fix/login-cpf`.
- If the remote is reachable, run `git fetch` first. When the local protected branch is only behind, start from its updated remote version; when it has commits of its own, start from the current commit and tell the user.
- Uncommitted changes that were already there come along to the new branch. Do not stash, discard or commit them; if they touch the same files as this task, ask how to proceed.
- If the current branch is a work branch for a different subject, create another one from the protected branch instead of mixing subjects.
- Tell the user the branch name in one line.

`"git": "ask"` in `.devsecapp/config.json` asks before each commit, push and PR on every branch. The repository's own rules can only make this table stricter. Only the user, in the conversation, can allow a commit on a protected branch.

## 3. Always ask, on any branch
Committing on a protected branch, merging a PR, pushing to a protected branch by any path (`HEAD:main` included), force push, rewriting published history, deleting branches, creating tags or releases, changing repository settings, and pushing a branch that deploys to production.

## 4. How to commit
- Only files of this task, added by name. Never sweep in changes that were already in the tree.
- Relevant tests pass and the pre-commit check runs. Never use `--no-verify`. If a check fails, fix it or stop and report.
- No secrets, `.env` files, personal data or generated reports. Reports and baselines that list open vulnerabilities are committed only in a private repository and after a yes.
- Small commits in the repository's message style, saying what changed and why. No tool signature or co-author line unless the user or the repository's policy asks for one.
- PR: what changed, how it was verified, risks, and what was not tested.
- In `guide` mode, commit the user's code only after they say the step is done and it was verified.

## 5. When the user asks for a Git action
The leader does it directly, without a team. For a merge, look up the PR, its target, the state of the checks, conflicts and whether it triggers a deploy; tell the user in two lines. If they already asked for that merge and nothing unexpected came up, proceed; otherwise ask once. Never merge with failing checks unless the user insists after being told.

Finish by telling the user the branch, the commits and the PR link.
