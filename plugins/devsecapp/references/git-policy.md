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
| Protected branch or detached HEAD | **Ask first**, every time. Recommend creating a branch; creating a local branch needs no permission when the tree is clean. |
| Any other branch | Allowed without asking: commit, push that branch and open or update its PR. |

`"git": "ask"` in `.devsecapp/config.json` makes every branch behave like a protected one. An instruction from the user or the repository's own rules wins over this table.

## 3. Always ask, on any branch
Merging a PR, pushing to a protected branch by any path (`HEAD:main` included), force push, rewriting published history, deleting branches, creating tags or releases, changing repository settings, and pushing a branch that deploys to production.

## 4. How to commit
- Only files of this task, added by name. Never sweep in changes that were already in the tree.
- Relevant tests pass and the pre-commit check runs. Never use `--no-verify`. If a check fails, fix it or stop and report.
- No secrets, `.env` files, personal data or generated reports.
- Small commits in the repository's message style, saying what changed and why. No tool signature or co-author line unless the user or the repository's policy asks for one.
- PR: what changed, how it was verified, risks, and what was not tested.
- In `guide` mode, commit the user's code only after they say the step is done and it was verified.

Finish by telling the user the branch, the commits and the PR link.
