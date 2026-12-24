# Build - one thin slice at a time

**Trivial change** (text, style or a value in one place, clearly requested): skip the interview and the plan approval. Make it, have it checked, show the diff. In guide mode, show the exact line to change. Everything else follows the steps below.

## 1. Pin what is being built
Use the spec, issue or request. If important behavior is undefined, run a short round from `plan.md` first. Restate the goal and the acceptance criteria in a few lines.

## 2. Learn the local way
Find similar code and follow its structure, naming, error handling and tests. Send `scout` for uses and similar code while you read the main files. List the files you expect to touch.

## 3. Agree on the plan and the test points
Show the slices in order. Each slice crosses all needed layers and leaves the system working. For each, name the public point where it will be tested and what that test catches. Approval point (`references/decisions.md`): on a work branch, continue with the plan, recording the assumptions; in guide mode or with `autonomy: ask`, wait for a yes.

## 4. Work each slice test-first
1. One failing test for one behavior. Run it and see it fail for the right reason.
2. The least code that makes it pass.
3. Type check and the related tests.
4. Next slice. Cleanup waits until the slice is green.

Good tests go through the public interface, survive a refactor, and compare with a value known independently, never recomputed the way the code does. Replace only what is outside your control (external APIs, clock, randomness); prefer a real test database. Do not write all tests up front.

If tests do not make sense for a slice (copy, styling, configuration), say so and state how it will be checked instead.

## Guide mode (`coding_mode: guide`)
The user types everything. For each step give:
- the file path and whether it is new or changed, and exactly where the code goes;
- the complete code for that step, small enough to type in one sitting;
- why it exists and what each important part does, before the technical name;
- the command to run and the result to expect.

Then stop and wait. When the user says it is done, read the real file, compare it with the step, and point out typos or differences before continuing. Never "fix" their file yourself. Remember that edit hooks do not see hand-typed code: suggest `devsec-ci` once if the repository has no pre-commit check.

## 5. Finish
Run the full suite once. Review with `code-reviewer`, passing the spec path. Report what was built, what was verified, what was left out, and then follow `references/git-policy.md` for commit, push and PR.
