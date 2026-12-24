# Build - one thin slice at a time

**Trivial change** (text, style or a value in one place, clearly requested): skip the interview and the plan approval. Make it, have it checked, show the diff. In guide mode, show the exact line to change. Everything else follows the steps below.

## 1. Pin what is being built
Use the spec, issue or request. If important behavior is undefined, run a short round from `plan.md` first. Restate the goal and the acceptance criteria in a few lines.

## 2. Learn the local way
Find similar code and follow its structure, naming, error handling and tests. Send `scout` for uses and similar code while you read the main files. Write down what the change touches: who calls it, what tests it, which settings and documents mention it.

**Write the least that solves the whole problem.** Before new code, answer in this order and stop at the first yes:
1. Can it be left out, because the request does not mention it? Say so in one line.
2. Does this project solve it somewhere? Follow that solution, even if you would write it differently.
3. Does the language, the browser, the framework or the database do it?
4. Does a package that is already in the lockfile do it? Adding another one must pay for itself.

Only then write new code, without settings or layers for needs that do not exist yet.

Short is not the goal, clear is: a line that needs decoding is worse than three. **Never cut** what was asked, validation of outside data, permission, error handling that prevents loss, accessibility, tests of logic that matters.

**Conscious shortcut**: mark it in the code as `shortcut: <limit>, <when to redo>`, such as `shortcut: até 500 clientes, paginar quando passar disso`. `debt.md` collects them. Never use it for security.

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
Run the full suite once. Review with `code-reviewer`, passing the spec path. Report what was built, what was verified, what was left out or not checked, risks the user must know, and then follow `references/git-policy.md` for commit, push and PR.
