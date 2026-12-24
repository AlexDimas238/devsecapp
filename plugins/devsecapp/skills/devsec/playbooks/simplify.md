# Simplify - clearer code, same behavior

1. **Scope**: the files the user named, or the current diff. Never the whole repository by default.
2. **Safety net**: run the tests that cover it. If there are none, say so and offer to write them first.
3. **Propose** the changes as a diff with one reason each, before editing. Approval point: on a work branch, apply it. In guide mode, only show them.
4. **Good targets**: dead code, duplicated logic, deep nesting, nested ternaries, misleading names, conditions that can return early, abstractions with one user, comments that repeat the code, own code for what the language, the platform or an installed dependency already does, options nobody uses. Moved or joined code keeps its validation and error handling. Before calling something unused, search for dynamic uses, tests and configuration.
5. **Follow the project's style**, not a personal one. Clear beats short. Keep public contracts, error behavior, logs others depend on, and comments that explain why.
6. **Verify**: same tests, type check and lint before and after. Revert anything that changes behavior.

If the honest answer is "this is already fine", say that and change nothing.
