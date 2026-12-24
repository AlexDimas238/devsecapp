# Architecture - make future changes cheaper

Report first when the user asked for an opinion. When they asked for the improvement itself, choose the strongest candidate by `references/decisions.md` (it is a significant decision, so it is challenged) and do it on a work branch.

## 1. Look where change happens
If the user named an area, use it. Otherwise find the files that change most (`git log --since="6 months ago" --name-only --format=`) and start there; code nobody touches rarely repays a refactor. Read the glossary and the ADRs first.

## 2. Look for friction
- One idea requires jumping across many small files.
- A module whose interface is as complicated as what it does.
- The same rule, permission check or query repeated by callers.
- One change that always forces edits in several places.
- Logic that can only be tested by replacing internals.
- Layers that only forward calls.

**Removal test**: imagine deleting the module. If the complexity disappears, it was only passing things along. If it spreads to many callers, the module earns its place.

A good module hides a lot behind a small interface. The interface is everything a caller must know: types, order of calls, errors, configuration and cost. Add an abstraction only when two real implementations exist; a test double plus production can count, a "maybe later" does not.

## 3. Present candidates
At most five, strongest first. For each: files, problem with a concrete example, proposed change, what gets easier, risk and effort, a small before/after diagram, and strength (strong, worth exploring, speculative). If a candidate contradicts an ADR, say so. End with the one you would do first. Offer a visual page only if the user wants one; save it outside the repository.

## 4. Work out the chosen one
Interview with `plan.md`. If the interface is not obvious, sketch at least two really different versions (fewest entry points, easiest for the most common caller) and compare them before choosing. Classify dependencies: pure logic is tested directly; a database uses a local instance; your own remote service sits behind an interface; third parties are replaced in tests.

## 5. Change safely
Cover current behavior with tests, move in small steps that keep the suite green, and never mix the refactor with new behavior. When tests at the new interface cover the old ones, propose removing the old ones.
