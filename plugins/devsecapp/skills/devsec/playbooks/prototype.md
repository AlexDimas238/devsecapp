# Prototype - throwaway code that answers one question

Write the question at the top. If it is unclear, ask.

**"Do these rules or states work?"** One self-contained HTML file that opens with a double click. Keep the logic as pure functions separate from the page. Show the full current state in business words, one button per action, and two or three guided scenarios: the normal path, an awkward case and something that must be refused.

**"What should this look like?"** Three versions that differ in layout and hierarchy, not only color. Prefer showing them inside the existing page with its real surroundings, switched by `?variant=a|b|c` and disabled in production builds. Read-only data, no real writes.

Rules for both:
- name it `prototype` and keep it outside the main code path;
- fake or anonymized data only, never real personal data, no production credentials;
- in memory, no tests, no polish beyond what the question needs;
- starts with one command or one click.

When it has answered the question, write down the answer and the reason (in the spec, or an ADR if it qualifies). Rebuild the chosen idea properly through `build.md`. Suggest deleting the prototype or keeping it on a separate branch; do not merge it.
