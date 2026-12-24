# Docs - technical documentation someone can act on

1. **Reader and task**: who reads it and what they need to do afterwards. One document, one purpose.
2. **Read the code and configuration first.** Every command, path, variable and endpoint comes from there. Mark what could not be confirmed.
3. **Pick the shape**:
   - **README**: what it is, start in under five minutes, configuration, tests, deploy, owner.
   - **API**: per operation, permission, input, output, errors, limits and one real example without real data.
   - **Runbook**: when to use it, access needed, numbered steps with the expected result of each, how to undo, what to do if a step fails, who to call.
   - **Architecture**: goal, diagram, main parts, data flow, external dependencies, links to ADRs.
   - **Onboarding**: prepare the environment, first change from start to end, where things are, who to ask.
   - **User guide**: tasks in the words of the screen, no internal terms.
4. **Write**: most useful first, short sentences, exact commands ready to copy, link instead of repeating.
5. **Test it**: run the commands that are safe, open the links, follow the steps as a newcomer. Say what was not tested.
6. **Keep it alive**: put it next to the code, state owner and last check, and remove what it replaces.

No secrets, personal data or internal addresses in anything that may be public.
