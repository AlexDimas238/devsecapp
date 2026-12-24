# Map - read the project once, then go straight to the place

The script reads every text file, without spending tokens, and stores symbols with line ranges, links between files, routes, tables, variable names and document headings in `.devsecapp/map/`. You add the meaning: notes and dictionary terms. It re-reads only what changed.

`MAP="python3 $PLUGIN/scripts/project_map.py"`, run inside the project.

## Look something up (every route)
1. `$MAP find "<words from the request>"`, trying the code's language too ("reserva booking"). It refreshes the map by itself.
2. `$MAP show <file>` for its outline, `deps` for what it uses, `impact` for what may break.
3. Read **only the indicated lines** plus what they directly need. The map says where, never what: always read the real code before stating how it works or changing it.
4. Nothing found, or the result looks wrong: use grep, then record what was missing.
5. Before changing a shared file, run `impact` and confirm dynamic uses with grep.

## Record while working
After understanding a file or concept that took effort, save it at once:
- `$MAP note <file> "<what it is responsible for, in one line>"`
- `$MAP term "<business word>" "<what it means here>" --at <file> [<file>...]`

Write in the user's language, using the words they use to ask. This is what makes "onde fica o cancelamento?" find `voidBooking.ts`. Only confirmed facts; no secrets or personal data. If `GLOSSARY.md` exists, keep the same terms.

## First full reading (when the user asks to map the project)
1. `$MAP build`, then read `.devsecapp/map/MAPA.md`.
2. `$MAP todo -n 30` lists the most connected files without a note. Read them in batches and write one note each. For a large project, split areas among up to three subagents that return only `file: note` lines, and save them yourself.
3. Record 10 to 30 terms: main entities, rules, flows and abbreviations.
4. Report in a few lines: areas, main flows, how many files have notes, what was left out. Offer to continue with the next batch instead of reading everything at any cost.

## Keep it healthy
- "nota antiga" means the file changed after the note: check it when you next read that file and rewrite the note.
- `$MAP build --full` rebuilds from zero and keeps notes and terms.
- The folder ignores itself in git, so the map stays on this computer. To share notes with a team, change `.devsecapp/map/.gitignore` to allow `notes.json`, after a yes.
- Limits: ignored files, `.env`, keys, generated code and files over 1 MB stay out. Links built at run time are invisible. Line ranges are approximate outside Python.
