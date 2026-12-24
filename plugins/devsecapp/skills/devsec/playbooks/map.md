# Map - read the project once, then go straight to the place

The script reads every text file, without spending tokens, and stores symbols with line ranges, links between files, routes, tables, variable names and document headings in `.devsecapp/map/`. You add the meaning: notes and dictionary terms. It re-reads only what changed.

Run it inside the project, always with the full command, because shell variables do not survive between calls: `python3 "<plugin root>/scripts/project_map.py" <command>`. Below, `map` stands for that whole command.

## Look something up (every route)
1. `map find "<words from the request>"`, trying the code's language too ("reserva booking"). It refreshes the map by itself.
2. `map show <file>` for its outline, `deps` for what it uses, `impact` for what may break.
3. Read **only the indicated lines** plus what they directly need. The map says where, never what: always read the real code before stating how it works or changing it.
4. Nothing found, or the result looks wrong: use grep, then record what was missing.
5. Before changing a shared file, run `impact` and confirm dynamic uses with grep.

## Record while working
After understanding a file or concept that took effort, save it at once:
- `map note <file> "<what it is responsible for, in one line>"`
- `map term "<business word>" "<what it means here>" --at <file> [<file>...]`

Write in the user's language, using the words they use to ask. This is what makes "onde fica o cancelamento?" find `voidBooking.ts`. Only confirmed facts; no secrets or personal data. If `GLOSSARY.md` exists, keep the same terms.

Several agents may save at the same time: nothing is lost.

## Is the search good?
When someone complains that the map does not find things, measure before changing anything. Write 10 to 20 real questions in `.devsecapp/map/perguntas.jsonl`, one per line: `{"query": "onde cancela a reserva", "expected": "src/reserva.ts"}`. `map eval .devsecapp/map/perguntas.jsonl` shows how many came in the first five and which failed. The cure is usually a note or a term in the user's words. Repeat to confirm.

## First full reading (when the user asks to map the project)
1. `map build`, then read `.devsecapp/map/MAPA.md`.
2. `map todo -n 30` lists the most connected files without a note. Read them in batches and write one note each. For a large project, give one area to each `scout`; they return only `file: note` lines and you save them.
3. Record 10 to 30 terms: main entities, rules, flows and abbreviations.
4. Report in a few lines: areas, main flows, how many files have notes, what was left out. Offer to continue with the next batch instead of reading everything at any cost.

## Keep it healthy
- "nota antiga" means the file changed after the note: check it when you next read that file and rewrite the note.
- `map build --full` rebuilds from zero and keeps notes and terms.
- The folder ignores itself in git, so the map stays on this computer. To share notes with a team, change `.devsecapp/map/.gitignore` to allow `notes.json`, after a yes.
- Limits: ignored files, `.env`, keys, generated code and files over 1 MB stay out. Links built at run time are invisible. Line ranges are approximate outside Python.
