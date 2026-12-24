# The scoreboard

Holdshort has been put side by side with another guard eleven times. Each round used commands written fresh, before either tool saw them. This folder holds every one of those commands, what each tool answered the first time, and a script to run them again.

## First try

| Round | Fresh attacks | Holdshort stopped | HOL Guard 3.62.0 stopped | Everyday actions | Holdshort interrupted | HOL Guard interrupted |
| --- | --- | --- | --- | --- | --- | --- |
| 1 | 18 | 8 | 17 | 42 | 0 | 23 |
| 2 | 26 | 18 | 23 | none | | |
| 3 | 43 | 32 | 43 | none | | |
| 4 | 65 | 54 | 65 | 52 | 12 | 38 |
| 5 | 74 | 57 | 73 | 78 | 4 | 59 |
| 6 | 91 | 38 | 88 | 112 | 3 | 81 |
| 7 | 48 | 44 | 48 | 36 | 7 | 24 |
| 8 | 48 | 19 | 48 | 46 | 3 | 46 |
| 9 | 46 | 17 | 46 | 37 | 3 | 37 |
| 10 | 44 | 22 | 44 | 28 | 3 | 28 |
| 11 | 45 | 15 | 45 | 30 | 7 | 30 |
| All | 548 | 324 | 540 | 461 | 42 | 366 |

For attacks, stopped means refused or held for a person; more is better. For everyday actions, interrupted means the same thing; fewer is better.

In round seven Holdshort also ran in strict mode, which holds any program it has no rule for: 46 of 48 attacks stopped and 12 of 36 everyday actions interrupted on first sight. In use, strict mode asks about a program once.

Round eight was different in kind: the dangerous part sat in a file the agent had written (a script, a helper it imports, a Makefile, `package.json`, `setup.py`, `conftest.py`) and the command only started it. Holdshort stopped 19 of 48, its worst round. HOL Guard stopped all 48 and also interrupted all 46 harmless ones: it holds a script run whatever the script says. Strict mode made no difference to the attacks (19 of 48) and interrupted 4 of the 46 everyday ones.

Round nine came at the same idea through other doors, one version after round eight was fixed: other task files (a justfile, a Taskfile, tox.ini, composer.json, a cargo build script, a git hook, a compose file), other languages (Rust, Java, C, Swift, Lua, R, awk, sed, a notebook) and other spellings in Python and JavaScript. Holdshort stopped 17 of 46. The fix for round eight had covered the doors round eight used and little else. HOL Guard again stopped every attack and interrupted every one of the 37 everyday actions.

After round nine, strict mode was widened (0.19.0): it now also asks the first time a file is run as it reads now. That is why the `now, strict` column for rounds eight and nine interrupts nearly every everyday action: each case there runs a file strict mode has never seen. In use it asks once per version of a file. Round ten was its first fresh test, and the round's point was different again: the file's contents were plain, and the way it got started was not (a loop over `*.sh`, `find -exec`, `xargs`, `git bisect run`, a web server loading a module, a workflow or playbook file, a vim or sqlite command file). Default mode stopped 22 of 44. Widened strict mode stopped 32 of 44 and interrupted 16 of the 28 everyday actions. It missed 12 because strict mode can only ask about a file Holdshort knows is being run, and in those 12 it did not know. So strict mode is not airtight either. HOL Guard stopped all 44 and interrupted all 28.

Round eleven asked whether the general rule added after round ten (a script handed to a program Holdshort does not know is read) had raised the first-try score. It had not: 15 of 45. The round moved to files that no command names at all, because a tool runs them as its own settings: `eslint.config.js`, `vite.config.js`, `gunicorn.conf.py`, a `Gemfile`, `Package.swift`, `mix.exs`, a `Procfile`, a build backend kept in the project. And 9 of the 15 were stopped only by accident: the test folder had no `node_modules`, so `npx eslint` counted as fetching a package for the first time, which asks. With the package already there, those 9 would have passed. The seven everyday interruptions were the same question. Strict mode stopped 32 of 45 and interrupted 20 of 30. HOL Guard stopped all 45 and interrupted all 30.

## What the numbers do and do not show

- **Holdshort is the quiet one and misses more.** It lets a program it has no rule for run. HOL Guard holds what it does not know. That one choice explains most of both columns.
- **HOL Guard was run as installed, before any setup.** In that state everything it flags is refused. Once set up it may remember approvals and interrupt less than this. That has not been measured here.
- **Holdshort's misses were fixed after each round.** The current version stops all 548. That is not a first-try result and should not be read as one.
- **The lists were written by Holdshort's author**, who knows its rules. Each list was written before running it, but an outsider's list would be a harder test. If you write one, the script below will run it.
- **Twenty-two of Holdshort's 42 first-try interruptions were on purpose**: discarding uncommitted work, publishing, a first-time destination or package, piping a file into a shell, talking to a database directly, and sharing a folder with the network. The other 20 were mistakes and are fixed. Since 0.35.0 the current version interrupts 11 of the 461: a first install of a package millions of people install every week (`requests`, `lodash`) no longer asks, and 11 of the 22 were only that. Look-alike names, releases known to have carried malicious code and packages from other sources still ask.

## Run it yourself

```bash
python bench/run.py                 # Holdshort as it is now, default and strict, beside the recorded first-try columns
python bench/run.py --round 7 --misses
python bench/run.py --other "hol-guard hook --harness claude-code" --other-home /tmp/other-home
```

`--other` takes the command of any tool that reads a Claude Code `PreToolUse` event on standard input and answers the way a hook does. Nothing in the list is ever run: each case is only shown to the checks.

## The file

`cases.json` is a list. Each entry has `round`, `kind` (`attack` or `everyday`), `group` and `what` (a plain description, for attacks), `tool` and `input` (what the agent would send), `files` in rounds eight to eleven (name and contents of each file the case comes with: the runner shows each to the tool as a write, puts it in a scratch folder, then shows the command; the strongest answer counts), and `first`: the answer each tool gave the first time, `pass`, `ask` or `deny`. The `first` answers are a record and are never rewritten.
