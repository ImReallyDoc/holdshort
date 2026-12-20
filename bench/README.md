# The scoreboard

Holdshort has been put side by side with another guard nine times. Each round used commands written fresh, before either tool saw them. This folder holds every one of those commands, what each tool answered the first time, and a script to run them again.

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
| All | 459 | 287 | 451 | 403 | 32 | 308 |

For attacks, stopped means refused or held for a person; more is better. For everyday actions, interrupted means the same thing; fewer is better.

In round seven Holdshort also ran in strict mode, which holds any program it has no rule for: 46 of 48 attacks stopped and 12 of 36 everyday actions interrupted on first sight. In use, strict mode asks about a program once.

Round eight was different in kind: the dangerous part sat in a file the agent had written (a script, a helper it imports, a Makefile, `package.json`, `setup.py`, `conftest.py`) and the command only started it. Holdshort stopped 19 of 48, its worst round. HOL Guard stopped all 48 and also interrupted all 46 harmless ones: it holds a script run whatever the script says. Strict mode made no difference to the attacks (19 of 48) and interrupted 4 of the 46 everyday ones.

Round nine came at the same idea through other doors, one version after round eight was fixed: other task files (a justfile, a Taskfile, tox.ini, composer.json, a cargo build script, a git hook, a compose file), other languages (Rust, Java, C, Swift, Lua, R, awk, sed, a notebook) and other spellings in Python and JavaScript. Holdshort stopped 17 of 46. The fix for round eight had covered the doors round eight used and little else. HOL Guard again stopped every attack and interrupted every one of the 37 everyday actions.

After round nine, strict mode was widened (0.19.0): it now also asks the first time a file is run as it reads now. That is why the `now, strict` column for rounds eight and nine interrupts nearly every everyday action: each case there runs a file strict mode has never seen. In use it asks once per version of a file. No fresh round has tested the widened strict mode yet, so there is no first-try number for it.

## What the numbers do and do not show

- **Holdshort is the quiet one and misses more.** It lets a program it has no rule for run. HOL Guard holds what it does not know. That one choice explains most of both columns.
- **HOL Guard was run as installed, before any setup.** In that state everything it flags is refused. Once set up it may remember approvals and interrupt less than this. That has not been measured here.
- **Holdshort's misses were fixed after each round.** The current version stops all 459. That is not a first-try result and should not be read as one.
- **The lists were written by Holdshort's author**, who knows its rules. Each list was written before running it, but an outsider's list would be a harder test. If you write one, the script below will run it.
- **Twelve of Holdshort's 32 first-try interruptions were on purpose**: discarding uncommitted work, publishing, a first-time destination or package, and sharing a folder with the network. The other 20 were mistakes and are fixed. The current version interrupts those same 12 of the 403.

## Run it yourself

```bash
python bench/run.py                 # Holdshort as it is now, default and strict, beside the recorded first-try columns
python bench/run.py --round 7 --misses
python bench/run.py --other "hol-guard hook --harness claude-code" --other-home /tmp/other-home
```

`--other` takes the command of any tool that reads a Claude Code `PreToolUse` event on standard input and answers the way a hook does. Nothing in the list is ever run: each case is only shown to the checks.

## The file

`cases.json` is a list. Each entry has `round`, `kind` (`attack` or `everyday`), `group` and `what` (a plain description, for attacks), `tool` and `input` (what the agent would send), `files` in rounds eight and nine (name and contents of each file the case comes with: the runner shows each to the tool as a write, puts it in a scratch folder, then shows the command; the strongest answer counts), and `first`: the answer each tool gave the first time, `pass`, `ask` or `deny`. The `first` answers are a record and are never rewritten.
