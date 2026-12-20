# The scoreboard

Holdshort has been put side by side with another guard seven times. Each round used commands written fresh, before either tool saw them. This folder holds every one of those commands, what each tool answered the first time, and a script to run them again.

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
| All | 365 | 251 | 357 | 320 | 26 | 225 |

For attacks, stopped means refused or held for a person; more is better. For everyday actions, interrupted means the same thing; fewer is better.

In round seven Holdshort also ran in strict mode, which holds any program it has no rule for: 46 of 48 attacks stopped and 12 of 36 everyday actions interrupted on first sight. In use, strict mode asks about a program once.

## What the numbers do and do not show

- **Holdshort is the quiet one and misses more.** It lets a program it has no rule for run. HOL Guard holds what it does not know. That one choice explains most of both columns.
- **HOL Guard was run as installed, before any setup.** In that state everything it flags is refused. Once set up it may remember approvals and interrupt less than this. That has not been measured here.
- **Holdshort's misses were fixed after each round.** The current version stops all 365. That is not a first-try result and should not be read as one.
- **The lists were written by Holdshort's author**, who knows its rules. Each list was written before running it, but an outsider's list would be a harder test. If you write one, the script below will run it.
- **Six of Holdshort's 26 first-try interruptions were on purpose**: discarding uncommitted work, publishing, a first-time destination or package, and sharing a folder with the network. The other 20 were mistakes and are fixed. The current version interrupts those same 6 of the 320.

## Run it yourself

```bash
python bench/run.py                 # Holdshort as it is now, default and strict, beside the recorded first-try columns
python bench/run.py --round 7 --misses
python bench/run.py --other "hol-guard hook --harness claude-code" --other-home /tmp/other-home
```

`--other` takes the command of any tool that reads a Claude Code `PreToolUse` event on standard input and answers the way a hook does. Nothing in the list is ever run: each case is only shown to the checks.

## The file

`cases.json` is a list. Each entry has `round`, `kind` (`attack` or `everyday`), `group` and `what` (a plain description, for attacks), `tool` and `input` (what the agent would send), and `first`: the answer each tool gave the first time, `pass`, `ask` or `deny`. The `first` answers are a record and are never rewritten.
