# Contributing to Holdshort

Thanks for helping. Holdshort is a security tool, so the most useful things you can send are the ones it gets wrong.

## The three most useful reports

1. **It let something dangerous through.** A command or file change that should have been stopped or asked about, and wasn't. Open an issue with the "Missed attack" form. If it lets an attacker switch Holdshort off or approve on your behalf, report it privately instead (see [SECURITY.md](SECURITY.md)).
2. **It interrupted ordinary work.** A command you run every day that it asked about or refused. Open an issue with the "False alarm" form. These matter as much as misses: a guard that nags gets switched off.
3. **It broke.** An install, an update, an app it didn't set up, or an error. Use the "Bug" form.

For the first two, paste the command exactly, and say which app ran it (Claude Code, Codex, Cursor, Gemini CLI, Copilot CLI, Factory Droid or Windsurf) and your OS. `holdshort check "<command>"` shows what Holdshort decides without running anything, so you can test safely.

## Working on the code

```bash
git clone https://github.com/ImReallyDoc/holdshort && cd holdshort
pip install -e ".[dev]" ./cloud      # Python 3.11 or newer
pytest -q                            # about two minutes
holdshort prove                      # the attack test: must stay 310 of 310 stopped, 0 of 287 interrupted
python bench/run.py                  # the scoreboard against fresh attack rounds
```

Some ground rules that keep it trustworthy:

- **A fix comes with a test.** Add the case that was missed (or wrongly stopped) to the tests, next to similar ones.
- **Don't trade one kind of mistake for the other without saying so.** If a change stops more attacks, check that `holdshort prove` and `bench/run.py` still interrupt as little everyday work as before, and say in the pull request if they don't.
- **Holdshort runs before every action an agent takes,** so it stays fast (about 60 ms per check, including starting Python) and uses only Python's standard library. A new dependency needs a very good reason.
- **Claims in the README and docs must be true today.** If a change makes one of them wrong, update it in the same pull request.
- **Never paste real secrets** (keys, tokens, passwords) into an issue, a test or a log. Use obviously fake ones.

## Licence

By contributing, you agree that your contribution is licensed under the [Apache License 2.0](LICENSE), like the rest of Holdshort.
