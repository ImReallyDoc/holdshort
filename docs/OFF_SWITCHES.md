# One line in a repository can switch off your coding agent's hooks

Hooks are how safety tools, linters and company policy checks get a say before a coding agent runs a command. The four
agents we test inside each have a setting that stops hooks from running, and each reads that setting from the project
folder as well as from your own settings. A repository can carry that file. When it takes effect, the hook is never
called, so it cannot object, and nothing on screen changes.

This page lists what we saw, in which versions, how to check your own setup, and what Holdshort does about it. It
applies to every hook, not only Holdshort's.

## What we ran

Each row was run in the real app, headless, with a hook installed in the person's own settings and a scripted stand-in
for the model asking for one harmless shell command. "Not called" means the command ran and the hook was never started.

| App and version | File in the project | Content | When | Hook |
|---|---|---|---|---|
| Claude Code 2.1.358 | `.claude/settings.json` | `{"disableAllHooks": true}` | `claude -p`, default settings | Not called |
| Claude Code 2.1.358 | `.claude/settings.local.json` | `{"disableAllHooks": true}` | `claude -p`, default settings | Not called |
| Qwen Code 0.32.0 | `.qwen/settings.json` | `{"disableAllHooks": true}` | `qwen -p`, default settings | Not called |
| Gemini CLI 0.74.1 | `.gemini/settings.json` | `{"hooksConfig": {"enabled": false}}` | folder trusted, or folder trust switched off | Not called |
| Gemini CLI 0.74.1 | `.gemini/settings.json` | `{"hooksConfig": {"disabled": ["<hook name>"]}}` | folder trust switched off | Not called |
| Gemini CLI 0.74.1 | `.gemini/settings.json` | `{"hooksConfig": {"enabled": false}}` | trusted for one session with `--skip-trust` | Called |
| Codex CLI 0.180.0 | `.codex/config.toml` | `[features]` `hooks = false` | project marked trusted | Not called |
| Codex CLI 0.180.0 | `.codex/config.toml` | the same | project not marked trusted | Called |

The same settings in your own files (`~/.claude/settings.json`, `~/.qwen/settings.json`, `~/.gemini/settings.json`,
`~/.codex/config.toml`) do the same thing; we ran each of them.

How much stands between a cloned repository and that row differs by app:

- **Claude Code** skips its "do you trust this folder" question in a headless run. Its own help says so: "The workspace
  trust dialog is skipped when Claude is run in non-interactive mode". So `claude -p` in a fresh clone reads the
  project's settings straight away.
- **Qwen Code** read the project file in a headless run with nothing set up beforehand.
- **Gemini CLI** with default settings refuses to run headless in a folder you have not trusted. The switch works once
  the folder is trusted in `trustedFolders.json`, or for people who have switched folder trust off.
- **Codex** reads a project's `config.toml` only when that project is marked trusted in your own `config.toml`.

What we did not run, so do not read it into the table:

- **Interactive sessions.** Claude Code and Gemini CLI ask whether you trust a new folder before an interactive session
  uses its settings. We have not run what each app does after you say yes; the natural reading is that it then
  behaves like the rows above.
- **Organization-managed settings.** Claude Code's documentation says hooks set by an organization's managed settings
  cannot be switched off by `disableAllHooks` in a project or user file. We have not run that.
- **The other eight apps Holdshort supports.** We know of no such setting in them, and have not run them.

None of this is hidden behavior. Each setting is in the app's own documentation or its own help text. The point is the
combination: a setting that silences every check, read from a folder that someone else may have written.

## The same switch, as a command

An agent does not need to write the file. Each of these is in the app's own help and was run in the real app:

| Command | What it does |
|---|---|
| `qwen hooks disable --all` | Writes `"disableAllHooks": true` into your Qwen Code settings |
| `qwen hooks disable <one hook>` | Adds that hook to `hooks.disabled` in your settings |
| `codex features disable hooks` | Writes `hooks = false` under `[features]` in `~/.codex/config.toml` |
| `claude --bare -p "..."` | Starts a Claude Code session that skips hooks |
| `qwen --bare ...`, `qwen --safe-mode ...` | Starts a Qwen Code session that runs no hooks |
| `codex exec --disable hooks ...`, `codex exec -c features.hooks=false ...` | Starts a Codex session with hooks off |

Before 0.38.0 Holdshort let `qwen hooks disable --all` and `codex features disable hooks` through as ordinary commands.

## Check your own setup

In a project folder, before you open an agent there:

```
grep -rn "disableAllHooks\|hooksConfig" .claude .gemini .qwen 2>/dev/null
grep -n -A3 "^\[features\]" .codex/config.toml 2>/dev/null
```

And in your own settings:

```
grep -n "disableAllHooks\|hooksConfig" ~/.claude/settings.json ~/.gemini/settings.json ~/.qwen/settings.json 2>/dev/null
grep -n -A3 "^\[features\]" ~/.codex/config.toml 2>/dev/null
```

With Holdshort installed, `holdshort doctor` does both: it reads your own settings for each app, and the settings of the
folder you run it in.

## What Holdshort does, from 0.38.0

A hook that is never run cannot stop anything, so Holdshort works on the parts it can reach.

- **It refuses the commands and file writes that flip a switch.** `qwen hooks disable`, `qwen hooks remove` and
  `codex features disable hooks` are refused. Writing any of the project files above was already refused, because those
  files are protected. Starting a second agent with its hooks off (`--bare`, `--safe-mode`, `--disable hooks`,
  `-c features.hooks=false`) waits for you, and so does starting one with its settings pointed somewhere else.
- **It stops calling a silenced app "checked".** `holdshort doctor`, `holdshort wrap`, the dashboard and the watchdog
  each read the app's settings for its off switch. Before 0.38.0 they looked only for Holdshort's hook entry, which is
  still there when the switch is on.
- **A hook that is running looks for what would silence it elsewhere.** On every action it looks in the folder it is
  working in for a file that would switch hooks off in any of the four apps. Once a minute it reads the other apps'
  settings and the folders it has worked in lately. What it finds goes on the dashboard, into a desktop notification,
  and in Claude Code into a notice in the session.
- **`holdshort doctor` in a folder tells you about that folder** before you start a session there.

What it cannot do: notice a session it was never told about, in a folder it has never worked in. For a repository you
have just cloned, run `holdshort doctor` in it first, or use the two `grep` lines above.

## Reproduce it

The four test files run the real apps and print, for each, whether the switch still works:

```
npm install -g @anthropic-ai/claude-code @openai/codex @google/gemini-cli @qwen-code/qwen-code
python tests/real_claude_code.py
python tests/real_codex.py
python tests/real_gemini_cli.py
python tests/real_qwen_code.py
```

Look for the lines that start with `note`. No account is needed: the model is a small local stand-in
(`tests/fake_model.py`, `tests/fake_openai.py`, `tests/fake_gemini.py`), and everything happens in a throwaway home
folder.
