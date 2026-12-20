import sys

if len(sys.argv) == 3 and sys.argv[1] == "hook" and sys.argv[2] in ("claude-code", "codex", "cursor", "gemini", "copilot", "droid", "windsurf"):
    # Runs before every action a coding agent takes, so it skips loading the rest of the command line.
    from .hooks import main as hook_main
    sys.exit(hook_main(sys.argv[2]))

from .cli import main

sys.exit(main())
