# Security policy

Holdshort is a security tool, so bugs in it matter. Thank you for looking.

## Reporting a vulnerability

Please **don't open a public issue** for a security problem. Report it privately through GitHub's "Report a vulnerability" button on this repository's Security tab.

Include:
- what an attacker can do, and what they need to control (a web page, an MCP server, a local process, ...)
- steps or a proof of concept
- the Holdshort version (`holdshort --version`) and your OS

You'll get an acknowledgment within 7 days. Fixes for confirmed issues are released as soon as practical and credited in the changelog unless you'd rather stay anonymous.

## Scope

In scope: anything that lets an attacker get a harmful tool call past Holdshort without your approval, approve on your behalf, switch Holdshort off, read its secrets or logs, or edit the audit log without detection.

Known limits are listed in [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md#known-limits-what-holdshort-does-not-claim). A scanner bypass is welcome as a report and helps improve the patterns, but on its own it isn't treated as a vulnerability, because approvals are the backstop by design.
