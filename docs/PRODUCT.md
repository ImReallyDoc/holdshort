# Belay: product strategy

## The one-sentence pitch

Belay makes AI agents ask before they delete, send, spend or publish, on every computer and server in a business, with one install and approvals from your phone.

## Who it's for, in order

1. **Small and mid-size businesses (5–200 people)** adopting Claude, Cursor, Copilot-style agents and custom AI tools, with no security team. They need protection that works without IT.
2. **IT providers and MSPs** who manage many small businesses. One login, many client organizations, per-client policies. This is the main sales channel for small-business security.
3. **Regulated small firms** (law, healthcare, accounting) whose clients, auditors and cyber insurers are starting to ask, "How do you control your AI tools?"

## How Belay wins against the field

Enterprise AI-security platforms are well funded and sell to large companies through sales teams. Belay doesn't compete there. It wins where they don't go:

| Advantage | Why it matters |
|---|---|
| **Five-minute install, no IT** | One pasted line per computer; it finds AI apps automatically. Enterprise tools need integration projects. |
| **Approve from your phone** | The owner, not an analyst, makes the call, in one tap with the full request in front of them. |
| **Covers endpoints and servers** | It protects agents where they run (laptops, servers, developer machines), not only at a cloud gateway. |
| **Plain English** | Every risk, flag and decision is explained so a business owner understands it. |
| **Industry templates** | Law firms, clinics, accounting, retail and software teams start with sensible rules on day one. |
| **Compliance report** | One click produces evidence for auditors, clients and insurer questionnaires: a reason to pay that isn't fear. |
| **Open-source agent** | Trust: anyone can read exactly what runs on their machines. It's also free distribution through developers. |
| **Quantum-safe by design** | Policies, decisions and audit trails signed with ML-DSA-65 + Ed25519; post-quantum key exchange for connections. Real engineering, and a credible line in security reviews. |
| **Tamper-evident audit trail** | Hash-chained on the device, re-verified in the cloud. Gaps and edits are flagged. |
| **MSP multi-tenancy** | One login across many client organizations, built in rather than added later. |
| **Self-hostable** | Regulated and air-gapped customers can run the whole thing with one Docker command. |

## The competition got real (late 2026), and where Belay is still ahead

CrowdStrike launched Falcon Guardian (AI detection and response) in September 2026 and added an AI Kill Switch, an AI Gateway, AI supply-chain protection for malicious MCP servers and skills, and "agent insider threat" detection in November. Expect the other big vendors to follow. That validates the category. It also means "kill switch", "MCP inventory" and "gateway" are table stakes, not differentiators.

Belay's honest edge:

1. **Who it serves.** Falcon Guardian is sold to enterprises that already run Falcon and have a SOC. Belay is for the 30-person law firm with no security team: one line to install, phone approvals, plain English, a free tier.
2. **Behavior-based controls built for owners, not analysts.** Data-flow tracking that follows data across tools ("this email contains 340 characters from customers.xlsx"), extra care after outside content, first-time destinations, AI canaries, and undo. They make decisions a non-expert can read in one sentence.
3. **Cooperation with the agent.** Agents get tools to report attacks, ask the owner, and declare a task. Nobody else treats the AI as a potential ally of its own security.
4. **Open, inspectable and quantum-safe.** Open-source agent, signed and post-quantum-protected policy and control messages.

What not to claim: that Belay catches every attack, that nobody else has a kill switch, or that it replaces an EDR. Say "works alongside the tools you have".

### A product with the same name exists (found 2026-12-13)

An open-source tool also called **Belay** (SECBLOK, belay.secblok.io, github.com/SECBLOK/belay) launched July 27, 2026. Same category: a local-first gate for AI coding agents, with an MCP proxy, approvals, decoy-credential canaries, a hash-chained audit log and hooks for 11 coding agents. Community edition AGPL-3.0 and free; a commercial tier adds fleet management, SSO and central policy. This product must be renamed before release, and the pitch has to answer "why not the free one": the cloud dashboard and phone approvals for non-technical owners, data-flow tracking, the kill switch, undo, and the hardened gateway. It has native hooks for coding agents, which this product does not.

## "Claude and ChatGPT already ask permission. Why Belay?"

This is the first objection every buyer raises. The answer:

1. **Independence.** The built-in prompt is produced by the same app and the same AI an attacker is trying to fool. Prompt injection targets the model's judgment, including how it describes the action it's about to take. Belay sits outside the AI and shows the actual tool call and its real arguments.
2. **Who controls it.** Built-in prompts can be switched to "always allow" or auto-approve by whoever is at the keyboard. Belay's policy belongs to the business: it can't be loosened from the device, and cloud changes that loosen it are delayed 24 hours and announced to every admin.
3. **Unattended agents.** Agents on servers and in automations have nobody to click "Allow". Belay routes their risky actions to a responsible person's phone.
4. **Consistency.** Every AI app asks differently, or not at all. Belay enforces one policy across Claude, ChatGPT, Cursor, VS Code, custom agents, laptops and servers.
5. **The right decision-maker.** The built-in prompt asks the employee. Belay asks the owner or a designated admin.
6. **Evidence.** Built-in prompts leave no company-wide record. Belay keeps a tamper-evident audit trail for auditors, clients and insurers.
7. **More than permission.** Belay also scans tool output for hidden instructions, pins tool definitions against rug pulls, holds dangerous arguments, enforces budgets, and protects itself from removal.

One line for the website: *"Your car has brakes. You still wear a seatbelt."*

## Where Belay leads (v0.4.0)

No product can promise to beat every competitor on every axis, and big vendors will copy good ideas. Belay's lead comes from combining things that rarely ship together, in a form a business owner can install alone:

1. **Hypervisor-style gateway.** Belay holds the tools' secrets and is the only path to them, so bypassing it doesn't work. Most tools only observe or filter traffic.
2. **Anchors against removal.** Privilege separation, watchdog with auto re-wrap, integrity checks, tamper alerts and silent-device detection.
3. **Post-quantum everywhere it matters.** ML-DSA-65 + Ed25519 signatures on policies, decisions and audit batches; X25519 + ML-KEM-768 end-to-end encryption of device reports, readable only by your server, not your CDN; hybrid post-quantum TLS.
4. **Approval fatigue solved by design.** Budgets that also catch runaway agents, one-tap time-boxed grants, and narrow rules learned from your own decisions.
5. **Endpoints and servers, local and remote tools**, managed from one phone-friendly dashboard, with compliance evidence built in.
6. **Open-source agent and self-hosting.** Customers and their auditors can verify every claim.

To stay at the top: publish the threat model, invite outside pentests and a public bug bounty, ship fixes fast, and measure the numbers that matter (questions per user per day, time-to-approve, blocked attacks).

## Pricing

| Plan | Price | For |
|---|---|---|
| Free | $0, 2 devices, 7-day history | Trying it; individuals; word of mouth |
| Team | $8 per device per month, up to 100 | Small businesses |
| Business | $15 per device per month | Compliance reports, 1-year history, priority support |
| MSP | Volume pricing | IT providers managing many clients |

The prices are starting points to test, not facts about the market. Raise them if people sign up without hesitating. The open-source local version stays free forever, because it's the funnel.

## What "future-proof" means here

- **Quantum computers** threaten today's public-key cryptography (RSA, elliptic curves) used for signatures and key exchange. They don't make AI agents more dangerous by themselves. Belay already signs everything with a NIST post-quantum algorithm (FIPS 204) alongside a classical one, and agents require TLS 1.3 so they can use hybrid post-quantum key exchange where available. Every signature carries an algorithm identifier, so algorithms can be swapped without breaking devices (crypto-agility).
- **More autonomous agents** (agents calling agents, agents with payment ability) make "ask a person before irreversible actions" more valuable, not less.
- **Regulation** (for example the EU AI Act's logging and human-oversight expectations, and insurer questionnaires) rewards exactly the record Belay keeps: who approved what, when, and why.

## Roadmap, most valuable first

1. Email notifications and password reset (needs an email provider)
2. Native phone push notifications (PWA, then iOS and Android apps)
3. SSO (Google Workspace, Microsoft 365) for Business plans
4. A Belay gateway for server-side agent frameworks that don't use MCP config files
5. Guard v2: semantic (paraphrase-aware) data-flow matching run locally, canaries in databases and documents, undo for SaaS tools via their version history
6. An MSP console with per-client billing roll-up
7. Postgres support and multi-region hosting for larger customers
8. A SOC 2 audit for Belay itself

## Before charging real customers (checklist)

- [ ] Ask your command's ethics or legal office about running a business while serving; get it in writing
- [ ] Form a business entity (an LLC is typical) and open a business bank account
- [ ] Create a Stripe account; add the Team and Business prices; set `STRIPE_*` environment variables
- [ ] Pick a name and check trademark and domain availability ("Belay" is a working name)
- [ ] Host Belay Cloud (any small VPS with Docker; `deploy/docker-compose.yml` gives HTTPS automatically)
- [ ] Back up the `/data` volume daily (it holds the database and the server signing key)
- [ ] Write a privacy policy and terms of service (a lawyer or a reputable template service)
- [ ] Publish the agent on GitHub and PyPI under your name
- [ ] Get an outside security review of the cloud app before handling customer data at scale
- [ ] Try it on a real Windows PC and a real Mac: the installers and `belay harden` scripts have only been syntax-checked, never run on those systems
- [ ] Send a real sign-in code through your own email (SMTP) and text (Twilio) accounts; the tests use a stand-in outbox
- [ ] Run a real Stripe test-mode checkout end to end
- [ ] Use Belay for a week with your own Claude Desktop, Claude Code or Cursor and note every approval that felt pointless: that list is your next round of classifier fixes

## Competitors and where Belay stands (checked 2026-12-13, from their public pages)

| | What they ship | What Belay has that they don't appear to | What they have that Belay lacks |
|---|---|---|---|
| **SECBLOK "Belay"** (same name, launched 2026-07-27, AGPL) | Native hooks for many coding agents, MCP wrapping, rule catalog, approvals in terminal, desktop app and chat apps, scan command, hash-chained log | Data-flow tracking (copied text heading out), "extra care" after outside content, undo for file changes, reads a script before it runs, fleet policy signed and pushed from a cloud dashboard, lock-down install | More agents (they claim 11; Belay has 3), approvals in Slack/Telegram/Discord, a desktop app, a vulnerability database |
| **HOL Guard** (free, open source, large download count) | Hooks for seven coding agents, four strictness modes, parses command structure, under 50 ms | Everything in the row above, plus MCP proxying with tool pinning | Speed (about 85 ms here), agent count, an existing user base |
| **Enterprise suites** (CrowdStrike, Palo Alto, Operant, Microsoft) | Agent security as part of a large platform sold to security teams | Free for one person, installs in a minute, plain-English reasons | Sales force, compliance paperwork, existing customers |

Until 0.8, Belay only saw MCP calls. That was the biggest gap: the two open-source competitors both gate a coding agent's shell and file tools. 0.8 closes it for Claude Code, Codex and Cursor.

What still separates them from Belay, in order of how much it matters:
1. They have been used in real sessions. Belay's hooks have only been tested against the published formats.
2. Agent coverage is now level: Holdshort hooks twelve as of 0.37.0 (Claude Code, Codex, Grok Build's desktop app, which was Cursor until 2026-11-30, and its terminal app, Gemini CLI, GitHub Copilot in the CLI and VS Code, Factory Droid, Windsurf, Augment, Qwen Code, Kiro CLI, Kimi Code). Still missing: OpenCode (two plugin APIs in transition; a plugin that fails to load would mean no protection with no warning) and Cline (hooks moved into SDK plugins). Candidates that use Claude Code's hook format and would be cheap to add: Qoder, Snowflake Cortex Code, Mistral Vibe.
3. Approvals in chat apps.

## Name shortlist (checked 2026-12-13)

The working name is taken by a direct competitor. Candidates, with what was checked:

| Name | Meaning | PyPI | npm | .com | Software product or trademark found |
|---|---|---|---|---|---|
| **Holdshort** | Aviation: "hold short of the runway until cleared" | free | free | holdshort.com taken (2004); getholdshort.com appears free | none found in search |
| **Softcatch** | Climbing: a belay that stops a fall gently | free | free | softcatch.com taken (2007); getsoftcatch.com appears free | "SOFT CATCH" is registered for animal traps only; a personal GitHub account uses the name |
| Standfast | Hold position | free | free | taken | not checked in depth |
| Checkrein | A rein that stops a horse lowering its head | free | free | taken (2024) | not checked in depth |
| Doorchain | The chain that lets you open a door a crack | free | free | taken | not checked in depth |

Not done: a USPTO search by a trademark attorney, and GitHub organization availability (the check was rate-limited). Do both before buying a domain.
