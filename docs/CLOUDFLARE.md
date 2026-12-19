# Hosting Holdshort Cloud on Cloudflare

The recommended setup puts Cloudflare in front and keeps the app on a small server you control, connected through **Cloudflare Tunnel**:

```
Browsers / agents ──TLS 1.3 + hybrid ML-KEM──> Cloudflare edge (WAF, DDoS, rate limits)
                                                  │  post-quantum tunnel (cloudflared)
                                                  ▼
                                   your server: cloudflared ──> holdshort (no open ports)
```

- **No open ports.** cloudflared connects outward, so attackers can't reach or scan the origin directly.
- **Post-quantum on every hop.** Visitors to Cloudflare, and Cloudflare to `cloudflared`, both use hybrid X25519 + ML-KEM-768. Cloudflare documents that Tunnel uses post-quantum key agreement on that connection.
- **End-to-end beyond Cloudflare.** Cloudflare terminates TLS, so it could in principle see web traffic. Holdshort devices therefore *also* encrypt their reports (activity, approval requests, inventory) to the Holdshort server's own X25519 + ML-KEM-768 key. They sign everything with ML-DSA-65 + Ed25519, and the server signs policies and decisions the same way. Cloudflare and every other middlebox see ciphertext they can neither read nor alter undetected.

## Setup (about 20 minutes)

> **Don't use Cloudflare's "connect a GitHub repository" deploy (Workers or Pages) for this.** That product hosts static files and Worker scripts. Holdshort Cloud is a Python server with a database, so that build fails with "Could not detect a directory containing static files". Cloudflare goes *in front of* Holdshort; Holdshort itself runs on a small server.

You need three things: a domain on Cloudflare, a small Linux server (1 GB of memory is enough; Ubuntu 24.04 is what this is tested on), and an email-sending service for sign-in codes.

1. Add your domain to Cloudflare.
2. **Zero Trust → Networks → Tunnels → Create a tunnel** (type: cloudflared). Copy the token.
3. In the tunnel, add a **public hostname**: `app.yourcompany.com` → service `http://holdshort:8000`.
4. On the server, get the code and run the setup script:
   ```bash
   git clone <this repository> holdshort && cd holdshort/deploy/cloudflare
   sudo sh setup.sh
   ```
   It installs Docker if needed, asks for the domain and the tunnel token (the token isn't shown as you paste it), builds and starts everything, and waits until Holdshort answers. The container runs read-only, with all Linux capabilities dropped and no privilege escalation. Run the same script again after a `git pull` to update.
5. **Email.** Sign-in codes go by email, so set up a provider (Resend, Brevo, Postmark, Amazon SES...): copy `holdshort.env.example` to `holdshort.env`, fill in the `SMTP_` lines, then `sudo docker compose up -d`. Until then, the person running the server can read codes with `sudo docker compose exec holdshort holdshort-cloud outbox`.
6. **Back up the `holdshort-data` volume.** It holds the database, the server's signing and encryption keys, and the data-at-rest key. Losing the signing key means re-enrolling devices.

## Cloudflare dashboard settings

| Where | Setting | Why |
|---|---|---|
| SSL/TLS → Overview | **Full (strict)** (Tunnel handles the origin leg automatically) | Never fall back to unencrypted origin traffic |
| SSL/TLS → Edge Certificates | Always Use HTTPS: **on**; Minimum TLS: **1.2**; TLS 1.3: **on**; HSTS: **on** (6+ months, include subdomains) | Forces encryption; Holdshort agents require TLS 1.3 anyway |
| Security → WAF | Cloudflare Managed Ruleset and OWASP Core Ruleset: **on** | Blocks common web attacks before they reach Holdshort |
| Security → WAF → Rate limiting rules | `/login`, `/signup`, `/login/2fa`: 10 requests/min per IP. `/api/v1/enroll`: 20/hour per IP | Holdshort rate-limits too; the edge stops floods earlier |
| Security → Bots | Bot Fight Mode on, but add a **skip rule for `/api/v1/*` and `/install.*`** | Agents and installers aren't browsers and can't solve challenges |
| Caching → Cache Rules | **Bypass cache** for everything except `/static/*` | Holdshort already sends `private, no-store`; this makes it explicit |
| Rules → Transform Rules | Leave `CF-Connecting-IP` as is | Holdshort uses it for per-visitor rate limits when `HOLDSHORT_BEHIND_CLOUDFLARE=1` |
| Security → Settings | Security level: Medium; Browser Integrity Check: on (skip `/api/v1/*`) | |
| Zero Trust → Access (optional) | Put `/app/*` behind Cloudflare Access with your Google or Microsoft login | A second, independent login wall for the dashboard |

## Holdshort settings for Cloudflare

| Environment variable | Value |
|---|---|
| `HOLDSHORT_PUBLIC_URL` | `https://holdshort.yourcompany.com` (turns on `__Host-` secure cookies and HSTS) |
| `HOLDSHORT_BEHIND_CLOUDFLARE` | `1`, **only** when the origin is unreachable except through Cloudflare or Tunnel (the compose file guarantees this). Otherwise anyone could fake their IP. |

## What about Cloudflare Workers or Containers?

Holdshort Cloud is a Python app with a SQLite database on persistent disk. Cloudflare Workers can't run it as-is. Cloudflare Containers have been generally available since April 2026, but their disks aren't permanent storage. Running Holdshort there would mean moving the database to a managed database (Postgres via Hyperdrive, or D1). That's on the roadmap. Until then, the Tunnel setup above gives you Cloudflare's network, WAF and post-quantum edge with none of the storage risk.

## Checklist

- [ ] Tunnel created; public hostname points to `http://holdshort:8000`
- [ ] No ports published on the server; firewall default-deny inbound
- [ ] Full (strict), Always HTTPS, HSTS, TLS 1.3 on
- [ ] WAF managed rules and rate-limit rules on; bot challenges skipped for `/api/v1/*`
- [ ] Daily backup of the `holdshort-data` volume, stored encrypted
- [ ] `HOLDSHORT_PUBLIC_URL` is https; `HOLDSHORT_BEHIND_CLOUDFLARE=1`
- [ ] Optional: Cloudflare Access in front of `/app/*`
