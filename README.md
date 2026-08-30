# cyber-notify

Self-hosted n8n pipeline that watches CISA KEV, Exploit-DB, GitHub PoC repos,
Metasploit, MSRC, EPSS, NVD, HaveIBeenPwned, and a couple of news RSS feeds
(Hacker News, KrebsOnSecurity), scores every item, tags it against OWASP
Top 10:2025, and sends Telegram digests twice a day plus real-time
breaking alerts for whatever clears the bar.

See [`PLAN.md`](./PLAN.md) for the full design rationale (why n8n, why these
sources, why score-then-threshold instead of a fixed CVSS cutoff, why OWASP
is a weight and not a filter). This file is the practical "how do I run it"
doc; [`deploy/DEPLOY.md`](./deploy/DEPLOY.md) is the production deployment
runbook.

## Status

**In production.** All four workflows (`collect`, `enrich+score`, `digest`,
`breaking`) are built in the n8n UI, exported to `workflows/*.json`, and
running on a GCP Compute Engine VM behind Caddy with automatic HTTPS
(`deploy/` overlay).

- **WF-1 `collect`** fans out to every source — KEV, Exploit-DB, GitHub PoC,
  Metasploit, MSRC (Update Guide + monthly CVRF), HIBP, Hacker News, Krebs —
  each on its own HTTP/RSS node with "Continue on Fail" set, runs hourly.
- **WF-2 `enrich+score`** runs every 4 hours: EPSS batch lookup, NVD
  backfill for CVSS/CWE, OWASP tagging, scoring, write-back, and a
  sub-workflow call into WF-4 for anything scoring ≥ 90.
- **WF-3 `digest`** runs at 08:00 and 20:00 (VM timezone), summarizes with
  Gemini, formats MarkdownV2, and sends to Telegram.
- **WF-4 `breaking`** is sub-workflow-triggered by WF-2, rate-capped by
  `thresholds.breaking_max_per_day`.

The n8n workflows are authored in the UI, not hand-written JSON. After any
change in the UI, re-export to `workflows/*.json` to keep it versioned.

## How it works

```
WF-1 collect (hourly)
  Schedule → one HTTP/RSS node per source → code/normalize-*.js per branch
  → Merge (Append) → code/compute-uid.js → Data table "items" (insert-if-new)

WF-2 enrich+score (every 4h)
  Data table read → code/build-epss-query.js → EPSS HTTP → code/merge-epss.js
  → NVD backfill loop (SplitInBatches + Wait 6s + HTTP + code/normalize-nvd.js)
  → code/owasp-tag.js → code/score.js → Data table write-back
  → If score ≥ 90 → call WF-4

WF-3 digest (08:00 & 20:00)
  Data table query (score ≥ 60, notified = false, limit 8) → Basic LLM Chain
  + Gemini using prompts/summarize.md → code/format-telegram.js
  → Telegram sendMessage → mark rows notified

WF-4 breaking (sub-workflow trigger from WF-2)
  Data table read → today's breaking count < thresholds.breaking_max_per_day
  → code/breaking-alert.js → Telegram sendMessage → mark breaking_sent
```

Data table `items` columns: `uid` (unique), `source`, `title`, `url`, `cve`,
`product`, `description`, `published`, `cvss`, `epss`, `in_kev`,
`kev_date_added`, `has_poc`, `cwe`, `in_cwe_top25`, `owasp`,
`fallback_bucket`, `score`, `notified`, `breaking_sent`, `created_at`, plus
`pwn_count` (HIBP only) and `stars` (GitHub PoC only, currently unused by
any Code node). **`notified` and `breaking_sent` must default to `false` on
insert, not `null`** — `code/compute-uid.js` sets both explicitly, since a
`null` default breaks WF-3/WF-4's equality filters (`null` isn't `false`).

## Local development

```bash
cp .env.example .env
# fill in N8N_ENCRYPTION_KEY (openssl rand -hex 32), and the credentials below
docker compose up -d
open http://localhost:5678   # create your n8n owner account on first visit
```

Then import `workflows/*.json` one at a time, re-point the Data table nodes
at your local `items` table, and re-bind the credential-using nodes.

### Credentials you need

| Credential | Where to get it | Used for |
|---|---|---|
| Telegram bot token | Message `@BotFather` on Telegram -> `/newbot` | Sending digests |
| Telegram chat ID | Message your new bot once, then `GET https://api.telegram.org/bot<TOKEN>/getUpdates` | Sending digests |
| Gemini API key | https://aistudio.google.com/apikey (free tier) | Summarizing items |
| GitHub PAT | https://github.com/settings/tokens (classic, no scopes) | Lifting GitHub search API rate limit 10->30 req/min |
| NVD API key (optional) | https://nvd.nist.gov/developers/request-an-api-key | Lifting NVD rate limit 10x |

Enter these into **n8n's own credential store** (Settings -> Credentials in
the UI) once it's running - not into `.env`. `.env` only holds the n8n host
config and the encryption key that protects those stored credentials.

## Deploying to production

`docker-compose.yml` at the repo root is the local-dev setup. The `deploy/`
directory is the production overlay: n8n on a private compose network with
Caddy terminating TLS on 80/443 and reverse-proxying to it, plus an
automatic Let's Encrypt cert for `$N8N_DOMAIN`.

```bash
cd deploy
cp .env.example .env      # set N8N_DOMAIN, TZ, GENERIC_TIMEZONE, N8N_ENCRYPTION_KEY
docker compose up -d
```

Full runbook — VM sizing, static IP, DNS, firewall, credential/data-table
recreation, smoke test, backups, hardening, upgrades — is in
[`deploy/DEPLOY.md`](./deploy/DEPLOY.md).

## Repo layout

```
docker-compose.yml          local-dev n8n 2.35.3, config/ mounted read-only at /config
deploy/                     production overlay (n8n + Caddy HTTPS) and DEPLOY.md runbook
workflows/                  exported n8n workflow JSON (01-collect … 04-breaking)
config/
  watchlist.yaml            vendors + OWASP priority + scoring thresholds - edit this to tune
  owasp-cwe-map.json        CWE -> OWASP Top 10:2025 category, generated once by scripts/build-owasp-map.sh
  cwe-top25.json            2025 CWE Top 25 list, for the scoring bonus
code/                       Code node bodies - pasted into the n8n Code nodes
prompts/summarize.md        the Gemini prompt used in WF-3's Basic LLM Chain
scripts/build-owasp-map.sh  regenerates config/owasp-cwe-map.json (only needed when OWASP updates the list)
```

## Tuning

Everything a Code node reads from disk lives in `config/`, mounted
read-only into the container - edit and the next workflow run picks it up,
no redeploy needed:

- `config/watchlist.yaml` - `vendors` (substring match, +25 to score),
  `owasp_priority` (+15), and the `thresholds` block (digest size/score
  cutoff, breaking-alert score/rate cap).
- `config/owasp-cwe-map.json` / `config/cwe-top25.json` - regenerate with
  `scripts/build-owasp-map.sh` if OWASP or MITRE publish a new list.

The digest threshold (`score >= 60`) and breaking-alert threshold
(`score >= 90`) are read from `watchlist.yaml`'s `thresholds` block, not
hardcoded in a Code node.

## Development notes

No `package.json` — there's no build, lint, or test runner. Each file in
`code/` is the *body* of an n8n Code node, with a leading comment stating
its expected input shape and where it reads config. `require()` is
restricted to `fs,path,crypto` (`NODE_FUNCTION_ALLOW_BUILTIN` in both
compose files). Verification is manual: run a `code/*.js` file's logic
standalone under plain Node against synthetic fixtures and inspect the
output.

## What's been verified

- WF-3 `digest` has been run live end-to-end — Gemini summarization →
  `code/format-telegram.js` OWASP-grouped MarkdownV2 formatting → real
  Telegram send — and the message renders correctly in Telegram, including
  escaped URLs (`.`/`-` in URLs need escaping too; `format-telegram.js` and
  `breaking-alert.js` were fixed for this).
- All source endpoints in `PLAN.md`'s table return 200 with the expected
  JSON/RSS shape, and WF-1 now fetches every one of them on its own
  Continue-on-Fail node.
- `config/owasp-cwe-map.json` was generated live from the real OWASP
  Top 10:2025 category pages (250 CWE mappings across the 10 categories);
  `config/cwe-top25.json` from the live 2025 CWE Top 25 list.
- `code/score.js`: a KEV+PoC+high-CVSS item scores 100/100, a medium item
  with a local-access-required penalty scores 10/100, a no-signal item
  scores 0 — run standalone against synthetic fixtures.
- `code/owasp-tag.js`: SQLi (CWE-89) → A05, an access-control CWE (CWE-284)
  → A01, and a kernel use-after-free (CWE-416) comes out `owasp: null` /
  `fallback_bucket: "memory-safety"` and is **not** dropped — the specific
  regression PLAN.md calls out.
- `code/format-telegram.js`'s MarkdownV2 escaping backslash-escapes every
  reserved character Telegram requires (`. ( ) ; -` etc.).
- MSRC's CVRF v3.0 API returns CVE, CWE, and CVSS in one monthly document,
  so Microsoft advisories skip the NVD backfill (`code/normalize-msrc.js`).
- EPSS's API accepts a comma-joined CVE list and a `limit` above the
  default 100, so `code/build-epss-query.js`'s one-call-per-run approach
  holds on a heavy day.

Keep an eye on the digest threshold (`digest_score_min: 60`) and the
breaking-alert rate cap over the first few weeks of live traffic — both are
educated guesses, tunable in `config/watchlist.yaml` with no redeploy.
