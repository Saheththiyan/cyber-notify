# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A self-hosted n8n pipeline that watches CISA KEV, Exploit-DB, GitHub PoC repos, Metasploit, MSRC, EPSS, NVD, HaveIBeenPwned, and RSS news feeds, scores every item, tags it against OWASP Top 10:2025, and sends 2-3 Telegram digests a day for whatever clears the threshold.

Read [`PLAN.md`](./PLAN.md) for the full design rationale (why n8n, why these sources, why score-then-threshold instead of a fixed CVSS cutoff, why OWASP is a weight and not a filter, the scoring formula, message format). [`README.md`](./README.md) is the practical "how do I run it" doc. **Read both before making non-trivial changes** — the reasoning behind a design choice usually lives in PLAN.md, not in code comments.

## Current status

All four workflows are built in the n8n UI and exported to `workflows/*.json` (`01-collect.json` … `04-breaking.json`). **The four n8n workflows themselves are built in the n8n UI, not as hand-authored JSON** — `workflows/` is where exported workflow JSON goes after building/editing in the UI. Do not attempt to hand-write n8n workflow JSON from scratch; the intended flow is: build/edit in the running n8n UI, then re-export to `workflows/*.json` after any change to keep it versioned.

The project is **in production** — running on a GCP Compute Engine VM behind Caddy with automatic HTTPS (`deploy/` overlay; `deploy/DEPLOY.md` is the runbook). WF-3's digest has been run live end-to-end (LLM summarization → MarkdownV2 formatting → Telegram send) and confirmed working. WF-1 now wires up **all** sources — KEV, Exploit-DB, GitHub PoC, Metasploit, MSRC (Update Guide + monthly CVRF), HIBP, Hacker News, Krebs — each on its own Continue-on-Fail HTTP/RSS node. WF-1 runs hourly, WF-2 every 4 hours, WF-3 at 08:00 & 20:00. Still verify against the actual workflow JSON rather than assuming; the exported files carry `active: false` even though the live instance has them active.

## Architecture

Four n8n workflows, each a separate concern:

- **WF-1 `collect`** (hourly) — Schedule Trigger → one HTTP/RSS node per source → matching `code/normalize-*.js` per branch → Merge (Append) → `code/compute-uid.js` (sha256 of source+canonical_url, stable dedup key) → Data table insert-if-new.
- **WF-2 `enrich + score`** — `code/build-epss-query.js` (one batched EPSS call for all CVEs, not one per item) → EPSS HTTP request → `code/merge-epss.js` → NVD backfill loop for CVSS/CWE (SplitInBatches + 6s Wait if no NVD key + `code/normalize-nvd.js`) → `code/owasp-tag.js` → `code/score.js` → write back to Data table → if `score >= 90`, trigger WF-4.
- **WF-3 `digest`** (08:00 & 20:00) — Data table query (`score >= 60`, `notified = false`, limit 8) → Basic LLM Chain + Google Gemini Chat Model using `prompts/summarize.md` → `code/format-telegram.js` → Telegram `sendMessage` → mark rows notified.
- **WF-4 `breaking`** — triggered from WF-2 when `score >= 90` and today's breaking-alert count is below `thresholds.breaking_max_per_day` → `code/breaking-alert.js` → Telegram `sendMessage`.

State lives in a single n8n Data table `items`: `uid` (unique), `source`, `title`, `url`, `cve`, `product`, `description`, `published`, `cvss`, `epss`, `in_kev`, `kev_date_added`, `has_poc`, `cwe`, `in_cwe_top25`, `owasp`, `fallback_bucket`, `score`, `notified`, `breaking_sent`, `created_at`, plus `pwn_count` (HIBP breaches only) and `stars` (GitHub PoC only, currently unused). `notified` and `breaking_sent` must default to `false` on insert, not `null` — `code/compute-uid.js` sets both explicitly for this reason (a `null` default silently breaks WF-3/WF-4's `notified = false`/`breaking_sent = true` filters, since `null` isn't equal to `false` in Data table queries).

### Code node conventions (`code/`)

Each file is the *body* of an n8n Code node — pasted directly into the node, not run as a standalone module. Conventions to preserve when editing:

- A leading comment states expected input shape and where config is read from — keep this up to date, it's the only spec these files have.
- Node's `require()` is restricted by `NODE_FUNCTION_ALLOW_BUILTIN=fs,path,crypto` in `docker-compose.yml` — don't introduce a new built-in without adding it there, and don't reach for npm packages (n8n Code nodes don't have them).
- `fs.readFileSync('/config/...')` is how nodes read tunable config — `config/` is mounted read-only at `/config` in the container. `code/score.js` reads `config/watchlist.yaml` this way with a hand-rolled minimal parser (`parseWatchlist`) that only handles the specific shape watchlist.yaml uses — it is *not* a general YAML parser, don't expect it to survive arbitrary YAML.
- Return shape is always `$input.all().map(item => ({ json: {...} }))` — the standard n8n Code node contract.
- Scoring rules and their rationale live in `PLAN.md`'s "Scoring" section — `code/score.js`'s magic numbers (+50 KEV, +30/+20 EPSS tiers, etc.) are not arbitrary, check PLAN.md before changing them.

### OWASP tagging — the one invariant that must not break

`code/owasp-tag.js` maps CWE → OWASP Top 10:2025 category via `config/owasp-cwe-map.json` (generated by `scripts/build-owasp-map.sh`, committed, only regenerated when OWASP publishes a new list). This mapping is a **tag/scoring signal, never a filter**: items with no OWASP mapping (e.g. kernel/firmware/appliance memory-corruption bugs — not web-app CWEs) must come out `owasp: null` with a CWE Top 25 fallback bucket (`memory-safety` / `crypto` / `logic`), and must still be scored and eligible for the digest. Silently dropping non-web-app CVEs here is the specific regression to watch for — verified in README's "What's been verified" (a kernel use-after-free CWE-416 → `owasp: null`, `fallback_bucket: "memory-safety"`, not dropped).

## Running / developing

No package.json — there is no build, lint, or test runner in this repo. Verification so far has been manual: run a `code/*.js` file's logic standalone under plain Node against synthetic/pinned fixtures and inspect output (see README's "What's been verified" for the specific cases already checked, e.g. score.js against a KEV+PoC+high-CVSS item, owasp-tag.js against CWE-89/CWE-284/CWE-416). Follow that same pattern for new checks — no test framework to wire into.

```bash
cp .env.example .env
# fill in N8N_ENCRYPTION_KEY (openssl rand -hex 32) and other values
docker compose up -d
open http://localhost:5678   # create n8n owner account on first visit, then add credentials in Settings -> Credentials (never in .env)
```

`config/watchlist.yaml`, `config/owasp-cwe-map.json`, `config/cwe-top25.json` are read live by Code nodes on each workflow run (mounted read-only) — editing them needs no redeploy, just a new run.

`scripts/build-owasp-map.sh` regenerates `config/owasp-cwe-map.json` by scraping the 10 OWASP Top 10:2025 category pages — only needed if OWASP publishes a new list.

## Key constraints to respect when changing things

- **"Continue on Fail"** must stay set on every source-fetching node in WF-1 — one feed going down (403, timeout, schema change) must never kill the run for the other sources.
- EPSS and GitHub PoC calls are batched (one request per run, comma-joined CVE list / rate-limited PAT), not one call per item — preserve this when touching `build-epss-query.js` or the GitHub normalize path.
- `code/format-telegram.js` does MarkdownV2 escaping for Telegram — reserved characters (`. ( ) ; - [ ]` etc.) must be backslash-escaped or messages silently fail to send.
- Digest threshold (`score >= 60`) and breaking-alert threshold (`score >= 90`) are tunable via `config/watchlist.yaml`'s `thresholds` block, not hardcoded — treat hardcoding them in a Code node as a regression.
- Before ever enabling the Telegram node in WF-3, it should be run with Telegram disabled against real collected data and the output inspected in the n8n execution view — the score threshold is an educated guess, not a validated number.
