# cyber-notify

Self-hosted n8n pipeline that watches CISA KEV, Exploit-DB, GitHub PoC repos,
Metasploit, MSRC, EPSS, NVD, HaveIBeenPwned, and a couple of news RSS feeds,
scores every item, tags it against OWASP Top 10:2025, and sends 2-3
Telegram digests a day for whatever actually clears the bar.

See [`PLAN.md`](./PLAN.md) for the full design rationale (why n8n, why these
sources, why score-then-threshold instead of a fixed CVSS cutoff, why OWASP
is a weight and not a filter). This file is the practical "how do I run it"
doc.

## Status

All four workflows (`collect`, `enrich+score`, `digest`, `breaking`) are
built in the n8n UI and exported to `workflows/*.json`. WF-3's digest has
been run live end-to-end - LLM summarization, MarkdownV2 formatting, and a
real Telegram send - and confirmed working, including the OWASP-grouped
message format from `PLAN.md`.

**WF-1 currently only wires up the CISA KEV source.** The other
`normalize-*.js` scripts (Exploit-DB, GitHub PoC, Metasploit, MSRC, HIBP,
RSS feeds) exist in `code/` and are smoke-tested standalone, but aren't yet
wired into the collect workflow's HTTP/RSS nodes - fanning out to the
remaining sources is the next concrete step, following the same "add one
source at a time, Continue on Fail, test with the per-node execute button"
approach used for KEV.

## Quick start

```bash
cp .env.example .env
# fill in N8N_ENCRYPTION_KEY (openssl rand -hex 32), and the credentials below
docker compose up -d
open http://localhost:5678   # create your n8n owner account on first visit
```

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

## Repo layout

```
docker-compose.yml          n8n 2.35.3, config/ mounted read-only at /config
config/
  watchlist.yaml            vendors + OWASP priority + scoring thresholds - edit this to tune
  owasp-cwe-map.json        CWE -> OWASP Top 10:2025 category, generated once by scripts/build-owasp-map.sh
  cwe-top25.json            2025 CWE Top 25 list, for the scoring bonus
code/                       Code node bodies - paste into n8n Code nodes when building the workflows
prompts/summarize.md        the Gemini prompt used in WF-3's Basic LLM Chain
scripts/build-owasp-map.sh  regenerates config/owasp-cwe-map.json (only needed when OWASP updates the list)
```

## Building the workflows

Follow `PLAN.md`'s "Implementation steps" section in order - it's written
as a checklist. Short version:

1. **WF-1 `collect`** - Schedule Trigger (hourly) -> one HTTP/RSS node per
   source -> the matching `code/normalize-*.js` on each branch -> Merge
   (Append) -> `code/compute-uid.js` -> a Data table to dedupe against.
2. **WF-2 `enrich + score`** - `code/build-epss-query.js` -> EPSS HTTP
   Request -> `code/merge-epss.js` -> NVD backfill loop (SplitInBatches +
   Wait 6s + HTTP Request + `code/normalize-nvd.js`) -> `code/owasp-tag.js`
   -> `code/score.js` -> write back to the Data table.
3. **WF-3 `digest`** - Schedule Trigger (08:00 & 20:00) -> Data table query
   (`score >= 60`, `notified = false`, limit 8) -> Basic LLM Chain + Google
   Gemini Chat Model node using `prompts/summarize.md` -> `code/format-telegram.js`
   -> Telegram `sendMessage` -> mark rows notified.
4. **WF-4 `breaking`** - triggered from WF-2 when `score >= 90` and today's
   breaking-alert count is below `thresholds.breaking_max_per_day` ->
   `code/breaking-alert.js` -> Telegram `sendMessage`.

Data table `items` columns: `uid` (unique), `source`, `title`, `url`, `cve`,
`product`, `description`, `published`, `cvss`, `epss`, `in_kev`,
`kev_date_added`, `has_poc`, `cwe`, `in_cwe_top25`, `owasp`,
`fallback_bucket`, `score`, `notified`, `breaking_sent`, `created_at`, plus
`pwn_count` (HIBP only) and `stars` (GitHub PoC only, currently unused by
any Code node). **`notified` and `breaking_sent` must default to `false` on
insert, not `null`** - `code/compute-uid.js` sets both explicitly, since a
`null` default breaks WF-3/WF-4's equality filters (`null` isn't `false`).

Set **"Continue on Fail"** on every source-fetching node in WF-1 - a single
feed going down (403, timeout, schema change) must not kill the run for the
other nine sources.

## Tuning

Everything a Code node reads from disk lives in `config/`, mounted
read-only into the container - edit and the next workflow run picks it up,
no redeploy needed:

- `config/watchlist.yaml` - `vendors` (substring match, +25 to score),
  `owasp_priority` (+15), and the `thresholds` block (digest size/score
  cutoff, breaking-alert score/rate cap).
- `config/owasp-cwe-map.json` / `config/cwe-top25.json` - regenerate with
  `scripts/build-owasp-map.sh` if OWASP or MITRE publish a new list.

**Before ever enabling the Telegram node**, run WF-3 with it disabled
against a week of collected data and read what it would have sent in the
n8n execution view. `thresholds.digest_score_min: 60` is a starting guess,
not a validated number.

## What's been verified so far (2026-08-20)

- All 10 source endpoints in `PLAN.md`'s table return 200 with the expected
  JSON/RSS shape (re-checked while building this, not just at plan time).
- `config/owasp-cwe-map.json` was generated live from the real OWASP
  Top 10:2025 category pages (250 CWE mappings across the 10 categories).
- `config/cwe-top25.json` was pulled from the live 2025 CWE Top 25 list.
- `code/score.js`'s scoring logic: a KEV+PoC+high-CVSS item scores 100/100,
  a medium item with a local-access-required penalty scores 10/100, and a
  no-signal item scores 0 - run standalone under plain Node against
  synthetic fixtures.
- `code/owasp-tag.js`'s tagging logic: SQLi (CWE-89) -> A05, an
  access-control CWE (CWE-284) -> A01, and critically, a kernel
  use-after-free (CWE-416) comes out `owasp: null` /
  `fallback_bucket: "memory-safety"` and is NOT dropped - this is the
  specific regression PLAN.md's verification step 2b calls out, and it's
  confirmed correct.
- `code/format-telegram.js`'s MarkdownV2 escaping was tested against text
  containing `. ( ) ;` and correctly backslash-escapes every reserved
  character Telegram requires.
- MSRC's CVRF v3.0 API was inspected directly: it returns CVE, CWE, and
  CVSS in one document per month, so Microsoft advisories skip the NVD
  backfill step entirely (see `code/normalize-msrc.js`).
- EPSS's API accepts a comma-joined CVE list and a `limit` query param
  above the default 100 - confirmed live, so `code/build-epss-query.js`'s
  one-call-per-run approach holds even on a heavy day.
- WF-3 `digest` run live end-to-end against real KEV-sourced data: Gemini
  correctly returned a JSON array of briefs (no markdown fences, "not
  stated in source" used instead of guessing missing fields, as instructed),
  `code/format-telegram.js` grouped items by OWASP category, capped at the
  `digest_max_items: 8` limit, and chunked without ever splitting a single
  item across two Telegram messages, and the message rendered correctly in
  Telegram with MarkdownV2 parsing (including URLs, which need escaping
  too - `code/format-telegram.js` and `code/breaking-alert.js` were fixed
  for this after Telegram initially rejected unescaped `.`/`-` in URLs).

None of this proves multi-source collection or the breaking-alert rate
limit work end-to-end yet - WF-1 is KEV-only so far, and WF-4 hasn't been
exercised against a real score >= 90 item. Fanning WF-1 out to the
remaining sources, and the multi-day tuning-loop verification step above,
are still ahead.
