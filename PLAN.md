# cyber-notify — n8n → Telegram alerts for exploits, PoCs & breaches

> **Status:** design approved, not yet implemented.
> **Written:** 2026-08-16. All source endpoints in the table below were probed live on that date — re-check before building if much time has passed.

## Context

You want to stay current on real-world cyber threat activity — **exploitation** (vulns being weaponised, PoCs dropping) and **breaches/leaks** — without reading feeds manually. `/mnt/sda1/GitHub/cyber-notify` is currently an empty git repo.

Two goals, not one: a working alert pipeline, **and** learning n8n. The design below optimises for both — it's built as four small workflows rather than one giant canvas, so each one teaches a distinct n8n concept (scheduling, HTTP/RSS ingestion, Code nodes, persistent state, sub-workflows, LLM chains, messaging) and each is independently runnable while you're still learning.

The hard part isn't fetching data — it's **noise**. These feeds emit 150–400 items/day and you asked for **2–3 Telegram messages/day**, technically detailed, with source links. So the real engineering is scoring and filtering; the plumbing is the easy half.

**Outcome:** self-hosted n8n in Docker, pulling verified sources hourly, scoring each item, discarding everything below threshold, having Gemini write a technical brief on the survivors, and posting 2 digests/day to Telegram — plus an immediate alert when something is genuinely on fire.

## Decisions

**n8n, self-hosted via Docker Compose.** `docker.n8n.io/n8nio/n8n:2.35.3` (current stable — pin it, don't use `latest`; n8n ships breaking changes often). UI on `localhost:5678`. SQLite as n8n's internal DB is fine for single-user local; the same compose file moves to a VPS later with only `N8N_HOST`/`WEBHOOK_URL` changed.

**Gemini instead of Claude.** n8n has a native **Google Gemini Chat Model** sub-node that plugs into a Basic LLM Chain. Get a free key from Google AI Studio — the free tier covers this volume (≈2 calls/day) with room to spare. Pick the current **Gemini Flash** tier in the node's model dropdown; it lists live models, so no hardcoded model ID to go stale.

**State via n8n Data tables**, not Postgres. Native n8n feature, no second container, and it's a genuinely useful thing to learn. One table does all the state this project needs. *Caveat:* Data tables have row limits on Community edition — if you hit them, add Postgres to the compose file and swap the Data table nodes for Postgres nodes. The workflow shape is identical either way.

**One honest note on n8n:** the scoring logic is real programming, and it will live inside a Code node (JavaScript) rather than as a chain of visual IF nodes. Trying to express a 9-rule additive scoring function as n8n nodes would be genuinely awful. That's normal and idiomatic — Code nodes exist precisely for this — but it means one node in this build is "just code," and that's the right call.

## Sources

All endpoint-verified live on 2026-08-16:

| Source | Endpoint | Signal | n8n node | Auth |
|---|---|---|---|---|
| CISA KEV | `cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json` | Confirmed in-the-wild exploitation (1665 entries, has `dateAdded`) | HTTP Request | none |
| Exploit-DB | `exploit-db.com/rss.xml` | Published working exploits | RSS Read | none* |
| GitHub PoC | `api.github.com/search/repositories?q=CVE-<year>` | PoC weaponisation, often days before Exploit-DB | HTTP Request | PAT |
| Metasploit | `api.github.com/repos/rapid7/metasploit-framework/commits` | New module = mass exploitation imminent | HTTP Request | PAT |
| EPSS | `api.first.org/data/v1/epss?cve=` | Exploitation probability. **The best single noise filter** | HTTP Request | none |
| NVD 2.0 | `services.nvd.nist.gov/rest/json/cves/2.0` | CVSS + descriptions (enrichment only) | HTTP Request | optional key |
| HIBP | `haveibeenpwned.com/api/v3/breaches` | New breach disclosures + record counts | HTTP Request | none |
| MSRC | `api.msrc.microsoft.com/cvrf/v3.0/updates` | Patch Tuesday zero-days | HTTP Request | none |
| OWASP Top 10:2025 | `owasp.org/Top10/2025/` | CWE→category mapping (scraped once, static) | — | none |
| The Hacker News | `feeds.feedburner.com/TheHackersNews` | APT/campaign context | RSS Read | none |
| Krebs | `krebsonsecurity.com/feed/` | Deep breach reporting | RSS Read | none |

\* Exploit-DB needs a browser `User-Agent` header or it stalls.

**Excluded:** BleepingComputer RSS and cvedetails.com both return **403** to server-side clients (Cloudflare) — not worth a scraping arms race. `api.ransomware.live` v2 now requires a registered key; deferred.

## Architecture — four workflows

### WF-1 `collect` (Schedule Trigger, hourly)
Schedule Trigger → ~8 source nodes **in parallel** → a **Code node** per source normalising to a common schema → **Merge** (append) → Code node computing a stable `uid` (`sha256(source + canonical_url)`) → **Data table** insert-if-new → only genuinely new items continue → **Execute Sub-workflow** → WF-2.

*Teaches:* triggers, parallel branches, HTTP/RSS nodes, Merge, Code, persistent state.

Set **"Continue on Fail"** on every source node — one feed 403ing or changing schema must not kill the run.

### WF-2 `enrich + score` (sub-workflow)
Collect all CVE IDs → **one batched EPSS call** (the API takes comma-separated CVEs — one request for the whole run, not one per item) → NVD backfill for **CVSS + CWE** (6s throttle if keyless) → **Code node: CWE → OWASP tag** via `config/owasp-cwe-map.json`, with CWE Top 25 fallback → **Code node: score** → write score, `owasp`, `cwe` back to the Data table → **IF `score >= 90`** → WF-4 breaking alert.

### WF-3 `digest` (Schedule Trigger, 08:00 & 20:00)
Data table query: `notified = false AND score >= 60`, sort desc, **limit 8** → **Basic LLM Chain + Google Gemini Chat Model** (one call, all items at once) → **Code node** formatting Telegram MarkdownV2 → **Telegram** `sendMessage` → mark rows `notified = true`.

### WF-4 `breaking` (sub-workflow)
Called only for score ≥ 90. Telegram `sendMessage` with a `🚨 BREAKING` prefix, marks notified so the digest skips it. Rate-limited to 2/day via a counter in the Data table — a bad day must not spam you.

**Expected steady state: 2 messages/day, occasionally 3.**

## Categorisation — OWASP Top 10:2025 + CWE fallback

**Current version is Top 10:2025** (verified live — it superseded the 2021 list you may be familiar with, and the categories have shifted meaningfully):

`A01` Broken Access Control · `A02` Security Misconfiguration · `A03` Software Supply Chain Failures · `A04` Cryptographic Failures · `A05` Injection · `A06` Insecure Design · `A07` Authentication Failures · `A08` Software or Data Integrity Failures · `A09` Security Logging and Alerting Failures · `A10` Mishandling of Exceptional Conditions

**How it works mechanically.** NVD returns a **CWE ID** for most CVEs, and each OWASP category page publishes its mapped CWE list (A01 alone maps 40 CWEs; A05 maps ~30). So the chain is `CVE → CWE (from NVD) → OWASP category (from a static map)`. Scrape the 10 category pages **once** into `config/owasp-cwe-map.json` and commit it — no runtime dependency on owasp.org, and it only needs regenerating when OWASP publishes a new list (roughly every 4 years).

**Important: use it as a tag and a scoring signal, not as a gate.** OWASP Top 10 is a *web application* taxonomy, and a large share of what comes through KEV and Exploit-DB is not web-app code — VPN appliances, firmware, kernel memory-corruption bugs. A Cisco ASA heap overflow or a Windows kernel use-after-free has no honest OWASP category. If you filter *on* OWASP membership, **you silently drop exactly the appliance and kernel bugs that dominate real-world exploitation** — the opposite of what you want.

So the design is:

- Every item gets an `owasp` tag where one applies, `null` where it doesn't. Never a drop condition.
- Items with no OWASP mapping fall back to a **CWE Top 25** check and a coarse `memory-safety` / `crypto` / `logic` bucket, so nothing is uncategorised in the digest.
- `config/watchlist.yaml` gains an `owasp_priority:` list — categories you personally care about (say `A01`, `A05`, `A03` if you're focused on web and supply chain). Membership adds **+15** to the score. That gives you the "filter through OWASP" steering you asked for, as a *preference weight* rather than a blunt cutoff.
- The digest groups items under their category heading, so you can see at a glance whether this week is access-control bugs or supply-chain compromise.

If you later decide you want web-app items *only*, that becomes a one-line change to the WF-2 filter — but I'd run it as a weight for a couple of weeks first and see what it would have excluded.

## Scoring (the Code node in WF-2)

Additive, capped at 100:

- **+50** CVE in CISA KEV, added ≤14 days ago — actively exploited, strongest signal available
- **+30** EPSS ≥ 0.5 · **+20** EPSS ≥ 0.1
- **+25** public PoC/exploit exists (Exploit-DB, GitHub repo, or Metasploit module)
- **+20** CVSS ≥ 9.0 · **+10** CVSS ≥ 7.0
- **+25** product matches your watchlist (vendors/stack you care about)
- **+15** OWASP category is in your `owasp_priority` list · **+10** CWE is in the CWE Top 25
- **+20** breach with > 1M records
- **+15** unauthenticated RCE / auth bypass (regex on description)
- **−15** requires local access or high privileges

**Threshold 60**, cap 8 items/digest. Both as n8n **workflow variables** so you can tune them in the UI without editing the Code node.

Score-then-threshold rather than a static "CVSS ≥ 7.0" rule, because the static rule gives you 3 messages one day and 40 the next. The score keeps volume stable as feed activity fluctuates.

## Message format

```
━━ A01:2025 Broken Access Control ━━

🔴 CVE-2026-20349 · Cisco ASA/FTD · Heap Inspection
CVSS 9.8 · EPSS 0.94 · KEV since 2026-08-11 · PoC public
CWE-125 · A01:2025 Broken Access Control

Unauthenticated attacker sends crafted HTTPS to the WebVPN
endpoint, leaking heap memory containing session tokens →
full admin takeover. Affects 9.16–9.20 with WebVPN enabled.

→ Patch 9.20.4; disable WebVPN if unpatched.
🔗 nvd.nist.gov/... | exploit-db.com/...
```

The Gemini prompt explicitly asks for **attack vector, preconditions, affected versions, mitigation** — the technical depth you asked for. Links always come from the source data, never from the model. The prompt also instructs it to say "not stated" rather than guess, since hallucinated CVSS numbers are worse than missing ones.

## Repo layout

```
docker-compose.yml          # n8n, pinned 2.35.3, volume-mounted ~/.n8n
.env.example                # tokens (real .env gitignored)
workflows/                  # exported JSON — this is your version control
  01-collect.json  02-enrich-score.json  03-digest.json  04-breaking.json
code/                       # Code node bodies, kept readable outside the JSON blobs
  normalize-*.js  owasp-tag.js  score.js  format-telegram.js
prompts/summarize.md
config/
  watchlist.yaml            # vendors/products + owasp_priority categories
  owasp-cwe-map.json        # CWE → OWASP Top 10:2025, generated once, committed
  cwe-top25.json
scripts/build-owasp-map.sh  # regenerate the map when OWASP publishes a new list
README.md
```

n8n workflows live in the container's DB, so **exporting to `workflows/*.json` after each change is what makes this a real repo** rather than state trapped in a volume. Worth doing from day one.

## Implementation steps

1. **Compose + first boot** — `docker compose up -d`, open `localhost:5678`, create the owner account. Set `N8N_ENCRYPTION_KEY`, `GENERIC_TIMEZONE`, `TZ` in `.env`.
2. **Credentials in the n8n UI** — Telegram, Google Gemini, GitHub PAT. Stored encrypted in n8n; never in the workflow JSON.
3. **Data table `items`** — columns: `uid` (unique), `source`, `title`, `url`, `cve`, `published`, `cvss`, `epss`, `in_kev`, `cwe`, `owasp`, `score`, `notified`, `created_at`.
3b. **Build `config/owasp-cwe-map.json`** — `scripts/build-owasp-map.sh` scrapes the 10 category pages at `owasp.org/Top10/2025/A**/`, extracts `CWE-\d+`, emits `{"CWE-89": "A05", ...}`. Run once, commit the output, done.
4. **WF-1 with one source only (KEV)** — get the full path working end to end before fanning out. Simplest source, highest value.
5. **Add remaining sources one at a time**, "Continue on Fail" on each, testing with n8n's per-node execute button. This is where most of the learning happens.
6. **WF-2 scoring** — paste `code/score.js`, verify against pinned sample items where you know the expected score.
7. **WF-3 digest** — Gemini chain + Telegram. Test with **Telegram node disabled** first, inspecting the LLM output in the n8n execution view.
8. **WF-4 breaking** + the 2/day rate-limit counter.
9. **Export all four to `workflows/`**, commit, write the README.

## Setup you'll need to do

- **Telegram bot**: message `@BotFather` → `/newbot` → save the token. Then message your bot once and read your chat ID from `api.telegram.org/bot<TOKEN>/getUpdates`.
- **Gemini API key**: free from Google AI Studio (`aistudio.google.com/apikey`).
- **GitHub PAT**: classic, **no scopes needed** — lifts the search API from 10 to 30 req/min.
- *(optional)* **NVD API key** — free, raises the rate limit 10×.

## Verification

1. **Per-node**: n8n's execute-single-node button on each source — confirm each returns parsed items, not HTML or an error page.
2. **Scoring**: run WF-2 against a pinned set of ~20 real items and read the scores in the execution view. Sanity-check that a KEV+PoC item outscores a medium CVE with no exploit.
2b. **OWASP tagging**: feed known CVEs with known CWEs through the tag node — e.g. an SQL injection (CWE-89) must come out `A05`, an access-control bug (CWE-284) `A01`. Then check a **kernel/appliance memory-corruption CVE lands in the `memory-safety` fallback with `owasp: null` and still scores highly** — this is the specific regression that would silently hide the most-exploited class of bug.
3. **The tuning loop** *(most important)*: run WF-3 with the **Telegram node disabled** against the last 7 days of collected data. Look at what would have been sent. Adjust threshold/cap until it's 5–8 items you'd genuinely have wanted. **Do this before connecting Telegram at all** — the threshold of 60 is an educated guess until it meets real traffic.
4. **Telegram render**: enable the node, send once. MarkdownV2 escaping (`.-_()[]`) is the classic failure — if the message doesn't arrive, this is why.
5. **Dedup**: run WF-1 twice back to back. The second run must pass zero items to WF-2.
6. **Failure isolation**: point the Exploit-DB node at a bad hostname. The run must complete with the other sources.
7. **Persistence**: `docker compose down && docker compose up -d` — workflows, credentials and Data table rows all survive.

## Deferred

- **Server deploy** — same compose file; set `N8N_HOST`/`WEBHOOK_URL`, put Caddy or Traefik in front for TLS.
- **Postgres** — if Data table row limits bite, or when moving to a server.
- **Two-way Telegram** — `/mute`, `/watch fortinet`, `/owasp A05` via a Telegram Trigger node. Natural next thing to build once you know n8n.
- **Category trends** — once a few months of tagged items accumulate in the Data table, a weekly "what shifted" summary by OWASP category becomes a cheap and genuinely interesting addition.
- **ransomware.live** leak-site tracking (needs a free registered key).
