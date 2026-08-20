// Input: items after owasp-tag.js (must have .cve, .cvss, .epss, .in_kev,
// .kev_date_added, .has_poc, .owasp, .in_cwe_top25, .product, .description,
// .pwn_count where applicable). Adds .score (0-100, additive rules below).
// Thresholds/vendors/owasp_priority come from config/watchlist.yaml - see
// PLAN.md "Scoring" for the rule rationale.
const fs = require('fs');

// Minimal reader for watchlist.yaml's specific shape only (top-level list,
// or nested key: value / key: - list). Not a general YAML parser.
function parseWatchlist(text) {
  const lines = text.split('\n').map(l => l.replace(/#.*$/, '').trimEnd());
  const result = {};
  let currentKey = null;

  for (const raw of lines) {
    if (!raw.trim()) continue;
    const topMatch = raw.match(/^(\w+):\s*$/);
    const listItemMatch = raw.match(/^\s+-\s+(.+)$/);
    const scalarMatch = raw.match(/^\s+(\w+):\s*(.+)$/);

    if (topMatch) {
      currentKey = topMatch[1];
      continue;
    }
    if (listItemMatch && currentKey) {
      result[currentKey] = Array.isArray(result[currentKey]) ? result[currentKey] : [];
      result[currentKey].push(listItemMatch[1].trim());
      continue;
    }
    if (scalarMatch && currentKey) {
      const [, key, val] = scalarMatch;
      result[currentKey] = typeof result[currentKey] === 'object' && !Array.isArray(result[currentKey])
        ? result[currentKey] : {};
      const num = Number(val);
      result[currentKey][key] = Number.isNaN(num) ? val : num;
    }
  }
  return result;
}

const watchlist = parseWatchlist(fs.readFileSync('/config/watchlist.yaml', 'utf8'));
const vendors = watchlist.vendors || [];
const owaspPriority = new Set(watchlist.owasp_priority || []);

const UNAUTH_RCE_REGEX = /unauthenticated.{0,40}(remote code execution|rce)|authentication bypass/i;
const LOCAL_PRIV_REGEX = /requires (local|physical) access|local attacker|high privileges? required/i;

function daysAgo(dateStr) {
  if (!dateStr) return Infinity;
  return (Date.now() - new Date(dateStr).getTime()) / 86400000;
}

function scoreItem(j) {
  let score = 0;

  if (j.in_kev && daysAgo(j.kev_date_added) <= 14) score += 50;
  if (j.epss !== null) {
    if (j.epss >= 0.5) score += 30;
    else if (j.epss >= 0.1) score += 20;
  }
  if (j.has_poc) score += 25;
  if (j.cvss !== null) {
    if (j.cvss >= 9.0) score += 20;
    else if (j.cvss >= 7.0) score += 10;
  }
  const haystack = `${j.product || ''} ${j.title || ''}`.toLowerCase();
  if (vendors.some(v => haystack.includes(v.toLowerCase()))) score += 25;

  if (j.owasp && owaspPriority.has(j.owasp)) score += 15;
  if (j.in_cwe_top25) score += 10;

  if (j.pwn_count && j.pwn_count > 1_000_000) score += 20;

  const desc = j.description || '';
  if (UNAUTH_RCE_REGEX.test(desc)) score += 15;
  if (LOCAL_PRIV_REGEX.test(desc)) score -= 15;

  return Math.max(0, Math.min(100, score));
}

return $input.all().map(item => ({
  json: { ...item.json, score: scoreItem(item.json) },
}));
