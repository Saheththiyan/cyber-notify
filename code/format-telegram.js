// Input: the Basic LLM Chain's output - one item whose .text is a
// JSON array of briefs (see prompts/summarize.md for the exact schema the
// model is asked for). Groups by OWASP category, escapes MarkdownV2, and
// splits into <=4096-char chunks (Telegram's hard message limit).
const CATEGORY_NAMES = {
  A01: 'A01:2025 Broken Access Control',
  A02: 'A02:2025 Security Misconfiguration',
  A03: 'A03:2025 Software Supply Chain Failures',
  A04: 'A04:2025 Cryptographic Failures',
  A05: 'A05:2025 Injection',
  A06: 'A06:2025 Insecure Design',
  A07: 'A07:2025 Authentication Failures',
  A08: 'A08:2025 Software or Data Integrity Failures',
  A09: 'A09:2025 Security Logging and Alerting Failures',
  A10: 'A10:2025 Mishandling of Exceptional Conditions',
  'memory-safety': 'Memory Safety (non-web)',
  crypto: 'Cryptographic (non-web)',
  logic: 'Logic / Other (non-web)',
  uncategorised: 'Uncategorised',
};

const MDV2_SPECIAL = /[_*[\]()~`>#+\-=|{}.!]/g;
function escapeMdV2(s) {
  return String(s ?? '').replace(MDV2_SPECIAL, '\\$&');
}

function severityEmoji(score) {
  if (score >= 90) return '🔴';
  if (score >= 75) return '🟠';
  return '🟡';
}

function renderItem(brief) {
  const lines = [
    `${severityEmoji(brief.score)} *${escapeMdV2(brief.cve || brief.title)}* · ${escapeMdV2(brief.product || '')}`,
    escapeMdV2(
      [
        brief.cvss ? `CVSS ${brief.cvss}` : null,
        brief.epss ? `EPSS ${brief.epss.toFixed(2)}` : null,
        brief.in_kev ? `KEV since ${brief.kev_date_added}` : null,
        brief.has_poc ? 'PoC public' : null,
      ].filter(Boolean).join(' · ')
    ),
    '',
    escapeMdV2(brief.summary),
    '',
    escapeMdV2(`→ ${brief.mitigation}`),
    `🔗 ${escapeMdV2(brief.url)}`,
  ];
  return lines.join('\n');
}

// Chunks at block boundaries (a heading or a whole item), never inside one -
// blindly searching raw text for the nearest "\n\n" (the previous approach)
// cuts items in half, since blank lines also appear *inside* a rendered
// item (between meta/summary/mitigation), not just between items.
function chunkBlocks(blocks, maxLen = 4096) {
  const chunks = [];
  let current = '';
  for (const block of blocks) {
    const candidate = current ? `${current}\n\n${block}` : block;
    if (candidate.length > maxLen && current) {
      chunks.push(current);
      current = block;
    } else {
      current = candidate;
    }
  }
  if (current) chunks.push(current);
  return chunks;
}

const llmOutput = $input.first().json;
const briefs = typeof llmOutput.text === 'string' ? JSON.parse(llmOutput.text) : llmOutput.text;

const byCategory = {};
for (const brief of briefs) {
  const key = brief.owasp || brief.fallback_bucket || 'uncategorised';
  byCategory[key] = byCategory[key] || [];
  byCategory[key].push(brief);
}

const blocks = [];
for (const [key, items] of Object.entries(byCategory)) {
  blocks.push(`━━ ${escapeMdV2(CATEGORY_NAMES[key] || key)} ━━`);
  for (const brief of items) blocks.push(renderItem(brief));
}

return chunkBlocks(blocks).map(text => ({ json: { text } }));
