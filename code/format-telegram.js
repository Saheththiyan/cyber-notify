// Input: the Basic LLM Chain's output - one item whose .text/.output is a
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
    `🔗 ${brief.url}`,
  ];
  return lines.join('\n');
}

function chunkMessages(fullText, maxLen = 4096) {
  const chunks = [];
  let remaining = fullText;
  while (remaining.length > maxLen) {
    let cut = remaining.lastIndexOf('\n\n', maxLen);
    if (cut <= 0) cut = maxLen;
    chunks.push(remaining.slice(0, cut));
    remaining = remaining.slice(cut);
  }
  chunks.push(remaining);
  return chunks;
}

const llmOutput = $input.first().json;
const briefs = typeof llmOutput.output === 'string' ? JSON.parse(llmOutput.output) : llmOutput.output;

const byCategory = {};
for (const brief of briefs) {
  const key = brief.owasp || brief.fallback_bucket || 'uncategorised';
  byCategory[key] = byCategory[key] || [];
  byCategory[key].push(brief);
}

const sections = Object.entries(byCategory).map(([key, items]) => {
  const heading = `━━ ${escapeMdV2(CATEGORY_NAMES[key] || key)} ━━`;
  return [heading, ...items.map(renderItem)].join('\n\n');
});

const fullText = sections.join('\n\n');
return chunkMessages(fullText).map(text => ({ json: { text } }));
