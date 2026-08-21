// Input: a single item with score >= breaking_score_min (from score.js),
// after the Data table lookup confirms today's breaking-alert count is
// below thresholds.breaking_max_per_day. Formats one MarkdownV2 message -
// no LLM call, speed matters more than polish for a "this is on fire" ping.
const MDV2_SPECIAL = /[_*[\]()~`>#+\-=|{}.!]/g;
function escapeMdV2(s) {
  return String(s ?? '').replace(MDV2_SPECIAL, '\\$&');
}

const j = $('Execute Workflow Trigger').first().json;
const meta = [
  j.cvss ? `CVSS ${j.cvss}` : null,
  j.epss !== null ? `EPSS ${j.epss.toFixed(2)}` : null,
  j.in_kev ? `KEV since ${j.kev_date_added}` : null,
  j.has_poc ? 'PoC public' : null,
].filter(Boolean).join(' · ');

const text = [
  `🚨 *BREAKING* — score ${j.score}/100`,
  '',
  `*${escapeMdV2(j.cve || j.title)}* · ${escapeMdV2(j.product || '')}`,
  escapeMdV2(meta),
  '',
  escapeMdV2((j.description || '').slice(0, 400)),
  '',
  `🔗 ${escapeMdV2(j.url)}`,
].join('\n');

return [{ json: { text, uid: j.uid } }];
