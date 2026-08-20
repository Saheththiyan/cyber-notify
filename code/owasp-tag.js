// Input: items with a .cwe field populated (from MSRC directly, or from the
// NVD backfill step for everything else). Adds .owasp (an A01-A10 code, or
// null) and .fallback_bucket for items OWASP's web-app taxonomy doesn't
// cover (appliance/kernel/firmware bugs) - see PLAN.md "Categorisation" for
// why this is a tag, never a filter.
const fs = require('fs');

const owaspMap = JSON.parse(fs.readFileSync('/config/owasp-cwe-map.json', 'utf8'));
const cweTop25 = JSON.parse(fs.readFileSync('/config/cwe-top25.json', 'utf8')).rank;

const MEMORY_SAFETY_CWES = new Set(['CWE-787', 'CWE-125', 'CWE-416', 'CWE-476', 'CWE-122', 'CWE-121', 'CWE-120']);
const CRYPTO_CWES = new Set(['CWE-327', 'CWE-326', 'CWE-320', 'CWE-330', 'CWE-338']);

function fallbackBucket(cwe) {
  if (!cwe) return null;
  if (MEMORY_SAFETY_CWES.has(cwe)) return 'memory-safety';
  if (CRYPTO_CWES.has(cwe)) return 'crypto';
  return 'logic';
}

return $input.all().map(item => {
  const j = item.json;
  const cwe = j.cwe;
  const owasp = cwe && owaspMap[cwe] ? owaspMap[cwe] : null;

  return {
    json: {
      ...j,
      owasp,
      in_cwe_top25: cwe ? cweTop25.includes(cwe) : false,
      fallback_bucket: owasp ? null : fallbackBucket(cwe),
    },
  };
});
