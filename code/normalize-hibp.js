// Input: haveibeenpwned.com/api/v3/breaches response - a top-level JSON
// array, which n8n's HTTP Request node auto-splits into one item per
// breach, so $input.all() (not $input.first().json) is the full list here.
// Output: common item schema, filtered to breaches added in the last 3 days
// (the endpoint returns the full historical list, not just new ones - dedupe
// against the Data table handles re-runs, this cuts the initial fan-out).
const breaches = $input.all().map(i => i.json);
const cutoff = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000);

return breaches
  .filter(b => new Date(b.AddedDate) >= cutoff)
  .map(b => ({
    json: {
      source: 'hibp',
      uid_seed: `hibp:${b.Name}`,
      title: `${b.Title} breach`,
      url: `https://haveibeenpwned.com/PwnedWebsites#${b.Name}`,
      cve: null,
      product: b.Domain,
      description: (b.Description || '').replace(/<[^>]+>/g, '').slice(0, 500),
      published: b.AddedDate,
      in_kev: false,
      has_poc: null,
      cvss: null,
      epss: null,
      cwe: null,
      pwn_count: b.PwnCount,
    },
  }));
