// Input: response body from haveibeenpwned.com/api/v3/breaches.
// Output: common item schema, filtered to breaches added in the last 3 days
// (the endpoint returns the full historical list, not just new ones - dedupe
// against the Data table handles re-runs, this cuts the initial fan-out).
const body = $input.first().json;
const cutoff = new Date(Date.now() - 3 * 24 * 60 * 60 * 1000);

return body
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
