// Input: raw response body from cisa.gov known_exploited_vulnerabilities.json
// Output: one n8n item per vulnerability, in the common item schema.
const body = $input.first().json;

return body.vulnerabilities.map(v => ({
  json: {
    source: 'kev',
    uid_seed: `kev:${v.cveID}`,
    title: v.vulnerabilityName,
    url: `https://nvd.nist.gov/vuln/detail/${v.cveID}`,
    cve: v.cveID,
    product: `${v.vendorProject} ${v.product}`,
    description: v.shortDescription,
    published: v.dateAdded,
    in_kev: true,
    kev_date_added: v.dateAdded,
    has_poc: null,
    cvss: null,
    epss: null,
    cwe: null,
  },
}));
