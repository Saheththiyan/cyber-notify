// Input: merged+deduped items (post compute-uid.js, pre-enrichment).
// Output: a single item with a comma-joined CVE list, for one batched call
// to api.first.org/data/v1/epss?cve=<list> instead of one request per item.
const cves = [...new Set($input.all().map(i => i.json.cve).filter(Boolean))];
return [{ json: { cve_list: cves.join(',') } }];
