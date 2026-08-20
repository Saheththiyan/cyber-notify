// Input (main): the NVD 2.0 response (services.nvd.nist.gov/rest/json/cves/2.0
// ?cveId=<cve>), called per-item inside a SplitInBatches loop with a Wait
// node (6s if keyless, ~1s with an API key) - NVD rate-limits hard, and this
// endpoint has no batch-by-list mode unlike EPSS.
//
// The chain is Wait -> NVD Request -> this node, so $input here IS the NVD
// response, not the original loop item - reference the original item by
// name via $('Wait') instead, or every field on it (uid, cve, title, ...)
// gets silently overwritten by the raw NVD response body.
const item = $('Wait').first().json;
const nvdBody = $input.first().json;
const cveData = (nvdBody.vulnerabilities || [])[0];

if (!cveData) {
  return [{ json: item }];
}

const cve = cveData.cve;
const metrics = cve.metrics || {};
const cvssMetric = metrics.cvssMetricV31 || metrics.cvssMetricV30 || metrics.cvssMetricV2;
const cvss = cvssMetric ? cvssMetric[0].cvssData.baseScore : item.cvss;

const weaknesses = cve.weaknesses || [];
const primary = weaknesses.find(w => w.type === 'Primary') || weaknesses[0];
const cweDesc = primary && primary.description.find(d => /^CWE-\d+$/.test(d.value));
const cwe = cweDesc ? cweDesc.value : item.cwe;

return [{ json: { ...item, cvss, cwe } }];
