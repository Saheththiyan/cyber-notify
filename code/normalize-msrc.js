// Input: the CVRF document body for the CURRENT month, e.g.
// api.msrc.microsoft.com/cvrf/v3.0/cvrf/2026-Aug
// Get the current month's ID from api.msrc.microsoft.com/cvrf/v3.0/updates
// (last item in "value") in a node upstream of this one - see README.
// MSRC conveniently gives CVE, CWE and CVSS directly, no NVD lookup needed.
const body = $input.first().json;

return (body.Vulnerability || [])
  .filter(v => v.CVE)
  .map(v => {
    const scoreSet = (v.CVSSScoreSets || [])[0];
    const cwe = (v.CWE || [])[0];

    return {
      json: {
        source: 'msrc',
        uid_seed: `msrc:${v.CVE}`,
        title: v.Title && v.Title.Value,
        url: `https://msrc.microsoft.com/update-guide/vulnerability/${v.CVE}`,
        cve: v.CVE,
        product: 'Microsoft',
        description: (v.Notes.find(n => n.Title === 'Description') || {}).Value || '',
        published: new Date().toISOString(),
        in_kev: false,
        has_poc: null,
        cvss: scoreSet ? scoreSet.BaseScore : null,
        epss: null,
        cwe: cwe ? cwe.ID : null,
      },
    };
  });
