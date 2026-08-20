// Input: items from api.github.com/repos/rapid7/metasploit-framework/commits
// (HTTP Request node, param path=modules/exploits recommended to cut noise).
// Output: common item schema. Only commits whose message mentions a CVE are
// kept - a new Metasploit module for a named CVE is a strong "about to be
// mass-exploited" signal.
const cveRegex = /CVE-\d{4}-\d{4,7}/i;

return $input.all()
  .map(item => {
    const j = item.json;
    const match = (j.commit && j.commit.message || '').match(cveRegex);
    if (!match) return null;

    return {
      json: {
        source: 'metasploit',
        uid_seed: `metasploit:${j.sha}`,
        title: j.commit.message.split('\n')[0],
        url: j.html_url,
        cve: match[0].toUpperCase(),
        product: null,
        description: j.commit.message,
        published: j.commit.author.date,
        in_kev: false,
        has_poc: true,
        cvss: null,
        epss: null,
        cwe: null,
      },
    };
  })
  .filter(Boolean);
