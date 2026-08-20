// Input: items from the GitHub repository-search HTTP Request node
// (api.github.com/search/repositories?q=CVE-<year>+in:name,description).
// Output: common item schema. Repos are noisy (empty/abandoned PoC dumps are
// common) - score.js weights this signal lower than Exploit-DB/Metasploit.
const body = $input.first().json;
const cveRegex = /CVE-\d{4}-\d{4,7}/i;

return (body.items || [])
  .map(repo => {
    const text = `${repo.name} ${repo.description || ''}`;
    const match = text.match(cveRegex);
    if (!match) return null;

    return {
      json: {
        source: 'github_poc',
        uid_seed: `github_poc:${repo.full_name}`,
        title: repo.full_name,
        url: repo.html_url,
        cve: match[0].toUpperCase(),
        product: null,
        description: repo.description || '',
        published: repo.created_at,
        in_kev: false,
        has_poc: true,
        cvss: null,
        epss: null,
        cwe: null,
        stars: repo.stargazers_count,
      },
    };
  })
  .filter(Boolean);
