// Input: items from an RSS Read node (Exploit-DB, The Hacker News, or Krebs).
// Output: common item schema. Set the "sourceName" variable per-node before
// pasting this (or read it from a Set node upstream) - see README.
const sourceName = $node['Set Source'] ? $node['Set Source'].json.sourceName : 'rss';
const cveRegex = /CVE-\d{4}-\d{4,7}/i;

return $input.all().map(item => {
  const j = item.json;
  const text = `${j.title || ''} ${j.contentSnippet || j.content || ''}`;
  const match = text.match(cveRegex);

  return {
    json: {
      source: sourceName,
      uid_seed: `${sourceName}:${j.link || j.guid}`,
      title: j.title,
      url: j.link,
      cve: match ? match[0].toUpperCase() : null,
      product: null,
      description: (j.contentSnippet || j.content || '').slice(0, 500),
      published: j.pubDate || j.isoDate,
      in_kev: false,
      has_poc: sourceName === 'exploitdb' ? true : null,
      cvss: null,
      epss: null,
      cwe: null,
    },
  };
});
