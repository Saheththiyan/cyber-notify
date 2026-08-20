// Input: two inputs into this Code node -
//   input 1 (main): the deduped items (post compute-uid.js)
//   input 2: the EPSS API response ({data: [{cve, epss, ...}]})
// Wire the EPSS HTTP Request node's output to input 2 with a Merge node set
// to "Combine" beforehand, or reference $('EPSS Request').all() directly -
// whichever is cleaner once you're building this in the UI.
const items = $input.all();
const epssResp = $('EPSS Request').first().json;
const epssByCve = Object.fromEntries((epssResp.data || []).map(d => [d.cve, parseFloat(d.epss)]));

return items.map(item => ({
  json: { ...item.json, epss: item.json.cve ? (epssByCve[item.json.cve] ?? null) : null },
}));
