// Input: merged items from all normalize-*.js branches (after a Merge node
// set to "Append"). Adds a stable content hash used as the Data table
// primary key for dedup - same CVE/URL seen again on a later run maps to the
// same uid and is filtered out before it ever reaches enrichment. Also sets
// notified/breaking_sent/created_at defaults here so every source gets
// them, regardless of whether the insert-if-new Data table node is set to
// auto-map fields.
const crypto = require('crypto');

return $input.all().map(item => {
  const { uid_seed, ...rest } = item.json;
  const uid = crypto.createHash('sha256').update(uid_seed).digest('hex');
  return {
    json: {
      ...rest,
      uid,
      notified: false,
      breaking_sent: false,
      created_at: new Date().toISOString(),
    },
  };
});
