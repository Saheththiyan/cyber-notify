#!/usr/bin/env bash
# Scrapes the OWASP Top 10:2025 category pages for their mapped CWE IDs and
# writes config/owasp-cwe-map.json as {"CWE-89": "A05", ...}.
#
# Run once; commit the output. Re-run only when OWASP publishes a new list
# (the categories are named after the *year*, e.g. A05_2025-Injection).
set -euo pipefail

OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/config"
OUT_FILE="$OUT_DIR/owasp-cwe-map.json"
UA="Mozilla/5.0"

declare -A CATEGORIES=(
  [A01]="A01_2025-Broken_Access_Control"
  [A02]="A02_2025-Security_Misconfiguration"
  [A03]="A03_2025-Software_Supply_Chain_Failures"
  [A04]="A04_2025-Cryptographic_Failures"
  [A05]="A05_2025-Injection"
  [A06]="A06_2025-Insecure_Design"
  [A07]="A07_2025-Authentication_Failures"
  [A08]="A08_2025-Software_or_Data_Integrity_Failures"
  [A09]="A09_2025-Security_Logging_and_Alerting_Failures"
  [A10]="A10_2025-Mishandling_of_Exceptional_Conditions"
)

tmp="$(mktemp)"
echo "{" > "$tmp"
first=true

for cat in A01 A02 A03 A04 A05 A06 A07 A08 A09 A10; do
  slug="${CATEGORIES[$cat]}"
  url="https://owasp.org/Top10/2025/${slug}/"
  echo "Fetching $cat ($url)..." >&2
  cwes=$(curl -s -L --max-time 25 -A "$UA" "$url" | grep -oE 'CWE-[0-9]+' | sort -u -t- -k2 -n)
  for cwe in $cwes; do
    if [ "$first" = true ]; then first=false; else echo "," >> "$tmp"; fi
    printf '  "%s": "%s"' "$cwe" "$cat" >> "$tmp"
  done
done

echo "" >> "$tmp"
echo "}" >> "$tmp"

python3 -c "import json,sys; json.load(open('$tmp'))" \
  && mv "$tmp" "$OUT_FILE" \
  && echo "Wrote $OUT_FILE ($(python3 -c "import json; print(len(json.load(open('$OUT_FILE'))))") CWE mappings)" >&2
