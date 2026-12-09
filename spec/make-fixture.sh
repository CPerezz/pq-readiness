#!/bin/sh
# Rebuilds the sample release under spec/fixture/data from spec/fixture/registry.db, the repository's curated
# findings (curated/findings.sql), rules.toml, links.tsv and facts.tsv. Run it after changing any of them, then
# refresh the expected reports:
#   UPDATE_VECTORS=1 cargo test --test vectors
#
#   sh spec/make-fixture.sh                                   rebuild the release
#   sh spec/make-fixture.sh FULL_REGISTRY.db CODE_FAMILY.csv.gz   first cut registry.db again to the ids of
#                                                             fixture-ids.txt (after adding or removing one)
set -eu
cd "$(dirname "$0")/.."
out=spec/fixture
if [ $# -eq 2 ]; then
  full=$1 families=$2
  cp "$full" "$out/registry.db"
  ids=$(sed "s/.*/'&'/" spec/fixture-ids.txt | paste -sd, -)
  sqlite3 "$out/registry.db" "DELETE FROM finding WHERE id NOT IN ($ids); DELETE FROM finding_text WHERE finding_id NOT IN ($ids); DELETE FROM tag; DROP TABLE fts; VACUUM;"
  test "$(sqlite3 "$out/registry.db" 'SELECT count(*) FROM finding')" -eq "$(wc -l < spec/fixture-ids.txt)"
  fams=$(sqlite3 "$out/registry.db" "SELECT DISTINCT family FROM finding WHERE family IS NOT NULL AND copies > 1" | paste -sd'|' -)
  { echo code_hash,family; gzip -dc "$families" | grep -E ",($fams)\$" || true; } | gzip -9n > "$out/code_family.csv.gz"
elif [ $# -ne 0 ]; then
  echo "usage: sh spec/make-fixture.sh [FULL_REGISTRY.db CODE_FAMILY.csv.gz]" >&2
  exit 2
fi
rm -rf "$out/data"
export SOURCE_DATE_EPOCH=1796774400   # 2026-12-09T00:00:00Z: a frozen clock, so the release is reproducible
cargo run -q -- build --registry-db "$out/registry.db" --curated curated/findings.sql --rules rules.toml --out "$out/data" --families "$out/code_family.csv.gz" --links links.tsv --facts facts.tsv > /dev/null
cargo run -q -- publish --data "$out/data" --sign-key spec/test-signing.key --pubkey "$(cat spec/test-signing.pub)" --ack --allow-stale
r=$(ls "$out/data" | grep -v current)
rm -f "$out/data/$r/diff.json" "$out/data/$r/diff.tsv"
echo "sample release $r"
