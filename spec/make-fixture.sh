#!/bin/sh
# Rebuilds spec/fixture/: a registry database cut down to the findings of fixture-ids.txt (from a full one made by
# the registry's tools/ingest.py), their families' code hashes, and the signed dataset built from them with the
# repository's rules.toml. Then refresh the expected reports: UPDATE_VECTORS=1 cargo test --test vectors.
#   sh spec/make-fixture.sh FULL_REGISTRY.db CODE_FAMILY.csv.gz
set -eu
cd "$(dirname "$0")/.."
full=$1 families=$2
out=spec/fixture
rm -rf "$out/data" "$out/registry.db" "$out/code_family.csv.gz"
mkdir -p "$out"
cp "$full" "$out/registry.db"
ids=$(sed "s/.*/'&'/" spec/fixture-ids.txt | paste -sd, -)
sqlite3 "$out/registry.db" "DELETE FROM finding WHERE id NOT IN ($ids); DELETE FROM finding_text WHERE finding_id NOT IN ($ids); DELETE FROM tag; DROP TABLE fts; VACUUM;"
test "$(sqlite3 "$out/registry.db" 'SELECT count(*) FROM finding')" -eq "$(wc -l < spec/fixture-ids.txt)"
fams=$(sqlite3 "$out/registry.db" "SELECT DISTINCT family FROM finding WHERE family IS NOT NULL AND copies > 1" | paste -sd'|' -)
{ echo code_hash,family; gzip -dc "$families" | grep -E ",($fams)\$" || true; } | gzip -9n > "$out/code_family.csv.gz"
export SOURCE_DATE_EPOCH=1796774400   # 2026-12-09T00:00:00Z
cargo run -q -- build --registry-db "$out/registry.db" --rules rules.toml --out "$out/data" --families "$out/code_family.csv.gz" --links links.tsv --facts facts.tsv > /dev/null
r=$(ls "$out/data" | grep -v current)
cargo run -q -- publish --data "$out/data" --release "$r" --sign-key spec/test-signing.key --pubkey "$(cat spec/test-signing.pub)" --ack --allow-stale
rm -f "$out/data/$r/diff.json" "$out/data/$r/diff.tsv"
echo "fixture release $r"
