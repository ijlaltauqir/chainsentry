#!/usr/bin/env bash
# Runs the real commands against a real local node, then attacks the database.
# Needs `npm ci` and `pip install .` first. Leaves nothing behind.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
(cd "$root" && exec node node_modules/hardhat/dist/src/cli.js node) >"$work/node.log" 2>&1 &
node_pid=$!
trap 'kill $node_pid 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$work"

for _ in $(seq 60); do
  grep -q "Started HTTP" node.log && break
  sleep 0.5
done
grep -q "Started HTTP" node.log || { cat node.log; exit 1; }

expect() { # expect CODE COMMAND...
  local want=$1 got=0
  shift
  "$@" || got=$?
  [ "$got" = "$want" ] || { echo "FAILED: '$*' exited with $got, expected $want"; exit 1; }
}

expect 0 chainsentry train
expect 0 chainsentry deploy
address=$(python -c 'import json; print(json.load(open(".chainsentry/registry.json"))["address"])')
expect 0 chainsentry simulate access.log
expect 0 chainsentry scan access.log --anchor
expect 0 chainsentry verify --contract "$address"

query() { python -c 'import sqlite3, sys
with sqlite3.connect(".chainsentry/evidence.db") as db:
    print(*(r[0] for r in db.execute(sys.argv[1])))' "$1"; }

alert=$(query "SELECT id FROM alerts ORDER BY seq LIMIT 1")
expect 0 chainsentry prove "$alert" -o alert.proof.json
expect 0 chainsentry check alert.proof.json --contract "$address"

echo "--- an intruder edits one alert and deletes another ---"
query "UPDATE alerts SET body = replace(body, '203.0.113.', '198.51.100.') WHERE seq = 1"
query "DELETE FROM alerts WHERE seq = 2"
expect 1 chainsentry verify
echo "End-to-end check passed"
