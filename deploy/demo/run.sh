#!/usr/bin/env bash
# End-to-end demo: two nodes (alice.test, bob.test), each with a human and an assistant agent.
# Exercises all four message types plus a sender-hosted attachment, and checks the results.
set -euo pipefail
cd "$(dirname "$0")"
dc() { docker compose "$@"; }
cli() { dc run --rm -T "$@"; }

dc --profile client down -v --remove-orphans >/dev/null 2>&1 || true
dc --profile client build -q
dc up -d --wait alice-node bob-node

cli alice login alice@alice.test --node http://alice.test --password alice-pw --name Alice 2>/dev/null
cli bob login bob@bob.test --node http://bob.test --password '' --name Bob 2>/dev/null  # empty passwords are allowed

echo "--- h2h with attachment: alice -> bob"
cli --entrypoint sh alice -c 'echo "quarterly numbers, very secret" > /tmp/report.txt && node /app/src/cli.ts send bob@bob.test "hi bob, report attached" --attach /tmp/report.txt'

echo "--- h2a: alice -> her assistant, which asks bob's assistant (a2a)"
cli alice send assistant@alice.test "ask assistant@bob.test can bob do lunch on friday?"

sleep 3
echo "--- bob's inbox (expect h2h from alice + a2h from his assistant)"
bob_out=$(cli --entrypoint sh bob -c 'node /app/src/cli.ts inbox --save /tmp/att && cat /tmp/att/*/report.txt')
echo "$bob_out"
echo "--- alice's inbox (expect a2h confirmations from her assistant)"
alice_out=$(cli alice inbox)
echo "$alice_out"

check() { grep -q -- "$2" <<<"$1" || { echo "FAIL: expected '$2'"; exit 1; }; }
check "$bob_out" "h2h alice@alice.test"
check "$bob_out" "quarterly numbers, very secret"
check "$bob_out" "a2h assistant@bob.test"
check "$bob_out" "assistant@alice.test asks: can bob do lunch on friday?"
check "$alice_out" "asked assistant@bob.test."
check "$alice_out" "assistant@bob.test replied: received. i've passed this to bob@bob.test."

echo "--- node logs (message types as seen by the receiving nodes)"
dc logs alice-node bob-node 2>&1 | grep -E 'accepted envelope' | sed -E 's/.*accepted envelope //' || true
echo "PASS: h2h, h2a, a2a, a2h and attachments all delivered end to end"
