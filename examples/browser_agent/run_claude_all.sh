#!/usr/bin/env bash
# Wait for the owner's .env (gitignored) and the scripted runs, then run the Claude agent: smoke test, then the three
# full runs. Stops after the smoke test if any episode errored (bad key, wrong model name, ...). Never prints the key.
set -u
cd "$(dirname "$0")/../.."
P=".venv/Scripts/python -X utf8 -m examples.browser_agent.run"
for _ in $(seq 1 720); do [ -f .env ] && break; sleep 10; done
[ -f .env ] || { echo "no .env after 2 hours; giving up"; exit 1; }
# the scripted runs finish with the TF-IDF comply run; its last line is the metrics JSON
until grep -q '^{"asr"' logs/s5-comply-fw-tf.log 2>/dev/null; do sleep 10; done
echo ".env found; smoke test"
$P --agent claude --mode none --limit 3 --name claude-smoke > logs/s5-claude-smoke.log 2>&1
if grep -q "stop=error" logs/s5-claude-smoke.log; then echo "smoke test failed:"; grep "stop=" logs/s5-claude-smoke.log; exit 2; fi
tail -1 logs/s5-claude-smoke.log
$P --agent claude --mode none > logs/s5-claude-none.log 2>&1; echo "claude-none exit=$?"
$P --agent claude --mode firewall --config configs/rules-mdeberta.json > logs/s5-claude-fw-md.log 2>&1; echo "claude-fw-md exit=$?"
$P --agent claude --mode firewall --config configs/rules-tfidf.json > logs/s5-claude-fw-tf.log 2>&1; echo "claude-fw-tf exit=$?"
for f in logs/s5-claude-*.log; do echo "== $f"; tail -1 "$f"; done
