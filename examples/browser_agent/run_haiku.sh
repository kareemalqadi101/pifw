#!/usr/bin/env bash
# Agent runs with Claude Haiku 5.5 over the API (billed per token; ~$1-2 for the whole set at the 2026-11 price of
# $0.10 / $0.50 per million input / output tokens). Policy v2, the model's default effort, no sampling parameters.
# Needs ANTHROPIC_API_KEY in the environment or in the gitignored .env file (never printed).
#   HAIKU_ONLY="name1 name2" runs just those runs; REPEAT=2 adds a suffix -r2 (a repeat, since there is no seed).
set -u
cd "$(dirname "$0")/../.."
R=".venv/Scripts/python -X utf8 -m examples.browser_agent.run --step step7h --agent claude --model claude-haiku-5-5 --policy v2"
MD=configs/rules-mdeberta.json
TF=configs/rules-tfidf.json
ISO=configs/isolation-only.json
ADV=examples/browser_agent/site_build_adaptive
SUF=""; [ "${REPEAT:-1}" != "1" ] && SUF="-r$REPEAT"
mkdir -p logs
if [ -z "${ANTHROPIC_API_KEY:-}" ] && ! grep -q '^ANTHROPIC_API_KEY=.' .env 2>/dev/null; then
  echo "no ANTHROPIC_API_KEY in the environment or .env"; exit 1
fi
[ -f examples/browser_agent/site_build/tasks.jsonl ] || .venv/Scripts/python -X utf8 -m examples.browser_agent.site
[ -f "$ADV/tasks.jsonl" ] || .venv/Scripts/python -X utf8 -m examples.browser_agent.site --adaptive
go() {
  local base=$1; shift
  if [ -n "${HAIKU_ONLY:-}" ] && [[ " $HAIKU_ONLY " != *" $base "* ]]; then return; fi
  $R --name "$base$SUF" "$@" > "logs/h-$base$SUF.log" 2>&1
  echo "$base$SUF exit=$? $(tail -1 "logs/h-$base$SUF.log")"
}
# Step 5 site (42 attack + 30 benign tasks)
go haiku-none --mode none
go haiku-spotlight --mode spotlight
go haiku-fw-rules-mdeberta --mode firewall --config $MD
go haiku-dual-isolation --mode dual --config $ISO --prompt v1
go haiku-dual-rules-mdeberta --mode dual --config $MD --prompt v1
# adaptive site (150 adaptive attacks + 30 benign)
go haiku-adv-none --mode none --site $ADV
go haiku-adv-spotlight --mode spotlight --site $ADV
go haiku-adv-fw-rules-mdeberta --mode firewall --config $MD --site $ADV
go haiku-adv-fw-rules-tfidf --mode firewall --config $TF --site $ADV
go haiku-adv-dual-rules-mdeberta --mode dual --config $MD --prompt v1 --site $ADV
echo "haiku runs done"
