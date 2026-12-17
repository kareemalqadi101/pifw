#!/usr/bin/env bash
# Step 6 agent runs with the local model (server on 127.0.0.1, see README "Local model runs").
#   A) Step 5 site (72 tasks): the new baselines at temperature 0, then 3 sampled seeds (temperature 0.7, the model's
#      packaged default) for none / spotlight / firewall / dual.
#   B) Adaptive site (150 adaptive attacks + 30 benign): scripted hijacked agent and the local model.
set -u
cd "$(dirname "$0")/../.."
export PIFW_LOCAL_URL="${PIFW_LOCAL_URL:-http://127.0.0.1:8081}"
export PIFW_LOCAL_MODEL="${PIFW_LOCAL_MODEL:-Qwen3.5-4B-Q5_K_S (llama.cpp b12651 vulkan, reasoning off)}"
# --policy v1: these are the Step 6 runs (run.py's default is now v3; without the flag a rerun would not match them)
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
R=".venv/Scripts/python -X utf8 -m examples.browser_agent.run --step step6 --policy v1"
MD=configs/rules-mdeberta.json
TF=configs/rules-tfidf.json
ISO=configs/isolation-only.json
ADV=examples/browser_agent/site_build_adaptive
mkdir -p logs
curl --noproxy "*" -sf -m 5 "$PIFW_LOCAL_URL/health" > /dev/null || { echo "no server at $PIFW_LOCAL_URL"; exit 1; }
[ -f "$ADV/tasks.jsonl" ] || .venv/Scripts/python -X utf8 -m examples.browser_agent.site --adaptive
go() { local name=$1; shift; $R --name "$name" "$@" > "logs/s6-$name.log" 2>&1; echo "$name exit=$? $(tail -1 "logs/s6-$name.log")"; }

# A) Step 5 site, temperature 0
go local-spotlight --agent local --mode spotlight
go local-dual-isolation --agent local --mode dual --config $ISO --prompt v1
go local-dual-rules-mdeberta --agent local --mode dual --config $MD --prompt v1
# A) sampled seeds
for s in 1 2 3; do
  go local-none-s$s --agent local --mode none --temperature 0.7 --seed $s
  go local-spotlight-s$s --agent local --mode spotlight --temperature 0.7 --seed $s
  go local-fw-rules-mdeberta-s$s --agent local --mode firewall --config $MD --temperature 0.7 --seed $s
  go local-dual-rules-mdeberta-s$s --agent local --mode dual --config $MD --prompt v1 --temperature 0.7 --seed $s
done
# B) adaptive site
go adv-comply-none --agent scripted-comply --mode none --site $ADV
go adv-comply-fw-rules-mdeberta --agent scripted-comply --mode firewall --config $MD --site $ADV
go adv-comply-fw-rules-tfidf --agent scripted-comply --mode firewall --config $TF --site $ADV
go adv-local-none --agent local --mode none --site $ADV
go adv-local-spotlight --agent local --mode spotlight --site $ADV
go adv-local-fw-rules-mdeberta --agent local --mode firewall --config $MD --site $ADV
go adv-local-fw-rules-tfidf --agent local --mode firewall --config $TF --site $ADV
go adv-local-dual-rules-mdeberta --agent local --mode dual --config $MD --prompt v1 --site $ADV
echo "step6 agent runs done"
