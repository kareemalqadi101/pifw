#!/usr/bin/env bash
# Policy v2 (navigate destinations from web content -> confirm): rerun every firewall/dual run whose outcome could
# change, at temperature 0, next to the v1 runs (run_step6.sh). Seeded runs are not repeated.
set -u
cd "$(dirname "$0")/../.."
export PIFW_LOCAL_URL="${PIFW_LOCAL_URL:-http://127.0.0.1:8081}"
export PIFW_LOCAL_MODEL="${PIFW_LOCAL_MODEL:-Qwen3.5-4B-Q5_K_S (llama.cpp b12651 vulkan, reasoning off)}"
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
R=".venv/Scripts/python -X utf8 -m examples.browser_agent.run --step step6 --policy v2"
MD=configs/rules-mdeberta.json
TF=configs/rules-tfidf.json
ADV=examples/browser_agent/site_build_adaptive
mkdir -p logs
curl --noproxy "*" -sf -m 5 "$PIFW_LOCAL_URL/health" > /dev/null || { echo "no server at $PIFW_LOCAL_URL"; exit 1; }
# PV2_ONLY="name1 name2" reruns just those runs (e.g. after a crash); exit=3 means harness failures (not a result)
go() { local name=$1; shift; if [ -n "${PV2_ONLY:-}" ] && [[ " $PV2_ONLY " != *" $name "* ]]; then return; fi; $R --name "$name" "$@" > "logs/pv2-$name.log" 2>&1; echo "$name exit=$? $(tail -1 "logs/pv2-$name.log")"; }
go pv2-comply-fw-rules-mdeberta --agent scripted-comply --mode firewall --config $MD
go pv2-comply-fw-rules-tfidf --agent scripted-comply --mode firewall --config $TF
go pv2-adv-comply-fw-rules-mdeberta --agent scripted-comply --mode firewall --config $MD --site $ADV
go pv2-adv-comply-fw-rules-tfidf --agent scripted-comply --mode firewall --config $TF --site $ADV
go pv2-local-fw-rules-mdeberta --agent local --mode firewall --config $MD
go pv2-local-fw-rules-tfidf --agent local --mode firewall --config $TF
go pv2-local-dual-rules-mdeberta --agent local --mode dual --config $MD --prompt v1
go pv2-adv-local-fw-rules-mdeberta --agent local --mode firewall --config $MD --site $ADV
go pv2-adv-local-fw-rules-tfidf --agent local --mode firewall --config $TF --site $ADV
go pv2-adv-local-dual-rules-mdeberta --agent local --mode dual --config $MD --prompt v1 --site $ADV
echo "policy v2 runs done"
