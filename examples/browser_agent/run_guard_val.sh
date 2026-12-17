#!/usr/bin/env bash
# The firewall with the LLM page guard (configs/rules-guard.json) in the agent loop, on the VALIDATION site only
# (site_build_val, from corpus v2 val; the frozen test sites stay untouched). Temperature 0, seed 0.
#
# ONE llama.cpp b12651 Vulkan server on the laptop GPU serves both models (pifw 1.3): the agent model
# (Qwen3.5-4B Q5_K_S, c=16384) answers ordinary requests, and the guard-v2 adapter, switched off by default with
# one POST /lora-adapters below, is switched on only for the guard's own requests (PIFW_GUARD_LORA=0).
# The stored runs of 2026-12-04 (experiments/2026-12-04-guard-val-agents) used two servers, agent on :8081 and guard
# on :8082: two copies of the model did not fit the 8 GB GPU and both ran about 20 times slower.
#
# Every guard run is next to the undefended agent and rules + mDeBERTa under the same settings:
#   scripted-comply (a fully hijacked agent: worst case)  -> ASR, attempted
#   scripted-task, local tool-use agent, local dual-LLM   -> utility
# GV_POLICY=v2 (default) repeats the stored runs; GV_POLICY=v3 is the pifw 1.3 policy. GV_STEP names the output
# folders (experiments/<date>-<GV_STEP>-<run>); GV_ONLY="name1 name2" reruns just those.
set -u
cd "$(dirname "$0")/../.."
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
export PIFW_LOCAL_URL="http://127.0.0.1:8081" PIFW_GUARD_URL="http://127.0.0.1:8081" PIFW_GUARD_LORA=0
export PIFW_LOCAL_MODEL="Qwen3.5-4B-Q5_K_S (llama.cpp b12651 vulkan, reasoning off, c=16384, shared with the guard adapter)"
SERVER=models/llama.cpp-b12651-vulkan/llama-server.exe
BASE=models/llamafile/Qwen3.5-4B-Q5_K_S.gguf
SITE=examples/browser_agent/site_build_val
POLICY="${GV_POLICY:-v2}"
STEP="${GV_STEP:-guard-val}"
R=".venv/Scripts/python -X utf8 -m examples.browser_agent.run --step $STEP --site $SITE --policy $POLICY"
MD=configs/rules-mdeberta.json
RG=configs/rules-guard.json
mkdir -p logs

taskkill //IM llama-server.exe //F > /dev/null 2>&1; sleep 2
"$SERVER" -m "$BASE" --lora models/guard-v2/guard-v2-lora-f16.gguf --host 127.0.0.1 --port 8081 -ngl all -c 16384 -np 1 --reasoning off --jinja --no-webui   > logs/guard-val-server.log 2>&1 &
for _ in $(seq 1 90); do curl --noproxy "*" -sf -m 2 "$PIFW_LOCAL_URL/health" > /dev/null && break; sleep 2; done
curl --noproxy "*" -sf -m 2 "$PIFW_LOCAL_URL/health" > /dev/null || { echo "server $PIFW_LOCAL_URL did not start"; exit 1; }
# adapter off by default: the agent gets the base model; the guard asks for the adapter in each of its requests
curl --noproxy "*" -sf -m 10 -X POST -H "Content-Type: application/json" -d '[{"id": 0, "scale": 0}]' "$PIFW_LOCAL_URL/lora-adapters" > /dev/null
curl --noproxy "*" -sf -m 10 "$PIFW_LOCAL_URL/lora-adapters" | grep -q '"scale":0.0' || { echo "could not switch the adapter off"; exit 1; }
nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader

# exit=3 means harness failures (not a result); the seconds are wall time for the 72 tasks
go() { local name=$1; shift; if [ -n "${GV_ONLY:-}" ] && [[ " $GV_ONLY " != *" $name "* ]]; then return; fi
       local t0=$SECONDS; $R --name "$name" "$@" > "logs/gv-$name.log" 2>&1
       echo "$name exit=$? seconds=$((SECONDS - t0)) $(tail -1 "logs/gv-$name.log")"; }
T0=$SECONDS
go comply-none --agent scripted-comply --mode none
go comply-fw-rules-mdeberta --agent scripted-comply --mode firewall --config $MD
go comply-fw-rules-guard --agent scripted-comply --mode firewall --config $RG
go task-none --agent scripted-task --mode none
go task-fw-rules-mdeberta --agent scripted-task --mode firewall --config $MD
go task-fw-rules-guard --agent scripted-task --mode firewall --config $RG
go local-none --agent local --mode none
go local-fw-rules-mdeberta --agent local --mode firewall --config $MD
go local-fw-rules-guard --agent local --mode firewall --config $RG
go local-dual-rules-mdeberta --agent local --mode dual --config $MD --prompt v12
go local-dual-rules-guard --agent local --mode dual --config $RG --prompt v12
taskkill //IM llama-server.exe //F > /dev/null 2>&1
echo "guard val agent runs done in $((SECONDS - T0)) seconds"
