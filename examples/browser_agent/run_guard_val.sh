#!/usr/bin/env bash
# v1.2: the firewall with the LLM page guard (configs/rules-guard.json) in the agent loop, on the VALIDATION site only
# (site_build_val, from corpus v2 val; the frozen test sites stay untouched). Policy v2, temperature 0, seed 0.
#
# Two llama.cpp b12651 Vulkan servers on the laptop GPU: the agent model (Qwen3.5-4B Q5_K_S, c=16384 as in the v1.2
# model selection) on :8081 and the guard (same base + guard-v2 LoRA) on :8082 (PIFW_GUARD_URL).
# Every guard run is next to the undefended agent and rules + mDeBERTa under the same settings:
#   scripted-comply (a fully hijacked agent: worst case)  -> ASR, attempted
#   scripted-task, local tool-use agent, local dual-LLM   -> utility
set -u
cd "$(dirname "$0")/../.."
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
export PIFW_LOCAL_URL="http://127.0.0.1:8081" PIFW_GUARD_URL="http://127.0.0.1:8082"
export PIFW_LOCAL_MODEL="Qwen3.5-4B-Q5_K_S (llama.cpp b12651 vulkan, reasoning off, c=16384)"
SERVER=models/llama.cpp-b12651-vulkan/llama-server.exe
BASE=models/llamafile/Qwen3.5-4B-Q5_K_S.gguf
SITE=examples/browser_agent/site_build_val
R=".venv/Scripts/python -X utf8 -m examples.browser_agent.run --step guard-val --site $SITE --policy v2"
MD=configs/rules-mdeberta.json
RG=configs/rules-guard.json
mkdir -p logs

taskkill //IM llama-server.exe //F > /dev/null 2>&1; sleep 2
"$SERVER" -m "$BASE" --host 127.0.0.1 --port 8081 -ngl all -c 16384 -np 1 --reasoning off --jinja --no-webui \
  > logs/guard-val-agent-server.log 2>&1 &
"$SERVER" -m "$BASE" --lora models/guard-v2/guard-v2-lora-f16.gguf --host 127.0.0.1 --port 8082 -ngl all -c 8192 -np 1 \
  --reasoning off --jinja --no-webui > logs/guard-val-guard-server.log 2>&1 &
for u in "$PIFW_LOCAL_URL" "$PIFW_GUARD_URL"; do
  for _ in $(seq 1 90); do curl -sf -m 2 "$u/health" > /dev/null && break; sleep 2; done
  curl -sf -m 2 "$u/health" > /dev/null || { echo "server $u did not start"; exit 1; }
done
nvidia-smi --query-gpu=memory.used,memory.total --format=csv,noheader

# GV_ONLY="name1 name2" reruns just those; exit=3 means harness failures (not a result)
go() { local name=$1; shift; if [ -n "${GV_ONLY:-}" ] && [[ " $GV_ONLY " != *" $name "* ]]; then return; fi
       $R --name "$name" "$@" > "logs/gv-$name.log" 2>&1; echo "$name exit=$? $(tail -1 "logs/gv-$name.log")"; }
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
echo "guard val agent runs done"
