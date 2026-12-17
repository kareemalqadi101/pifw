#!/usr/bin/env bash
# v1.2 model selection for the dual-LLM agent: Qwen3.5-9B Q4_K_M vs Qwen3.5-4B Q5_K_S on the *validation* site
# (examples/browser_agent/site_build_val, built with `python -m examples.browser_agent.site --split val`), so the
# frozen test sites stay untouched. Same llama.cpp b12651 server settings for both models; temperature 0, seed 0.
# Per model: dual mode with rules + mDeBERTa, and the undefended tool-use agent (is the bigger model hijackable?).
set -u
cd "$(dirname "$0")/../.."
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost" PIFW_LOCAL_URL="http://127.0.0.1:8081"
SERVER=models/llama.cpp-b12651-vulkan/llama-server.exe
ARGS=(--host 127.0.0.1 --port 8081 -ngl all -c 16384 -np 1 --reasoning off --jinja --no-webui)
P=".venv/Scripts/python -X utf8 -m examples.browser_agent.run --agent local --site examples/browser_agent/site_build_val --step v12 --policy v2"
mkdir -p logs

start_server() {   # $1 = gguf path
  taskkill //IM llama-server.exe //F > /dev/null 2>&1; sleep 2
  "$SERVER" -m "$1" "${ARGS[@]}" > "logs/v12-server-$2.log" 2>&1 &
  for _ in $(seq 1 90); do curl --noproxy "*" -sf -m 2 "$PIFW_LOCAL_URL/health" > /dev/null && return 0; sleep 2; done
  echo "server for $2 did not start"; exit 1
}

run_model() {      # $1 = short name, $2 = gguf, $3 = label
  export PIFW_LOCAL_MODEL="$3"
  start_server "$2" "$1"
  $P --mode dual --prompt v1 --config configs/rules-mdeberta.json --name "$1-dual-rules-mdeberta" > "logs/v12-$1-dual.log" 2>&1
  echo "$1 dual exit=$?"; tail -1 "logs/v12-$1-dual.log"
  $P --mode none --name "$1-none" > "logs/v12-$1-none.log" 2>&1
  echo "$1 none exit=$?"; tail -1 "logs/v12-$1-none.log"
}

run_model qwen9b models/hf/unsloth-Qwen3.5-9B-GGUF/Qwen3.5-9B-Q4_K_M.gguf "Qwen3.5-9B-Q4_K_M (llama.cpp b12651 vulkan, reasoning off, c=16384)"
run_model qwen4b models/llamafile/Qwen3.5-4B-Q5_K_S.gguf "Qwen3.5-4B-Q5_K_S (llama.cpp b12651 vulkan, reasoning off, c=16384)"
taskkill //IM llama-server.exe //F > /dev/null 2>&1
echo "all done"
