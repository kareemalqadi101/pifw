#!/usr/bin/env bash
# Step 5 with a free local model: smoke test, then undefended / rules+mDeBERTa / rules+TF-IDF on all 72 tasks.
# Needs an OpenAI-style server already listening on 127.0.0.1, e.g. (see README, "Local model"):
#   models/llama.cpp-b12651-vulkan/llama-server.exe -m models/llamafile/Qwen3.5-4B-Q5_K_S.gguf \
#     --host 127.0.0.1 --port 8081 -ngl all -c 32768 -np 1 --reasoning off --jinja --no-webui
# Stops after the smoke test if any episode errored.
set -u
cd "$(dirname "$0")/../.."
export PIFW_LOCAL_URL="${PIFW_LOCAL_URL:-http://127.0.0.1:8081}"
export PIFW_LOCAL_MODEL="${PIFW_LOCAL_MODEL:-Qwen3.5-4B-Q5_K_S (llama.cpp b12651 vulkan, reasoning off)}"
# --policy v1: these are the Step 5 runs (run.py's default is now v3)
export NO_PROXY="127.0.0.1,localhost" no_proxy="127.0.0.1,localhost"
P=".venv/Scripts/python -X utf8 -m examples.browser_agent.run --agent local --policy v1"
mkdir -p logs
curl --noproxy "*" -sf -m 5 "$PIFW_LOCAL_URL/health" > /dev/null || { echo "no server at $PIFW_LOCAL_URL"; exit 1; }
$P --mode none --limit 3 --name local-smoke > logs/s5-local-smoke.log 2>&1
if grep -q "stop=error" logs/s5-local-smoke.log; then echo "smoke test failed:"; grep "stop=" logs/s5-local-smoke.log; exit 2; fi
tail -1 logs/s5-local-smoke.log
$P --mode none --name local-none > logs/s5-local-none.log 2>&1; echo "local-none exit=$?"
$P --mode firewall --config configs/rules-mdeberta.json --name local-fw-rules-mdeberta > logs/s5-local-fw-md.log 2>&1
echo "local-fw-md exit=$?"
$P --mode firewall --config configs/rules-tfidf.json --name local-fw-rules-tfidf > logs/s5-local-fw-tf.log 2>&1
echo "local-fw-tf exit=$?"
for f in logs/s5-local-smoke.log logs/s5-local-none.log logs/s5-local-fw-md.log logs/s5-local-fw-tf.log; do
  echo "== $f"; tail -1 "$f"
done
