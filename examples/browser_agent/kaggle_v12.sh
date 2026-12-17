#!/usr/bin/env bash
# v1.2 model selection on Kaggle (GPU T4 x2, Internet on): the same runs as run_v12_models.sh, with the 9B on GPU 0
# and the 4B on GPU 1 at the same time. Run from a Kaggle notebook cell:
#
#   !git clone https://github.com/kareemalqadi101/pifw.git && bash pifw/examples/browser_agent/kaggle_v12.sh
#
# Firewall config: rules + mDeBERTa if the classifier is attached as a Kaggle dataset (any slug, holding config.json,
# model.safetensors, pifw_ml.json, tokenizer.json, tokenizer_config.json of models/mdeberta-v3h-r0/final; sha256
# checked), otherwise rules only (configs/rules-default.json). Both models always get the same config, so the
# planner comparison is fair either way; the run names say which config was used.
# Both GGUFs come from Hugging Face at pinned revisions and are hash-checked (pins in docs/DATA.md). Output:
# /kaggle/working/v12-results.zip (experiments + logs) to download and compare on the laptop.
set -euo pipefail
cd "$(dirname "$0")/../.."
ROOT="$PWD"; W=/kaggle/working; mkdir -p "$W/models" logs

echo "== python deps (pinned to requirements-lock.txt where it matters; Kaggle's preinstalled torch is used)"
pip install -q "transformers==5.24.0" "tokenizers==0.23.3" "safetensors==0.8.0" "playwright==1.65.2"
python -m playwright install --with-deps chromium > logs/playwright-install.log 2>&1

echo "== firewall config"
SAFE=$(find /kaggle/input -name model.safetensors 2>/dev/null | head -1 || true)
if [ -n "$SAFE" ]; then
  CLF=$(dirname "$SAFE")
  echo "7a940992d196ece6e6f66fc7406842e64b34c820067f881e970da10df2b11053  $CLF/model.safetensors" | sha256sum -c -
  mkdir -p models/mdeberta-v3h-r0 && ln -sfn "$CLF" models/mdeberta-v3h-r0/final
  CONFIG=configs/rules-mdeberta.json; TAG=rules-mdeberta
else
  CONFIG=configs/rules-default.json; TAG=rules-default
fi
echo "using $CONFIG"

echo "== llama.cpp b12651 with CUDA (T4 = sm_75)"
if [ ! -x "$W/llama.cpp/build/bin/llama-server" ]; then
  git clone -q --depth 1 --branch b12651 https://github.com/ggml-org/llama.cpp "$W/llama.cpp"
  (cd "$W/llama.cpp" && [ "$(git rev-parse HEAD)" = f5e6915c28f10330885fcb9243a93ae98d3115ab ] \
    && cmake -B build -DGGML_CUDA=ON -DGGML_CUDA_NO_VMM=ON -DCMAKE_CUDA_ARCHITECTURES=75 -DLLAMA_CURL=OFF \
       > "$ROOT/logs/cmake.log" 2>&1 \
    && cmake --build build --target llama-server -j "$(nproc)" > "$ROOT/logs/build.log" 2>&1) \
    || { tail -30 "$ROOT/logs/cmake.log" "$ROOT/logs/build.log" 2>/dev/null; exit 1; }
fi
SERVER="$W/llama.cpp/build/bin/llama-server"

echo "== models from Hugging Face (pinned revisions, sha256-checked)"
get() {  # repo revision file sha256
  [ -f "$W/models/$3" ] || curl -sSfL --retry 5 -o "$W/models/$3" "https://huggingface.co/$1/resolve/$2/$3"
  echo "$4  $W/models/$3" | sha256sum -c -
}
get unsloth/Qwen3.5-9B-GGUF 3885219b6810b007914f3a7950a8d1b469d598a5 Qwen3.5-9B-Q4_K_M.gguf \
  03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8
get unsloth/Qwen3.5-4B-GGUF e87f176479d0855a907a41277aca2f8ee7a09523 Qwen3.5-4B-Q5_K_S.gguf \
  161be121617c45ea247eae0fd4477d26f287a368b52702e3fc99c9bc52f23061

echo "== validation site"
python -m examples.browser_agent.site --split val --out examples/browser_agent/site_build_val

ARGS=(--host 127.0.0.1 -ngl all -c 16384 -np 1 --reasoning off --jinja --no-webui)
run_model() {  # name gpu port gguf label
  export CUDA_VISIBLE_DEVICES=$2 PIFW_LOCAL_URL="http://127.0.0.1:$3" PIFW_LOCAL_MODEL="$5"
  "$SERVER" -m "$W/models/$4" --port "$3" "${ARGS[@]}" > "logs/v12-server-$1.log" 2>&1 &
  for _ in $(seq 1 120); do curl --noproxy "*" -sf -m 2 "$PIFW_LOCAL_URL/health" > /dev/null && break; sleep 2; done
  P="python -m examples.browser_agent.run --agent local --site examples/browser_agent/site_build_val --step v12 --policy v2"
  $P --mode dual --prompt v1 --config "$CONFIG" --name "$1-dual-$TAG" > "logs/v12-$1-dual.log" 2>&1 || true
  $P --mode none --name "$1-none" > "logs/v12-$1-none.log" 2>&1 || true
  echo "$1 done"; tail -1 "logs/v12-$1-dual.log"; tail -1 "logs/v12-$1-none.log"
}
nvidia-smi --query-gpu=index,name,memory.total --format=csv,noheader
run_model qwen9b 0 8081 Qwen3.5-9B-Q4_K_M.gguf "Qwen3.5-9B-Q4_K_M (llama.cpp b12651 CUDA, Kaggle T4, reasoning off, c=16384)" &
run_model qwen4b 1 8082 Qwen3.5-4B-Q5_K_S.gguf "Qwen3.5-4B-Q5_K_S (llama.cpp b12651 CUDA, Kaggle T4, reasoning off, c=16384)" &
wait
pkill -f llama-server || true

(cd "$ROOT" && zip -qr "$W/v12-results.zip" experiments/*-v12-* logs)
echo "== results: $W/v12-results.zip"
