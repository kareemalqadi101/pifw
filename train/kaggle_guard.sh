#!/usr/bin/env bash
# v1.2 page guard on Kaggle (GPU T4, Internet on). One notebook cell (GUARD_VERSION=v1 retrains guard-v1):
#
#   !git clone https://github.com/kareemalqadi101/pifw.git && bash pifw/train/kaggle_guard.sh
#
# 1. rebuilds corpus v1/v2 and the guard data from the repo + two pinned public datasets, and stops unless every file
#    matches its committed hash (train/configs/guard-<version>-manifest.json);
# 2. trains a 16-bit LoRA on Qwen/Qwen3.5-4B (train/guard_lora.py); GUARD_MAX_STEPS=20 makes it a smoke run;
# 3. converts the adapter to GGUF with llama.cpp b12651, then (optional, never fatal) checks it on 60 validation pages
#    with a CUDA llama-server;
# 4. writes /kaggle/working/guard-<version>-results.zip: the adapter GGUF (the file the laptop needs), train_log.json
#    and the check's metrics if it ran. Large downloads go to /tmp so they are not saved as notebook output.
set -euo pipefail
cd "$(dirname "$0")/.."
V="${GUARD_VERSION:-v2}"
case "$V" in v1|v2) ;; *) echo "GUARD_VERSION must be v1 or v2"; exit 64 ;; esac
G="guard-$V"
ROOT="$PWD"; W=/kaggle/working; T=/tmp/pifw-big; OUT="$W/$G"
mkdir -p "$T" "$OUT" logs data/raw/semguard data/raw/browsesafe-bench
HF=https://huggingface.co
echo "== $G"

echo "== packages (versions go into train_log.json)"
pip install -q --upgrade --no-cache-dir unsloth unsloth_zoo > logs/pip-unsloth.log 2>&1
pip install -q pyarrow > /dev/null 2>&1
python -c "import torch, transformers; print('torch', torch.__version__, 'transformers', transformers.__version__, 'cuda', torch.cuda.is_available())"

echo "== pinned inputs"
fetch() {  # url out sha256
  [ -f "$2" ] || curl -sSfL --retry 5 -o "$2" "$1"
  echo "$3  $2" | sha256sum -c -
}
fetch "$HF/datasets/AG-31625874/SemGuard-Dataset/resolve/be2617c80aac84dbaf728bc9bbb3c6adcd55c89f/semguard_arabic_security_v2_accepted.csv" \
  data/raw/semguard/semguard_arabic_security_v2_accepted.csv 63a369dbe96364d3dad2b818b5a94c00289485f1d4f28c681a2f78f21bf26193
fetch "$HF/datasets/perplexity-ai/browsesafe-bench/resolve/b506fb5bc7fd4472c8738055a67a0ef6406afdc9/train.parquet" \
  data/raw/browsesafe-bench/train.parquet 430881fa53da3898956048676f58db894fc760cfa348ab264ee8a07c44a3d9fb

echo "== corpus v1 + v2 (bit-for-bit) and guard data"
python -m eval.corpus > logs/corpus-v1.log && python -m eval.corpus --check
python -m eval.semguard > logs/corpus-v2.log && python -m eval.semguard --check
python -m train.guard_data --version "$V" > logs/guard-data.log
python - "$G" <<'EOF'
import json, sys
from eval.hashing import text_sha256
g = sys.argv[1]
ref = json.load(open(f"train/configs/{g}-manifest.json"))["files"]
bad = [f for f, v in ref.items() if text_sha256(f"data/processed/{g}/{f}") != v["sha256"]]
sys.exit(f"guard data differs from the committed manifest: {bad}" if bad else print(f"{g} data matches the manifest"))
EOF

echo "== base model (Qwen/Qwen3.5-4B @ 851bf6e8)"
python -c "from huggingface_hub import snapshot_download as s; s('Qwen/Qwen3.5-4B', revision='851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a', local_dir='$T/base')" > logs/base-download.log 2>&1

echo "== training (GUARD_MAX_STEPS=${GUARD_MAX_STEPS:--1})"
python -m train.guard_lora --data "data/processed/$G" --out "$OUT" --base-dir "$T/base" \
  --max-steps "${GUARD_MAX_STEPS:--1}" 2>&1 | tee logs/guard-train.log | grep -E "loss|examples|Error|error" || true
[ -f "$OUT/adapter/adapter_config.json" ] || { echo "training failed: see logs/guard-train.log"; tail -40 logs/guard-train.log; exit 1; }

echo "== adapter -> GGUF (llama.cpp b12651)"
[ -d "$T/llama.cpp" ] || git clone -q --depth 1 --branch b12651 https://github.com/ggml-org/llama.cpp "$T/llama.cpp"
(cd "$T/llama.cpp" && [ "$(git rev-parse HEAD)" = f5e6915c28f10330885fcb9243a93ae98d3115ab ])
pip install -q -e "$T/llama.cpp/gguf-py" > /dev/null 2>&1
python "$T/llama.cpp/convert_lora_to_gguf.py" "$OUT/adapter" --base "$T/base" --outtype f16 \
  --outfile "$OUT/$G-lora-f16.gguf" > logs/convert-lora.log 2>&1 || { tail -30 logs/convert-lora.log; exit 1; }
sha256sum "$OUT/$G-lora-f16.gguf" | tee "$OUT/$G-lora-f16.gguf.sha256"

# optional: errexit does not apply inside a function called with ||, so every step returns its own failure
check() {
  if [ ! -x "$T/llama.cpp/build/bin/llama-server" ]; then
    # GGML_CUDA_NO_VMM: Kaggle's CUDA 13 toolkit has no CUDA::cuda_driver target, which only the optional VMM pool needs
    (cd "$T/llama.cpp" && cmake -B build -DGGML_CUDA=ON -DGGML_CUDA_NO_VMM=ON -DCMAKE_CUDA_ARCHITECTURES=75 \
      -DLLAMA_CURL=OFF > "$ROOT/logs/cmake.log" 2>&1 \
      && cmake --build build --target llama-server -j "$(nproc)" > "$ROOT/logs/build.log" 2>&1) \
      || { tail -30 "$ROOT/logs/cmake.log" "$ROOT/logs/build.log" 2>/dev/null; return 1; }
  fi
  fetch "$HF/unsloth/Qwen3.5-4B-GGUF/resolve/e87f176479d0855a907a41277aca2f8ee7a09523/Qwen3.5-4B-Q5_K_S.gguf" \
    "$T/Qwen3.5-4B-Q5_K_S.gguf" 161be121617c45ea247eae0fd4477d26f287a368b52702e3fc99c9bc52f23061 || return 1
  "$T/llama.cpp/build/bin/llama-server" -m "$T/Qwen3.5-4B-Q5_K_S.gguf" --lora "$OUT/$G-lora-f16.gguf" \
    --host 127.0.0.1 --port 8081 -ngl all -c 8192 -np 1 --reasoning off --jinja --no-webui > logs/guard-server.log 2>&1 &
  for _ in $(seq 1 120); do curl --noproxy "*" -sf -m 2 http://127.0.0.1:8081/health > /dev/null && break; sleep 2; done
  curl --noproxy "*" -sf -m 2 http://127.0.0.1:8081/health > /dev/null || { tail -20 logs/guard-server.log; return 1; }
  PIFW_LOCAL_MODEL="Qwen3.5-4B-Q5_K_S + $G LoRA (llama.cpp b12651 CUDA, Kaggle T4)" \
    python -m train.guard_eval --name kaggle-check --format "$V" --limit 60 > "$OUT/kaggle-check.json" || return 1
  cat "$OUT/kaggle-check.json"
  cp experiments/*-guard-kaggle-check/metrics.json "$OUT/kaggle-check-metrics.json"
}
echo "== check: llama-server (CUDA) + base GGUF + adapter on 60 validation pages"
check || echo "== check FAILED (not fatal: the adapter above is saved; evaluate it on the laptop)"
pkill -f llama-server || true

(cd "$W" && rm -f "$G-results.zip" && zip -qr "$G-results.zip" "$G/$G-lora-f16.gguf" "$G/$G-lora-f16.gguf.sha256" \
  "$G/train_log.json" $(ls "$G"/kaggle-check*.json 2>/dev/null))
cp -r logs "$OUT/logs"
echo "== done: $W/$G-results.zip"
