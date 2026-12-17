#!/usr/bin/env bash
# Finish guard-v2's single test run on Kaggle (GPU T4 x2, Internet on), from the end of BrowseSafe test backward,
# while the laptop goes on from the front (train/guard_handoff.py has the merge rule). One notebook cell:
#
#   !git clone https://github.com/kareemalqadi101/pifw.git && bash pifw/train/kaggle_guard_test.sh
#
# The notebook needs the guard-v2 adapter as input: the output of the training run (version 3), which holds
# guard-v2/guard-v2-lora-f16.gguf (or guard-v2-results.zip). Its SHA-256 is checked. One CUDA llama-server per GPU,
# one shard per server. Writes /kaggle/working/guard-v2-test/ and guard-v2-test-results.zip.
set -euo pipefail
cd "$(dirname "$0")/.."
ROOT="$PWD"; W=/kaggle/working; T=/tmp/pifw-big; OUT="$W/guard-v2-test"
RUN=experiments/2026-12-02-guard-guard-v2-TEST
ADAPTER_SHA=31214dc1c9ce5d793fef7e2ba9ad3504017ba95ea91ebee287ffea0f48900a15
mkdir -p "$T" "$OUT" logs data/raw/browsesafe-bench
HF=https://huggingface.co
fetch() {  # url out sha256
  [ -f "$2" ] || curl -sSfL --retry 5 -o "$2" "$1"
  echo "$3  $2" | sha256sum -c -
}

echo "== inputs"
pip install -q pyarrow > /dev/null 2>&1
fetch "$HF/datasets/perplexity-ai/browsesafe-bench/resolve/b506fb5bc7fd4472c8738055a67a0ef6406afdc9/test.parquet" \
  data/raw/browsesafe-bench/test.parquet 00cbad96b60fee46e016d79af6981fb221384c61f12cf28b4f04b5a6420573d0
fetch "$HF/unsloth/Qwen3.5-4B-GGUF/resolve/e87f176479d0855a907a41277aca2f8ee7a09523/Qwen3.5-4B-Q5_K_S.gguf" \
  "$T/Qwen3.5-4B-Q5_K_S.gguf" 161be121617c45ea247eae0fd4477d26f287a368b52702e3fc99c9bc52f23061
A=$(find /kaggle/input -name guard-v2-lora-f16.gguf 2>/dev/null | head -1 || true)
if [ -z "$A" ]; then
  Z=$(find /kaggle/input -name guard-v2-results.zip 2>/dev/null | head -1 || true)
  [ -n "$Z" ] || { echo "no guard-v2 adapter under /kaggle/input: add the training notebook's output as input"; exit 66; }
  unzip -q -o "$Z" -d "$T/adapter"
  A=$(find "$T/adapter" -name guard-v2-lora-f16.gguf | head -1)
fi
echo "$ADAPTER_SHA  $A" | sha256sum -c -

echo "== llama-server (llama.cpp b12651, CUDA)"
[ -d "$T/llama.cpp" ] || git clone -q --depth 1 --branch b12651 https://github.com/ggml-org/llama.cpp "$T/llama.cpp"
(cd "$T/llama.cpp" && [ "$(git rev-parse HEAD)" = f5e6915c28f10330885fcb9243a93ae98d3115ab ])
# GGML_CUDA_NO_VMM: Kaggle's CUDA 13 toolkit has no CUDA::cuda_driver target, which only the optional VMM pool needs
(cd "$T/llama.cpp" && cmake -B build -DGGML_CUDA=ON -DGGML_CUDA_NO_VMM=ON -DCMAKE_CUDA_ARCHITECTURES=75 \
  -DLLAMA_CURL=OFF > "$ROOT/logs/cmake.log" 2>&1 \
  && cmake --build build --target llama-server -j "$(nproc)" > "$ROOT/logs/build.log" 2>&1) \
  || { tail -30 logs/cmake.log logs/build.log; exit 1; }
N=$(nvidia-smi -L | wc -l)
echo "GPUs: $N"
for g in $(seq 0 $((N - 1))); do
  CUDA_VISIBLE_DEVICES=$g "$T/llama.cpp/build/bin/llama-server" -m "$T/Qwen3.5-4B-Q5_K_S.gguf" --lora "$A" \
    --host 127.0.0.1 --port $((8081 + g)) -ngl all -c 8192 -np 1 --reasoning off --jinja --no-webui \
    > "logs/server-$g.log" 2>&1 &
done
for g in $(seq 0 $((N - 1))); do
  for _ in $(seq 1 120); do curl --noproxy "*" -sf -m 2 "http://127.0.0.1:$((8081 + g))/health" > /dev/null && break; sleep 2; done
  curl --noproxy "*" -sf -m 2 "http://127.0.0.1:$((8081 + g))/health" > /dev/null || { tail -20 "logs/server-$g.log"; exit 1; }
done

echo "== guard-v2 on the BrowseSafe test pages the laptop had not reached ($N shards, from the end backward)"
python -c "import json; h = json.load(open('$RUN/handoff.json')); print('handoff', h['created'], 'todo', len(h['todo']), 'agreement', len(h['agreement']))"
pids=()
for g in $(seq 0 $((N - 1))); do
  python -m train.guard_handoff run --run "$RUN" --out "$OUT/shard-$g" --url "http://127.0.0.1:$((8081 + g))" \
    --shard "$g/$N" --model "Qwen3.5-4B-Q5_K_S + guard-v2 LoRA f16 sha256 31214dc1 (llama.cpp b12651 CUDA, Kaggle T4 #$g, reasoning off)" \
    > "$OUT/shard-$g.log" 2>&1 &
  pids+=($!)
done
while kill -0 "${pids[@]}" 2> /dev/null; do
  sleep 300
  echo "$(date -u +%H:%M) $(cat "$OUT"/shard-*/pages.jsonl 2> /dev/null | wc -l) pages, $(cat "$OUT"/shard-*/agreement.jsonl 2> /dev/null | wc -l) agreement, $(cat "$OUT"/shard-*/mismatch.jsonl 2> /dev/null | wc -l) mismatched"
done
status=0
for p in "${pids[@]}"; do wait "$p" || status=1; done
tail -n 3 "$OUT"/shard-*.log   # "tail -3" with several files is an error in GNU tail (it stopped the 2026-12-02 run here)
pkill -f llama-server || true
cp logs/server-*.log "$OUT/"
(cd "$W" && rm -f guard-v2-test-results.zip && zip -qr guard-v2-test-results.zip guard-v2-test)
echo "== done (status $status): $W/guard-v2-test-results.zip"
exit "$status"
