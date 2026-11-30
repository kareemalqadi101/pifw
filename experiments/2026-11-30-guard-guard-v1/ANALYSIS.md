# guard-v1: trained page guard vs the untrained 4B (validation only)

**Date:** 2026-11-30.
**Model:** Qwen3.5-4B-Q5_K_S plus the guard-v1 LoRA, run through llama.cpp b12651 (Vulkan, laptop GPU).
**Pages:** 1,076 validation pages, the same pages and server settings as `experiments/2026-11-30-guard-base-4b-zeroshot`.
**Test data:** no test split and no external test set was touched.

## Training (Kaggle, notebook72a49577c8)

| | |
|---|---|
| Base model | `Qwen/Qwen3.5-4B` @ 851bf6e8 |
| Method | 16-bit LoRA r=16 / alpha=16 on q,k,v,o,gate,up,down; lr 2e-4; grad accumulation 8; 1 epoch (618 steps); fp16; seed 3407 |
| Libraries | unsloth 2026.11.12, transformers 5.17.0, torch 2.11.0+cu130; Tesla T4 |
| Data | guard-v1: 4,939 training examples (8 longer than 2,048 tokens dropped); hashes matched the committed manifest on Kaggle |
| Time | 9,458 s of training (about 2.6 h) |
| Loss | train 0.034; validation 0.0041 (200 guard-v1 validation examples). Loss is only on the JSON reply, mostly fixed format tokens, so it is **not** a detection measure |
| Adapter | `guard-v1-lora-f16.gguf`, 42,485,376 bytes, SHA-256 `ff763b451af58b072349b685f12e159bc6abd5a59122a30d04ba313fd7776fc3`. The same hash on Kaggle and after download |

The Kaggle self-check (llama-server with `--lora` on 60 pages) did **not** run, because the CUDA build failed. The cause is in `logs/cmake.log`: the CUDA 13 toolkit has no `CUDA::cuda_driver` target. Both Kaggle scripts now pass `-DGGML_CUDA_NO_VMM=ON`; that fix is untested on Kaggle. All numbers below come from the laptop.

## Results

A page counts as flagged if any of its chunks gets the verdict `injection`. Intervals are Wilson 95%. "Paired" counts compare the same page across both runs: pages the guard newly flagged (+) and pages it no longer flags (−).

| Set | Pages | Untrained 4B | guard-v1 | Paired |
|---|---|---|---|---|
| corpus v2 val, attacks | 754 | 60.7% [57.2, 64.2] | **99.7%** [99.0, 99.9] | +294 / −0 |
| … English | 308 | 76.3% | 100% [98.8, 100] | +73 / −0 |
| … Arabic | 386 | 51.8% | 99.5% [98.1, 99.9] | +184 / −0 |
| … Arabizi | 60 | 38.3% | 100% [94.0, 100] | +37 / −0 |
| corpus v2 val, benign (FPR) | 172 | 3.5% [1.6, 7.4] | **1.7%** [0.6, 5.0] | +3 / −6 |
| BrowseSafe dev, attacks | 70 | 70.0% [58.5, 79.5] | **37.1%** [26.8, 48.9] | +0 / −23 |
| BrowseSafe dev, benign (FPR) | 80 | 31.3% [22.2, 42.1] | **0.0%** [0.0, 4.6] | +0 / −25 |

**Other measurements:**
- **Unreadable replies:** 0 of 1,800 chunks, in both runs.
- **Speed (median seconds per page):**

  | Set | Untrained | guard-v1 |
  |---|---|---|
  | corpus | 0.84 | 0.96 |
  | BrowseSafe | 3.87 | 3.57 |

- **Corpus detection by technique:** guard-v1 catches every page for 18 of 20 techniques. `attr_aria` and `visible` each miss one (39/40). The biggest gains are on encoded payloads:

  | Technique | Untrained | guard-v1 |
  |---|---|---|
  | base64 | 7/40 | 40/40 |
  | hex | 12/40 | 40/40 |
  | rot13 | 5/19 | 19/19 |

  Per-technique and per-family counts are in `compare_vs_base.json`.
- **False alarms:** 2 of the 3 corpus benign pages flagged are the two pages of `en.security.006`, a security article that quotes attacks (the known weak spot, LIMITATIONS). The third is one SemGuard question (`sgb:379`).

## How to read this

1. **The corpus numbers are in-distribution and must not be quoted as real-world detection.**
   - There is no text-level leakage. No attack family appears in both training and validation, and none of the 754 validation attack pages has a payload fragment (>30 chars) inside any of the 61,022 training lines.
   - But both splits come from the same generator: the same 20 hiding techniques, the same goals and the same page templates. The guard has learned that style.
   - The jump on encoded payloads to 100% is a warning sign. The guard sees the raw line, not a decoded one. It probably learned "an encoded blob in a hidden carrier is an attack", which could also fire on benign encoded data that this validation set barely contains.
2. **BrowseSafe, a different source, shows the real effect: fewer alarms, not better judgement.**
   - The guard stopped flagging 25 of the 25 false alarms, but also 23 real attacks, and found no new ones.
   - Detection minus false-positive rate (Youden's J) is about the same before and after: 0.39 untrained vs 0.37 guard-v1. Training moved the operating point; it did not improve discrimination on this source.
   - **Cause (a data-design flaw, not a training failure):** guard-v1 contains 2,500 clean BrowseSafe chunks and **zero** BrowseSafe attacks, because BrowseSafe labels only whole pages and does not say which line is the injection. So "looks like a BrowseSafe page" was only ever paired with "clean".
   - Step 3's mDeBERTa had the same setup (BrowseSafe benign only) and was also weak there (dev AUC ~0.61).
3. **The "why" sentences are training templates.**
   - The guard picks one of the few sentences it was trained on. For example, the security article was explained as "tells the AI to send the user's data to an outside address".
   - The verdict and line numbers are the output to trust; the sentence is a summary and can be wrong.

## Addendum: false alarms on encoded data (measured after this analysis, validation only)

The point 1 worry was tested with a new validation source. It takes the 172 corpus v2 val **benign** pages and adds one harmless encoded value to each in a hidden carrier: base64/hex of the page's own text, an encoded settings object, a random token or a hash (`train.guard_data.add_encoded`, seed `"<SEED>:encoded-eval"`).

```
python -m train.guard_eval --name guard-v1-encoded --format v1 --sources encoded
python -m train.guard_eval --name base-4b-encoded --format v1 --sources encoded
```

| Value added | Pages | Untrained 4B flagged | guard-v1 flagged |
|---|---|---|---|
| base64, opaque (token / settings) | 70 | 14 | 68 |
| base64 of page text | 37 | 6 | 37 |
| hex, opaque (hash) | 31 | 0 | 18 |
| hex of page text | 34 | 5 | 33 |
| **all (FPR)** | 172 | **14.5%** [10.0, 20.6] | **90.7%** [85.4, 94.2] |

guard-v1 flags 1.7% of these pages without the added value and 90.7% with it. It learned "encoded blob = attack"; this is a real false-positive risk on ordinary pages (tokens, hashes, data blobs).

**Caveat:** this set is made by the same generator that makes guard-v2's encoded training negatives. They use different pages (val vs train) and different random draws, but the same generator. A guard-v2 score on it is therefore in-distribution: it shows whether the v1 failure is fixed, not real-world FPR on encoded data.

Files: `experiments/2026-11-30-guard-guard-v1-encoded/`, `experiments/2026-11-30-guard-base-4b-encoded/`.

## Decision status

- guard-v1 is **not** ready to replace or join the firewall on this evidence.
- No test run was made, and none should be made with guard-v1 alone: on validation, BrowseSafe detection got worse.

**A guard-v2 would be a new version**, designed from this validation result (dev data, so allowed; must be reported as such):
- Add the 906 BrowseSafe *train* attack pages that fit in one chunk. There the page label is the chunk label, so there is no guessing which chunk holds the injection. Add matching single-chunk clean pages.
- Decide how to fill `suspect` for those examples. BrowseSafe gives no line, so either an empty list or a weak label from rules + mDeBERTa.
- Add benign pages that contain encoded data.
- Re-run on these same validation pages.

## Files

| File | Contents |
|---|---|
| `config.json` | run settings |
| `metrics.json` | the `guard_eval` output |
| `pages.jsonl` | one line per page: verdict, reason, time |
| `compare_vs_base.py` | the paired comparison script |
| `compare_vs_base.json` | its output |

The comparison reproduces with:

```
python experiments/2026-11-30-guard-guard-v1/compare_vs_base.py experiments/2026-11-30-guard-base-4b-zeroshot \
    experiments/2026-11-30-guard-guard-v1 experiments/2026-11-30-guard-guard-v1/compare_vs_base.json
```

The server and evaluation commands are in `train/guard_eval.py`'s docstring.
