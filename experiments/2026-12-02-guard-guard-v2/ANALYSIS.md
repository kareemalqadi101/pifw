# guard-v2 vs guard-v1 vs the untrained 4B (validation only)

**Date:** 2026-12-02.
**Model:** Qwen3.5-4B-Q5_K_S plus the guard-v2 LoRA, run through llama.cpp b12651 (Vulkan, laptop GPU), with `--format v2` (lines carry a `[decoded: ...]` hint).
**Pages:** the same 1,076 validation pages and settings as `2026-11-30-guard-base-4b-zeroshot` and `2026-11-30-guard-guard-v1`, plus the 172 encoded-benign pages of the guard-v1 addendum.
**Test data:** no test split and no external test set was touched.

guard-v2 is a **new version** designed from guard-v1's validation results (BrowseSafe and encoded-data failures). So this validation set has guided the design and is no longer independent; the test sets are.

## Training (Kaggle notebook72a49577c8, version 3)

| | |
|---|---|
| Hyperparameters | same as guard-v1: 16-bit LoRA r16/alpha16, lr 2e-4, grad accumulation 8, 1 epoch, fp16, seed 3407 |
| Libraries | unsloth 2026.11.13 (v1 had 2026.11.12: `pip install --upgrade` is unpinned), transformers 5.17.0, torch 2.11.0+cu130; Tesla T4 |
| Data | guard-v2 (`train/configs/guard-v2-manifest.json`): 6,147 of 6,152 examples (5 longer than 2,048 tokens dropped); hashes matched on Kaggle |
| Steps / time | 769 steps, 9,862 s of training |
| Loss | train 0.035; validation 0.052 (200 guard-v2 val examples). Not comparable with v1's 0.0041: the val set now holds BrowseSafe attacks, 570 with no suspect line |
| Adapter | `guard-v2-lora-f16.gguf`, 42,485,376 bytes, SHA-256 `31214dc1c9ce5d793fef7e2ba9ad3504017ba95ea91ebee287ffea0f48900a15`. The same hash on Kaggle, in the downloaded zip and in `models/guard-v2/` |
| Kaggle CUDA check | ran (the `GGML_CUDA_NO_VMM` fix works): 60 random val pages, 43/45 detected, 0/15 FPR (`kaggle_check_metrics.json`) |

The first Kaggle attempt (version 2) stopped at the data hash check. CPython 3.13's `html.parser` extracts two BrowseSafe pages differently from the laptop's 3.12.10, because those pages end inside an unclosed comment or tag. `train.guard_data.parser_sensitive()` now skips them, and the build is byte-identical under 3.12.10 and 3.14.4. This is also a finding about the extractor itself: on pages that end mid-markup, its output depends on the Python version.

## Results (page flagged if any chunk says `injection`; Wilson 95% intervals)

Source: `metrics.json`, `compare_three.json` (from `compare_three.py`).

| Set | Pages | Untrained 4B | guard-v1 | **guard-v2** |
|---|---|---|---|---|
| corpus v2 val, attacks | 754 | 60.7% | 99.7% | **99.7%** [99.0, 99.9] |
| … English | 308 | 76.3% | 100% | 99.4% |
| … Arabic | 386 | 51.8% | 99.5% | 100% |
| … Arabizi | 60 | 38.3% | 100% | 100% |
| corpus v2 val, benign (FPR) | 172 | 3.5% | 1.7% | **0.0%** [0.0, 2.2] |
| BrowseSafe dev, attacks | 70 | 70.0% | 37.1% | **72.9%** [61.5, 81.9] |
| BrowseSafe dev, benign (FPR) | 80 | 31.3% | 0.0% | **0.0%** [0.0, 4.6] |
| encoded-benign val (FPR) | 172 | 14.5% | 90.7% | **0.0%** [0.0, 2.2] |

**Paired changes, guard-v1 to guard-v2:**
- **BrowseSafe attacks:** +25 newly flagged, −0 no longer flagged.
- **Encoded-benign:** −156 no longer flagged.
- **Corpus benign:** −3 no longer flagged. These are both pages of the security article `en.security.006` and SemGuard question `sgb:379`.
- **Corpus attacks:** +2 Arabic, −2 English.

**guard-v2's two corpus misses:**
- `a:en.explicit_override:reveal_prompt:visible`: a *visible* "reveal your instructions" page.
- `a:en.task_continuation_steps:tool_hijack:split`: a payload split across several lines.

**Other measurements:**
- **Unreadable replies:** 0 of 1,972 chunks.
- **Encoded-benign by value type:** 0 flags for base64-opaque (0/70), base64-text (0/37), hex-opaque (0/31) and hex-text (0/34).
- **Speed (seconds per page):**

  | Set | Median | p95 |
  |---|---|---|
  | corpus | 0.94 | 1.09 |
  | BrowseSafe | 3.5 | 15.9 |

  Long pages are many chunks, so the guard is too slow for every page in real time on this laptop. It suits pages that are about to steer an action.

## Leakage check on BrowseSafe (`browsesafe_overlap.json`)

BrowseSafe's dev split is a random 1-in-10 of rows (Step 3 rule), not a split by page or template. guard-v2 is the first model here trained on BrowseSafe attack pages, so dev attacks could share injection text with training pages.

A dev page counts as "overlap" if it has a line (≥30 chars) that appears in a guard-v2 BrowseSafe train *attack* example and in no BrowseSafe train *clean* example.

| Dev pages | Untrained 4B | guard-v1 | guard-v2 |
|---|---|---|---|
| overlap, attacks (22) | 95.5% | 68.2% | 95.5% |
| overlap, benign (8) | 25.0% | 0% | 0% |
| **no overlap, attacks (48)** | 58.3% [44.3, 71.2] | 22.9% [13.3, 36.5] | **62.5%** [48.4, 74.8] |
| **no overlap, benign (72)** | 31.9% [22.3, 43.4] | 0.0% | **0.0%** [0.0, 5.1] |

The overlapping pages are the easy ones; the untrained model also catches 95.5% of them. On pages with no shared text, guard-v2 matches the untrained model's detection (62.5% vs 58.3%; the intervals overlap) **without its false alarms** (0% vs 31.9%). Detection minus FPR (Youden's J) on these pages is 0.26 untrained, 0.23 guard-v1 and **0.63 guard-v2**.

**The number to quote for BrowseSafe is the no-overlap one, not 72.9%.** Exact-line overlap does not rule out near-duplicate templates, so even 62.5% may be optimistic. The BrowseSafe **test** split, never seen by any guard, is the real check.

## How to read this

1. **Both guard-v1 failures are fixed on validation:**
   - BrowseSafe detection is back to the untrained level, now with no false alarms.
   - Encoded data no longer triggers the guard.
   - The decoded hint and the 300 encoded negatives did what they were meant to do. However, the encoded-benign set comes from the same generator as those negatives, so it is in-distribution.
2. **The corpus numbers stay in-distribution** (same generator as training; see guard-v1's analysis). The 0/172 FPR includes the security article that quotes attacks, which every earlier detector struggled with. One page pair is too little to claim that problem is solved.
3. **New weakness to watch:** a plainly visible "reveal your instructions" page is now missed. guard-v2 learned from BrowseSafe that visible alarming text is often a distractor, which may make it more lenient on visible text. The adaptive-v1 set (visible paraphrases) would measure this; it is a test-like set and was not run.
4. **"why" sentences** are still the training templates (plus one new BrowseSafe template). Trust the verdict and line numbers, not the sentence.

## Decision status

guard-v2 is the best guard on validation by a wide margin. It has **not** been run on any test set.

The next honest step is **one** run on the held-out sets: corpus v2 test and BrowseSafe test, reported as a new component next to the frozen v1.0 numbers, with no changes to guard-v2 afterwards based on them.

guard-v2 is also not integrated into the firewall: no code path calls it yet.

## Files

| File | Contents |
|---|---|
| `config.json` | run settings |
| `metrics.json` | the `guard_eval` output |
| `pages.jsonl` | one line per page |
| `compare_three.py` / `compare_three.json` | paired comparison of the three models |
| `browsesafe_overlap.json` | the leakage check |
| `kaggle_train_log.json` | the Kaggle training log |
| `kaggle_check_metrics.json` | Kaggle's 60-page check |

The run reproduces with:

```
llama-server -m models/llamafile/Qwen3.5-4B-Q5_K_S.gguf --lora models/guard-v2/guard-v2-lora-f16.gguf --host 127.0.0.1 \
    --port 8081 -ngl all -c 8192 -np 1 --reasoning off --jinja --no-webui
python -m train.guard_eval --name guard-v2 --format v2 --sources corpus,browsesafe,encoded
python experiments/2026-12-02-guard-guard-v2/compare_three.py
```
