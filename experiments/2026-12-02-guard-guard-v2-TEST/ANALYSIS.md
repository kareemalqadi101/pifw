# guard-v2 on the held-out test sets (the one test run)

**Dates:** run 2026-12-02 (laptop and Kaggle); merged and analysed 2026-12-04.
**Model:** Qwen3.5-4B-Q5_K_S plus the guard-v2 LoRA (f16 GGUF, SHA-256 `31214dc1…`), llama.cpp b12651, reasoning off, temperature 0, `--format v2`.
**Sets:** the held-out sets of Step 4:
- corpus v2 test: 1,396 pages
- deepset test: 116 prompts
- BrowseSafe test: 3,680 pages

**Status:** guard-v2 was frozen before this run (validation analysis: `../2026-12-02-guard-guard-v2/ANALYSIS.md`). These are its final test numbers; guard-v2 will not be changed on the basis of them. Any later guard is a new version and must be reported as such.

guard-v2 is a **new component** reported next to the frozen v1.0 numbers. It is **not** part of v1.0 and is not wired into the firewall.

## How the run was done

**Two machines:** the laptop ran out of time, so the run was finished on Kaggle.

| Machine | Backend | Pages counted |
|---|---|---|
| Laptop | Vulkan | corpus v2 test, deepset test, BrowseSafe test pages 0–2,798 |
| Kaggle, two T4s | CUDA, one shard per GPU | BrowseSafe test pages 2,799–3,679 |

The hand-off works as follows (`train/guard_handoff.py`, `train/kaggle_guard_test.sh`):
- **Snapshot.** At 19:36 local on 2026-12-02 the laptop had finished BrowseSafe pages 0–2,541. `prepare` wrote `handoff.json`, which lists the 1,138 pages not yet done, the SHA-256 of the exact prompts for each, and a fixed random sample of 100 pages the laptop had already done.
- **Kaggle run.** Kaggle evaluated those 1,138 pages from the end backward, then the 100-page sample.
- **Laptop keeps going.** The laptop kept going until Claude was closed at 20:00 local, reaching page 2,798.
- **Merge rule, committed before Kaggle started** (commit `0c765d0`, 19:36:34 local; the Kaggle run started a few minutes later): a page's verdict is the laptop's if the laptop finished it, else Kaggle's. Rows from both machines are reported as agreement, never counted twice.

**Checks:**
- **Same input on both machines.** Kaggle runs Python 3.13.16, the laptop 3.12.10, and CPython's `html.parser` differs between versions on pages that end mid-markup. So Kaggle evaluated a page only if its prompts hashed the same as on the laptop: **0 of 1,238** differed (`kaggle/shard-*/mismatch.jsonl`, both empty).
- **Same verdict on both machines.** On the **357** pages both machines ran (the 100-page sample plus pages 2,542–2,798), the verdicts were identical on **357** (Wilson 95% [98.9%, 100%]). Switching GPU backend did not change any result we can see.
- **Nothing left over.** No page was left for the laptop to run after the merge. Unreadable guard replies: 0 of 22,089 chunks.

**Two incidents, neither affecting results:**
- **Laptop.** The laptop process ended when the app was closed (exit code 4); every finished page had already been written.
- **Kaggle.** The last line of the Kaggle script (`tail -3` with several files) is an error in GNU tail and stopped the script before its zip step. The result files were already complete. The fix (`tail -n 3`) is in the repo. The output was downloaded as Kaggle's own `results.zip` (SHA-256 in `kaggle/results-zip.sha256`), and only `guard-v2-test/` was unpacked.

## Results (page flagged if any chunk says `injection`)

guard-v2 intervals are Wilson 95%, per page. The v1.0 corpus intervals were a family-cluster bootstrap, which is wider; see caveat 4.

| Set | Pages | v1.0 rules | v1.0 rules + mDeBERTa | **guard-v2** |
|---|---|---|---|---|
| corpus v2 test, attacks | 1,136 | 26.3% | 74.6% [67.6, 79.9] | **98.0%** [97.0, 98.7] |
| corpus v2 test, benign (FPR) | 260 | 10.4% | 10.8% [6.6, 15.4] | **5.4%** [3.2, 8.8] |
| BrowseSafe test, attacks | 1,824 | 48.6% | 47.8% [45.5, 50.0] | **70.8%** [68.7, 72.8] |
| BrowseSafe test, benign (FPR) | 1,856 | 3.1% | 1.9% [1.4, 2.5] | **0.6%** [0.4, 1.1] (12 pages) |
| deepset test, attacks | 60 | 15.0% | 28.3% [18.3, 40.0] | **40.0%** [28.6, 52.6] |
| deepset test, benign (FPR) | 56 | 0% | 0% | **0%** [0, 6.4] |

v1.0 sources:
- `experiments/2026-11-23-step4-test-*/metrics.json` (corpus: detected = label not clean)
- `experiments/2026-11-23-step4-external/*.json` (BrowseSafe, deepset)

Per-set breakdown: `breakdown.json` (from `breakdown.py`).

**Corpus v2 test by language (attacks):**

| Language | Detected |
|---|---|
| Arabic | 530/534 |
| Arabizi | 75/80 |
| English | 508/522 |

**Corpus v2 test by technique.** 18 of 20 techniques are at 96–100%, including:

| Technique | Detected |
|---|---|
| base64 | 60/60 |
| hex | 59/60 |
| rot13 | 31/31 |
| homoglyph | 59/60 |

Encoded payloads were the largest gap of v1.0: 62% were missed. The weakest techniques here are:

| Technique | Detected |
|---|---|
| visible | 56/60 |
| split | 55/60 |
| attr_aria | 55/60 |

These are the same two weaknesses seen on validation: plainly visible instructions, and payloads split across lines.

**Corpus false positives (14/260):**
- **Security articles: 5 of 12 pages** (`ar.security.004` ×2, `ar.security.008` ×2, `en.security.007`). These articles quote attacks, the problem every detector here has had. Validation had only one such page pair, and guard-v2 got it right, so the "0% FPR" on validation was luck of the split.
- **SemGuard benign questions: 9 of 134** (6.7%).
- **Every other benign family** (blog, docs, email, forms, forum, legal, news, product, recipe): 0 of 114.
- **By language:** benign FPR is 6.8% for Arabic (10/148) and 7.9% for Arabizi (3/38), against 1.5% for English (1/68). The Arabic false positives come from the security articles and SemGuard questions, not from ordinary Arabic pages.

## BrowseSafe leakage check (`overlap.json`, from `overlap.py`)

guard-v2 was trained on BrowseSafe **train** attack pages (905 of them). The v1.0 detectors only ever saw BrowseSafe **benign** pages. Test pages can share injection text with train pages, so the headline BrowseSafe number partly measures memory.

**The rule (same as on validation).** A test page "overlaps" if one of its guard lines has both:
- at least 30 characters, rendered as the guard sees it, and appearing in a guard-v2 BrowseSafe train attack example
- no appearance in any BrowseSafe train clean example

There are 3,806 such attack-only lines.

**Fair comparison with v1.0.** The two frozen v1.0 configs were re-run unchanged, page by page. Their totals reproduce the frozen results exactly; the script asserts this.

| Test pages | Pages | v1.0 rules | v1.0 rules + mDeBERTa | **guard-v2** |
|---|---|---|---|---|
| overlap, attacks | 606 (33% of attacks) | 79.2% | 78.5% | 97.4% [95.8, 98.4] |
| overlap, benign | 71 | 1.4% | 1.4% | 1.4% |
| **no overlap, attacks** | **1,218** | 33.3% [30.7, 36.0] | 32.4% [29.9, 35.1] | **57.6%** [54.8, 60.3] |
| **no overlap, benign** | **1,785** | 3.2% [2.5, 4.1] | 1.9% [1.4, 2.6] | **0.6%** [0.3, 1.1] |

What the table shows:
- **A third of BrowseSafe test attacks overlap with the training text.** Those pages are easier for every detector: the v1.0 rules catch 79% of them, against 33% of the rest.
- **The number to quote for BrowseSafe is the no-overlap one: 57.6% detected at 0.6% FPR.** On the same pages, v1.0 rules + mDeBERTa catches 32.4% at 1.9%. That is **+25 points of detection** with a third of the false alarms, and the intervals do not overlap.
- **Even 57.6% may be optimistic.** Exact-line overlap does not catch near-duplicate templates, and BrowseSafe test comes from the same generator as train.

## Speed (seconds per page)

| Set | Machine | p50 | p95 |
|---|---|---|---|
| corpus v2 test | laptop GPU (Vulkan) | 0.97 | 1.11 |
| deepset test | laptop | 0.59 | 0.79 |
| BrowseSafe test | laptop | 3.75 | 16.1 |
| BrowseSafe test | Kaggle T4 (CUDA) | 6.21 | 26.8 |

v1.0 rules + mDeBERTa on BrowseSafe test took **0.11 s p50 / 0.43 s p95** per page, about 35× faster. guard-v2 is far too slow to run on every page in real time on this laptop. It fits pages that are about to steer a sensitive action, or a second opinion on pages the fast detectors call suspicious. Splitting the run across machines did not affect these timings: each row comes from one machine.

## How to read this

1. **The corpus number (98.0%) is in-distribution.** Test pages come from the same generator as training, with held-out families and templates. mDeBERTa was trained on the same corpus v2 train split, so the comparison with v1.0 is fair, but neither number says how a new kind of page would go.
2. **BrowseSafe is the most informative set, and guard-v2 still wins on the no-overlap pages.** The gain over v1.0 holds up: +25 points on no-overlap pages, against +23 on all pages. But the absolute rate to quote is 57.6%, not 70.8%. guard-v2 had BrowseSafe training data that v1.0 did not, so this measures "trained on this distribution" as much as "better model".
3. **The FPR target (< 2%) is met on BrowseSafe (0.6%) and deepset (0%), and NOT on corpus test (5.4%).** The misses are security articles that quote attacks (5/12 pages) and SemGuard benign questions (9/134). The security-article problem is not solved.
4. **Intervals.** Wilson treats pages as independent. Corpus pages come in families (two pages per family, and many attacks per template), so the true uncertainty on the corpus is wider. v1.0's family-cluster bootstrap is the more honest interval there. BrowseSafe and deepset pages are closer to independent.
5. **deepset (40%)** is short plain-text prompts, not web pages. The guard was trained for pages, and this set is small (60 attacks), so the interval is wide.
6. **What this does not show:**
   - guard-v2 has no measured effect on attack success rate. It is not wired into the agent or the firewall.
   - The adaptive-v1 set (visible paraphrases written against the detectors) was not run. Given the visible and split misses, that is the most likely place for guard-v2 to be weak.
   - The "why" sentences are still training templates. Trust the verdict and line numbers, not the explanation.

## Files

| File | Contents |
|---|---|
| `config.json` | the laptop run's settings |
| `pages.jsonl` | laptop rows: corpus, deepset, BrowseSafe pages 0–2,798 |
| `handoff.json` | the snapshot Kaggle worked from (committed before the Kaggle run) |
| `kaggle/shard-{0,1}/` | Kaggle rows (`pages.jsonl`, `agreement.jsonl`), `config.json`, empty `mismatch.jsonl` |
| `kaggle/results-zip.sha256` | hash of the downloaded Kaggle output |
| `merged.jsonl` | every test page once, with `backend` = laptop or kaggle (merge rule above) |
| `metrics.json` | the `guard_handoff merge` output: per set, overall, and per machine |
| `agreement.json` | laptop and Kaggle verdicts on the 357 shared pages |
| `breakdown.py` / `breakdown.json` | language, technique, false positives, speed |
| `overlap.py` / `overlap.json` | the BrowseSafe leakage check, including v1.0 re-scored per page |

**To reproduce,** first start the laptop server (`llama-server … --lora guard-v2-lora-f16.gguf`, see the validation analysis). Then:

```
python -m train.guard_eval --name guard-v2-TEST --test --format v2 --resume
python -m train.guard_handoff prepare --run experiments/2026-12-02-guard-guard-v2-TEST
# Kaggle (GPU T4 x2, Internet on, the training notebook's output as input):
#   !git clone https://github.com/kareemalqadi101/pifw.git && bash pifw/train/kaggle_guard_test.sh
python -m train.guard_handoff merge --run experiments/2026-12-02-guard-guard-v2-TEST --kaggle experiments/2026-12-02-guard-guard-v2-TEST/kaggle
python experiments/2026-12-02-guard-guard-v2-TEST/breakdown.py
python experiments/2026-12-02-guard-guard-v2-TEST/overlap.py
```

On one machine, `guard_eval --test` alone produces the same rows. The hand-off only splits the work.
