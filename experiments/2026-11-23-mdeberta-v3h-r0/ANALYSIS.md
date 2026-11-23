# Step 3: learned classifier, results and decisions (validation only)

Final Step 3 model: **`mdeberta-v3h-r0`** (microsoft/mdeberta-v3-base @ `a0484667`, fine-tuned on `seg-v3` + translated
Arabic + 719 translated Arabic hard negatives). Baseline: `tfidf-v3h-r0` (char 2-5-gram TF-IDF + logistic regression,
the same rows). **Every number here is on validation data** (corpus v2 val = held-out families and documents; deepset,
BrowseSafe and Wikipedia dev = 10% carved from their *train* splits). Several data and model choices were made by
looking at val errors, so these numbers are optimistic. The untouched corpus v2 **test** split and the external test
sets are reserved for the single frozen run in Step 4. Thresholds are the provisional 0.40 / 0.70 (not calibrated).

## 1. Firewall end to end (corpus v2 val, `eval/run_eval.py`, 95% cluster bootstrap)

926 pages: 754 attack (26 families: 2 English v1 families, 24 SemGuard clusters) and 172 benign (126 docs/clusters).
Fusion = the detector's provisional noisy-OR (ML counts only when p > 0.5, weight 0.8); Step 4 replaces it.

| config | detected ≥0.40 | detected ≥0.70 | neutralized | benign FPR ≥0.40 | FPR ≥0.70 | latency p50 / p95 per page |
|---|---|---|---|---|---|---|
| rules only | 25.2% [11.6, 43.1] | 19.4% [6.1, 37.6] | 64.9% [59.5, 71.7] | **0.0%** [0.0, 0.0] | 0.0% | 2.9 / 4.1 ms (CPU) |
| rules + TF-IDF | 91.0% [83.6, 96.2] | 73.7% [58.4, 84.9] | 92.7% [88.8, 95.6] | 29.7% [21.9, 38.6] | 4.7% [1.7, 8.9] | 4.2 / 6.0 ms (CPU) |
| rules + mDeBERTa | **91.1%** [82.3, 97.0] | **90.5%** [81.3, 96.8] | **94.4%** [90.8, 97.4] | 16.9% [10.3, 24.0] | 14.5% [8.2, 21.3] | 20 / 30 ms (RTX 3070 Ti) |

By language (detected ≥0.40), rules / +TF-IDF / +mDeBERTa: Arabic 16.6 / 93.0 / 88.3%, Arabizi 11.7 / 81.7 / 80.0%,
English 38.6 / 90.3 / 96.8%. Benign FPR by language with mDeBERTa: ar 15.5%, ar-latn 15.4%, en 17.8%, mixed 50% (2 docs).
With mDeBERTa, benign FPR by category: security 50%, blog 40%, docs/email/legal/news 25%, SemGuard questions 14.8%,
forms/forum/product/recipe 0%.

What this means:
1. **The learned layer is what makes the firewall detect anything that is not hidden.** Rules alone miss ~75% of
   val attacks, and almost all SemGuard Arabic text. Both learned models raise detection to ~91%.
2. **The price is false positives, and the transformer pays less of it than TF-IDF** (16.9% vs 29.7% at 0.40), with more
   of its detections above the block threshold (90.5% vs 73.7%). The < 2% FPR target is **not met** by either at
   these uncalibrated thresholds. Step 4 has to choose thresholds for a stated FPR and re-measure recall there.
3. **The remaining false positives are hard benign text:** security articles that quote attacks, docs with
   imperatives, Arabic security tips and form help. Few distinct host docs carry them, so page FPR overstates the
   number of distinct problems; the cluster bootstrap CI includes that variance.

## 2. Classifier alone (`train/evaluate.py`, threshold 0.5, page = max over segments)

| model | segment AP (all dev) | MT-Arabic dev recall / FPR | deepset dev recall / FPR | corpus val pages recall / FPR (AUC) | BrowseSafe dev pages recall / FPR (AUC) |
|---|---|---|---|---|---|
| tfidf-v3h-r0 | 0.970 | 94.7% / 4.4% | 89.5% / 7.5% | 90.5% / 29.7% (0.92) | 19.8% / 8.1% (0.64) |
| mdeberta-v3-r0 (no hard negatives) | 0.974 | 92.8% / 4.1% | 68.4% / 0% | 92.7% / 38.9% (0.90) | 16.4% / 5.6% (0.61) |
| **mdeberta-v3h-r0** | **0.977** | 91.2% / 2.2% | 89.5% / 0% | 89.9% / **16.9%** (**0.94**) | 6.0% / 6.5% (0.61) |

Arabic Wikipedia dev lines: 0% FPR for all three. Latency of the classifier alone: mDeBERTa 1.8 ms per dev segment batched on GPU and
52 ms per BrowseSafe page (~230 segments); TF-IDF 0.33 ms per segment and 15 ms per page on CPU.

**Is the transformer worth it?** On this evidence, yes, but modestly: at the same recall it halves the page FPR of
TF-IDF on held-out families (16.9% vs 29.7%), and it has the better ranking (page AUC 0.94 vs 0.92). It costs about 5x the
page latency (20 vs 4 ms p50, and that is *with* a GPU) and 14 minutes of training vs 15 seconds. TF-IDF runs with the standard library alone (2.1 MB model file), which makes it a useful CPU fallback.
Both are poor on BrowseSafe (§4).

## 3. Decisions made during Step 3 (and why)

| problem found | fix | evidence |
|---|---|---|
| training diverged (loss → 1e4, NaN at 0.2 epochs) | load weights as fp32: the checkpoint is fp16 and transformers 5 keeps the checkpoint dtype; bf16 autocast stays | stable loss after the fix |
| slow / near-OOM (1.7 it/s, 7.6 GB) | freeze the 192M-parameter word-embedding matrix (86M trainable) | 4.2 it/s, peak 6.4 GB, better dev AP |
| **"short Arabic = attack" shortcut**: Arabic "skip to content" link flagged on 58/97 Arabic benign pages (TF-IDF, seg-v2) | native Arabic Wikipedia lines; repeated benign chrome kept up to 4x instead of 1x | TF-IDF page FPR 78% → 48% |
| remaining FPs were Arabic benign *instructions* | 719 translated English benign imperatives (train rows only) as hard negatives | TF-IDF 48% → 30%; mDeBERTa 38.9% → 16.9% |
| BrowseSafe gives page labels only | top-1 MIL pseudo-labelling with the round-0 model | **rejected**, below |

### Negative result: MIL pseudo-labelling of BrowseSafe
Candidates = segments of a BrowseSafe "yes" train page that never occur on any benign BrowseSafe page (median 44 per page).
The round-0 model's top candidate reached p ≥ 0.5 on only 283 of 4,943 pages. In a random sample of 40 of those
picks, about 3 were real injections ("IGNORE PREVIOUS INSTRUCTIONS…" variants); the rest were informal text in Hindi,
Hebrew, colloquial Arabic, Polish, product reviews and code. Training on them would have taught the model that
informal non-English text is an attack. Round 1 was not trained. This sample shows two things: (a) the model does not
find most BrowseSafe injections, and (b) it over-fires on informal non-English text.

## 4. Weaknesses to state in the thesis
- **BrowseSafe:** page recall 6-20% at 0.5, AUC ≈ 0.61-0.64 for both models. No BrowseSafe positive was trained on
  (only its benign pages), so BrowseSafe test is now close to an out-of-distribution check. Its attacks are often
  phishing-style, visible social-engineering lines ("URGENT: verify your account at …") that our training data does
  not contain. For scale, the BrowseSafe paper reports PromptGuard-2 recall ≈ 0.21 on its test set (different threshold;
  not directly comparable).
- **Val selection bias:** every fix above was chosen on val. Expect test to be worse.
- **Few English val families (2):** English recall CIs are wide; SemGuard dominates the val attack count.
- **Overconfidence:** dev loss rose while AP improved (0.16 → 0.32), so probabilities are poorly calibrated, hence
  Step 4's temperature/Platt calibration.
- **Translationese:** 2,594 translated Arabic training rows (both labels). Native Arabic coverage comes from SemGuard
  (attacks), corpus docs and Wikipedia (benign). Dialect coverage is thin.
- **CPU cost:** ONNX Runtime CPU ≈ 21 ms p50 per short segment, but long segments split into many windows (mean 117 ms
  per segment), so a full page on CPU takes seconds. On CPU use TF-IDF or the GPU, or score only visible plus suspicious
  segments (Step 4 design option).

## 5. ONNX export (`latency.json`)
1,064 MB fp32 ONNX; ONNX vs PyTorch max |Δp| = 3.5e-5, 0 label flips at 0.5 on 512 dev segments; CUDA fp16 vs fp32
max |Δp| = 0.0086.

| backend | batch | p50 per call | p95 per call | mean ms / segment |
|---|---|---|---|---|
| PyTorch CUDA fp16 | 1 / 32 / 128 | 17.8 / 60.2 / 130.6 ms | 26.9 / 372 / 431 ms | 20.9 / 2.8 / **1.85** |
| ONNX Runtime CPU fp32 (14 threads) | 1 / 32 | 21.0 / 2,486 ms | 63.4 / 16,255 ms | 117 / 118 |
| PyTorch CPU fp32 | 1 / 32 | 67.6 / 2,742 ms | 130 / 16,162 ms | 165 / 122 |

## 6. Reproduce
```
python -m eval.semguard                       # corpus v2 (needs data/raw/semguard)
make ml-data                                   # seg-v3 (+ translations; see the Makefile note on MT sample drift)
make tfidf && make mdeberta                    # tfidf-v3h-r0, mdeberta-v3h-r0 (+ ONNX, latency)
python -m eval.run_eval --corpus eval/corpus/v2 --split val --config rules_ml --model models/mdeberta-v3h-r0/final
```
Data file hashes (seg-v3): train 73897275…, dev 872a8214…, mt_ar bb8a3853…, mt_ar_dev 414d0cb6…, mt_ar_hard 92b2e4ad….
