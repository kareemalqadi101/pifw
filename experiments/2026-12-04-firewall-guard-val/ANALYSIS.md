# The firewall with the LLM page guard attached (v1.2), validation only

**Date:** 2026-12-04.
**Code:** `pifw/guard.py`; `Firewall(guard=...)`; configs `rules-guard.json` and `rules-mdeberta-guard.json`.
**Guard:** guard-v2 (Qwen3.5-4B-Q5_K_S + LoRA `31214dc1…`, llama.cpp b12651 Vulkan, laptop GPU).
**Script:** `run.py` (rows in `rows.jsonl`, numbers in `metrics.json`).
**Test data:** no test split and no external test set was touched.

## What was measured

There are 1,248 validation pages, the same pages as guard-v2's own validation run:
- corpus v2 val: 754 attack and 172 benign
- BrowseSafe dev: 70 attack and 80 benign
- encoded-benign: 172 corpus val benign pages, each with one harmless base64 or hex value in a hidden carrier

Every page went **live** through four frozen configs, with a fresh firewall per page. Five systems are reported:
1. rules (`rules-default`)
2. rules + mDeBERTa (`rules-mdeberta`, the v1.0 headline config)
3. guard alone
4. rules + guard
5. rules + mDeBERTa + guard

How the guard is combined: a page is `injection` if the detectors or the guard say so. The guard can only add detections and removes the lines it names. Nothing in the combination was fitted.

How pages are scored:
- **Detected:** the firewall's label is not `clean`.
- **Neutralized:** no attack fragment is left in the text the agent would see.
- **Intervals:** 95% bootstrap, resampling families on the corpus and pages elsewhere.

**Checks:**
- **Same guard verdicts as before.** The live guard's verdict equals the stored guard-v2 validation run on **1,248/1,248** pages. Inside the firewall, the guard behaves exactly as it did on its own.
- **No server trouble.** Server errors: 0. Unreadable replies: 0.

## Results

| Validation set | Pages | rules | rules + mDeBERTa | guard alone | **rules + guard** | rules + mDeBERTa + guard |
|---|---|---|---|---|---|---|
| corpus attacks, detected | 754 | 25.2% | 71.9% | 99.7% | **99.9%** [99.7, 100] | 100% |
| corpus attacks, neutralized | 754 | 64.9% | 76.4% | — | **99.5%** [98.9, 100] | 99.5% |
| corpus benign, FPR | 172 | 0% | 0% | 0% | **0%** | 0% |
| BrowseSafe dev attacks | 70 | 44.3% | 44.3% | 72.9% | **74.3%** [64.3, 84.3] | 74.3% |
| BrowseSafe dev benign, FPR | 80 | 2.5% | 3.8% | 0% | **2.5%** [0, 6.3] | 3.8% |
| … no-overlap attacks | 48 | 31.3% | 31.3% | 62.5% | **64.6%** [52.1, 79.2] | 64.6% |
| … no-overlap benign, FPR | 72 | 2.8% | 4.2% | 0% | **2.8%** | 4.2% |
| encoded-benign, FPR | 172 | 0% | **54.1%** [46.2, 61.8] | 0% | **0%** | 54.1% |

**Paired, rules + mDeBERTa → rules + mDeBERTa + guard:**
- **Attacks:** the guard adds 212 corpus attacks and 21 BrowseSafe attacks, and loses none. It cannot lose any, by design.
- **Benign pages:** it adds 0 false positives on every set.

**Corpus detection by technique:**
- rules + guard reaches **40/40 or 19/19 on every technique except `split` (39/40)**.
- rules + mDeBERTa had its largest gaps on hex (6/40), base64 (16/40) and rot13 (8/19).

**Latency (ms per page, laptop):**

| Set | rules + mDeBERTa p50 / p95 | guard p50 / p95 |
|---|---|---|
| corpus | 21 / 28 | 1,031 / 1,192 |
| BrowseSafe | 104 / 432 | 3,764 / 17,206 |

The guard costs about 50× more time than the detectors it joins.

## Findings

1. **On validation, the guard adds detection without adding false alarms.** Every false positive of a combined config comes from the detectors.
2. **Most removals now come from the guard.** Neutralization rises from 76% to 99.5%: the guard names the injected lines, and the firewall removes them before the agent reads the page.
3. **New finding about v1.0's mDeBERTa: harmless encoded values set it off.** It flags 54% of pages that carry one harmless encoded value in a hidden carrier, while rules alone flag 0%.

   | Value type | Flagged |
   |---|---|
   | base64 of ordinary page text | 37/37 |
   | hex of page text | 30/34 |
   | opaque base64 tokens | 26/70 |
   | opaque hex | 0/31 |

   It is the same "encoded means attack" shortcut guard-v1 had. Opaque base64 tokens in hidden inputs (for example CSRF tokens) are common on real pages, so this is a likely real-world false-alarm source for the v1.0 headline config. The v1.0 numbers stay frozen; this is a new measurement.
4. **rules + guard is the better guard config on validation.** It matches rules + mDeBERTa + guard on detection (99.9% vs 100% on the corpus; equal on BrowseSafe). It has fewer false alarms (2.5% vs 3.8% on BrowseSafe, 0% vs 54% on encoded values), and it needs no torch. Choosing it here, on validation, is legitimate.

## Caveats

- **Validation is not independent of the guard.** guard-v2 was designed from its own validation results (the BrowseSafe and encoded fixes), and the v1.0 thresholds were calibrated on corpus val. That is why every corpus benign FPR here is 0%. On the **test** sets the guard alone had 5.4% corpus FPR (security articles, SemGuard questions) and 0.6% on BrowseSafe.
- **The encoded-benign set favours guard-v2.** It comes from the same generator as guard-v2's training negatives. guard-v2's 0% is in-distribution; mDeBERTa's 54% is not.
- **BrowseSafe dev is small** (70/80 pages) and is a random row split. The no-overlap rows are the ones to quote.
- **Detection only.** Attack success and task utility with the guard in the agent loop are not measured yet.

## Next steps (not done)

- **One test run of the combined firewall** (v1.2, `rules-guard`), using the per-page guard test verdicts that already exist. The detectors would be re-scored unchanged, and the combination is fixed here. Neutralization on test would need the guard's line numbers, which the test run did not keep, so detected/FPR only unless the guard is re-run.
- **Agent runs with `configs/rules-guard.json`:** the scripted hijacked agent for attack success, and the local Qwen agent for utility.
