# BrowseSafe-Bench TEST with the fixed extractor (pifw 1.3)

**Date:** 2026-12-17. **Owner's decision:** 2026-12-14 ("Yes, re-measure").
**This is the second use of the BrowseSafe test set.** Nothing was tuned or chosen from it: the extractor fix
(`docs/REVIEW-1.3.md`, E1–E3), the frozen configs, guard-v2 and the OR combination were all fixed before this run.
The published extractor-v1 numbers stay as they are; these are reported next to them as "1.3".

**Code:** `run.py` (rows `pages.jsonl`, numbers `metrics.json`); detectors by `eval.external` (`external-v2/`).

## Checks

- **The published numbers reproduce:** rules + extractor v1 here give exactly the published detection and FPR
  (`rules_v1_matches_published: true`), and guard-alone with its stored verdicts gives the published 70.8% / 0.6%.
- **The no-overlap split reproduces:** 606 of 1,824 attack pages share a line with guard-v2's training attacks, as
  published.
- **What changes:** 391 of 3,680 pages extract differently (207 attack, 184 benign). The guard was asked again for
  exactly those 391 pages, 0 server errors; every other page keeps its stored test verdict (the guard's input depends
  only on the segments and the URL).

## Results (all 3,680 pages; 95% bootstrap over pages)

| System | Attacks detected (1,824), v1 → v2 | Benign flagged (1,856), v1 → v2 | No-overlap attacks (1,218), v1 → v2 |
|---|---|---|---|
| rules | 48.6% → 48.4% [46.1, 50.6] | 3.1% → **2.7%** [2.1, 3.5] | 33.3% → 33.2% |
| rules, calibrated | 48.6% → 48.4% | 3.2% → 2.8% | — |
| classifier only (mDeBERTa) | 0.4% → 0.4% | 0.2% → 0.2% | — |
| rules + mDeBERTa (v1.0 headline) | 47.8% → 47.1% [44.8, 49.3] | 1.9% → **1.0%** [0.7, 1.5] | — |
| rules + TF-IDF | 43.8% → 43.4% | 0.75% → 0.43% | — |
| guard alone (guard-v2) | 70.8% → 70.8% [68.9, 72.8] | 0.65% → 0.59% | 57.6% → 57.6% |
| **rules + guard (v1.2 config)** | 72.4% → **72.3%** [70.5, 74.3] | 3.7% → **3.2%** [2.5, 4.0] | 59.9% → **59.8%** |

Per-page changes, v1 → v2:

| System | Attacks gained | Attacks lost | Benign no longer flagged | Benign newly flagged |
|---|---|---|---|---|
| rules | 0 | 4 | 8 | 0 |
| guard alone | 3 | 2 | 1 | 0 |
| rules + guard | 2 | 4 | 9 | 0 |

## Findings

1. **The fix lowers false alarms and costs almost no detection.** No benign page is newly flagged by any system. The
   combined detector configs lose 0.2–0.7 points of detection (rules + mDeBERTa: 12 of 1,824 attack pages); most likely these
   were pages flagged partly because visible text was wrongly treated as hidden, which raises the score (not checked page by page).
2. **rules + mDeBERTa now meets the < 2% FPR target with room to spare on real pages: 1.0% [0.7, 1.5].** (It still
   does not on the synthetic corpus test: 10.8%, unaffected by this fix.)
3. **The guard is nearly insensitive to the fix** (70.8% → 70.8%, 5 pages change either way), so its published test
   numbers stand. The rules + guard config's FPR falls from 3.7% to 3.2%: its false alarms come from the rules.
4. **Hidden-text removal now works as intended on real pages.** The 391 changed pages had visible text dropped by v1;
   with v2 the agent receives it (validation: median 23% → 100% of the visible text on changed benign pages).

## Caveats

- Second use of this test set; report as a 1.3 measurement, never instead of the published numbers.
- The intervals are page-level bootstrap (as published for this set); BrowseSafe pages are not clustered further.
- The guard was trained on extractor-v1 lines and was not retrained; its stored verdicts were reused for the 3,289
  unchanged pages.
