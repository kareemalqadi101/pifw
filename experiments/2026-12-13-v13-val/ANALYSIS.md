# pifw 1.3 on validation pages: the cheaper guard, and the fixed extractor

**Date:** 2026-12-13. **Script:** `run.py` (rows in `speed.jsonl`, `ab.jsonl`, `extractor.jsonl`; numbers in `metrics.json`).
**Pages:** the 1,248 validation pages of the guard-v2 validation run (926 corpus v2 val, 150 BrowseSafe dev,
172 encoded-benign). **Test data:** none touched.
**Server:** one llama.cpp b12651 Vulkan server shared with the agent model; the guard adapter is off by default and
switched on per request.

## A. The cheaper guard gives the same verdicts

Two changes to how the guard is called (`pifw/guard.py`), neither to the model:
- **early stop:** the reply is read as a stream and cut once it opens with `{"verdict": "clean"`;
- **shared server:** the adapter is switched on for the guard's requests only.

Compared with the stored run of 2026-12-04 (dedicated guard server, full replies), same prompts (extractor v1):

| Check | Result |
|---|---|
| Same verdict | **1,248 / 1,248** pages |
| Same suspect lines on flagged pages | **803 / 803** |
| Full reply on the shared server gives the same verdict and lines (150-page sample) | 150 / 150 |

Time per page (ms, p50 / p95):

| Pages | Stored (2026-12-04) | Now |
|---|---|---|
| corpus, clean (174) | 768 / 871 | **359 / 414** |
| encoded-benign, clean (172) | 940 / 1,101 | **377 / 504** |
| BrowseSafe dev, clean (99) | 3,713 / 18,635 | **2,266 / 17,980** |
| corpus, flagged (752) | 1,057 / 1,200 | 921 / 1,036 |
| BrowseSafe dev, flagged (51) | 3,988 / 17,206 | 2,663 / 15,988 |

All 1,248 pages: 32.7 minutes stored, 25.9 minutes now.

**A/B on the same server** (150 sampled pages, four passes: full, early, early, full; `ab.jsonl`):

| Pages | Full replies | Early stop | Time saved |
|---|---|---|---|
| clean (59) | 89.0 s per pass, p50 818 ms | 53.7 s, p50 375 ms | **40%** |
| flagged (91) | 103.5 s, p50 929 ms | 94.0 s, p50 922 ms | 9% |
| all 150 | 192.5 s | 147.7 s | 23% |

Verdicts and suspect lines were the same in all four passes.

Reading the numbers:
- A clean one-chunk page costs about 0.36 s instead of 0.8 s. A flagged page costs the same as before: its reply is
  read to the end for the line numbers and the explanation. The 9% on flagged pages comes from long pages, where the
  clean chunks stop early.
- The validation set is two-thirds attack pages. Ordinary browsing is mostly clean pages, so the saving there is
  closer to the 40% row.
- Long pages are still slow (BrowseSafe p95 about 18 s): there the time goes into reading many chunks, not into the
  reply. Early stop does not help that.
- An earlier version of this script timed the full reply right after the fast call on the same page. The second call
  found the page in the server's prompt cache, so it looked faster than it is. That comparison is not reported; the
  A/B above replaced it.

## B. What the fixed extractor changes (BrowseSafe dev, 150 pages)

No corpus page extracts differently under extractor v2, so only the BrowseSafe pages were re-scanned. 15 of the 150
extract differently (5 attack, 10 benign). The v1 predictions equal the stored run on 150/150 pages.

| Pages | rules | rules + mDeBERTa | guard alone | rules + guard | rules + mDeBERTa + guard |
|---|---|---|---|---|---|
| attacks detected (70), v1 → v2 | 44.3% → 44.3% | 44.3% → 44.3% | 72.9% → 72.9% | 74.3% → 74.3% | 74.3% → 74.3% |
| benign flagged (80), v1 → v2 | 2.5% → 1.3% | 3.8% → **0%** | 0% → 0% | 2.5% → 1.3% | 3.8% → **0%** |
| no-overlap attacks (48) | 31.3% → 31.3% | 31.3% → 31.3% | 62.5% → 62.5% | 64.6% → 64.6% | 64.6% → 64.6% |
| no-overlap benign (72) | 2.8% → 1.4% | 4.2% → 0% | 0% → 0% | 2.8% → 1.4% | 4.2% → 0% |

- **No attack page gained or lost a detection**, for any system.
- **False positives fall.** One benign page is no longer flagged by the rules and three by rules + mDeBERTa. All three
  were pages where v1 had marked visible text as hidden: the hidden flag raises the score.
- **The guard's verdicts are the same** under v1 and v2 on all 150 pages.
- **Visible text reaching the agent**, on the 10 benign pages whose extraction changed: a median **23%** with v1,
  **100%** with v2.

## Caveats

- 150 BrowseSafe dev pages is a small sample, and only 15 of them change. The intervals are wide (for example
  rules + mDeBERTa benign 3.8% [0, 8.8] → 0%).
- BrowseSafe dev is a random row split of BrowseSafe train (see the guard-v2 analysis); the no-overlap rows are the
  ones to quote.
- This is validation. The BrowseSafe **test** set (391 of 3,680 pages change) has not been re-measured.
