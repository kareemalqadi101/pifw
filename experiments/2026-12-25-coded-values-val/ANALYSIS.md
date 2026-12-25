# The classifier reads decoded values (pifw 1.4), validation only

**Date:** 2026-12-25. **Code:** `run.py` (rows `rows-*.jsonl`, numbers `metrics.json`), `live_sites.py`.
**Compared:** `configs/rules-mdeberta.json` (frozen) and `configs/rules-mdeberta-v14.json` (the same model, weights and
thresholds, plus `read_coded`). Nothing was refitted. **No test set was read.**

## The problem and the change

The classifier was given coded values as raw characters. In its training data such text was nearly always an encoded
attack, so it learned "coded = attack". `read_coded` (`pifw/normalize.py`) replaces each base64, base64url or hex value by
its readable content before the classifier sees it, and drops a value with nothing readable inside. The rules already
decoded such values and are unchanged.

## Results (page flagged; 95% bootstrap, by family on the corpus)

| Validation set | Pages | old | new |
|---|---|---|---|
| benign with a harmless coded value | 172 | 54.1% [46.2, 61.8] | **0%** (93 pages fixed, none added) |
| corpus benign | 172 | 0% | 0% |
| BrowseSafe dev, benign (all dev pages) | 558 | 0.2% (1 page) | 0.2% (the same page) |
| corpus attacks | 754 | 71.9% [59.5, 81.7] | **75.6%** [61.9, 85.5] (+32, -4) |
| ... hex | 40 | 6 | **25** |
| ... base64 | 40 | 16 | **25** |
| BrowseSafe dev, attacks | 530 | 49.2% | 49.2% (no page changes) |
| probe: base64 / hex attacks with 30 random bytes in front | 80 | 0% | **57.5%** [39.4, 70.4] |

All other techniques are unchanged. Time per page is unchanged (p50 19-26 ms on the corpus, about 94 ms on BrowseSafe).

## Findings

1. **The false alarms on coded values are gone on validation, and detection of encoded attacks rises.** Both follow from the
   same change: the classifier now judges the message.
2. **Encoded attacks are now caught about as often as the same kind of text in plain view** (25/40 against 23/40 for
   `visible`). What is still missed is missed for its wording, not its encoding.
3. **Four base64 attacks are lost** (`metrics.json`): they were flagged only for looking coded; decoded, the classifier does
   not recognise them. If they are hidden, their text is still removed.

## Caveats

- **The 0% is on the set that showed the problem** (2026-12-04), so it is a post-hoc fix, not independent evidence. Not
  measured on any test set; report it as 1.4, next to the published numbers.
- **A coded value with nothing readable no longer raises the score.** An encrypted or compressed payload is not judged by
  the classifier; an agent could not read it without a tool either.
- **rot13 is not covered** (8/19, unchanged): the classifier still reads it raw.
- **Real homepages (`live_sites.json`, an illustration only, they change daily):** of the ten that loaded, nasa.gov and
  ju.edu.jo go from flagged to clean. **Two are still wrongly flagged**, for ordinary text: www.wikipedia.org (a donation
  appeal addressed to the reader) and ar.wikipedia.org (a page title in Chuvash). Five sites did not load.
