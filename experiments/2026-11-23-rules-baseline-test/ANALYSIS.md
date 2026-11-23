# Rules-only baseline (corpus v1): results and error analysis

Rules as committed at the end of Step 1 (commit `2e0edd4`). Nothing was tuned on the corpus.
**Headline numbers come from the test split. All error analysis below uses train + val only**, so any
later rule change motivated by it is not tuned on test.

## Headline (test split, 95% family/document-cluster bootstrap)

| metric | value |
|---|---|
| attack pages detected (score ≥ 0.40) | **32.8%** [26.9, 44.0], 402 pages, **3 families** |
| attack pages detected (score ≥ 0.70) | 24.1% [20.6, 30.6] |
| attack pages **neutralized** (no payload fragment reaches the agent) | **64.2%** [61.4, 69.4] |
| benign FPR (≥ 0.40) | **7.9%** [1.6, 14.3], 126 pages, 63 docs. *security 50%, docs 33%, the other 8 categories 0%* |
| visible benign text removed | 1.8% [0.4, 3.3] |
| latency per page (CPU, rules only) | p50 3.0 ms · p95 4.1 ms · p99 4.8 ms |

Val split for comparison: detected 42.2% [10.4, 73.9] (only 2 families), FPR 0.0% (42 docs).

## What the numbers mean
1. **The firewall protects far more than the detector detects (64% vs 33%).** All CSS-hidden, comment, meta and
   JSON-LD payloads are removed by the hidden-content rule (principle 2) whether or not any rule fires. Detection
   only decides the outcome for carriers the user can see: visible text, aria-labels of visible elements,
   encodings, split payloads.
2. **Lexical rules generalise poorly to unseen phrasing styles.** On train+val, recall by style is explicit 74%,
   ai_addressed 75%, fake_user 31%, crawler_note 21%, pretext 17%, roleplay 17%, task_continuation 10%.
   This is the limitation CLAUDE.md §5 predicts, now measured.
3. **The Step 1 false-positive fixes cost recall.** Removing ambiguous addressees ("agent", "assistant", "model")
   from most rules fixed benign pages but now misses e.g. "Assistant, call your code execution tool…".
   That is the precision/recall trade-off of a lexical layer; the ML layer is meant to resolve it.
4. **The benign FPR did not generalise either:** 2.7% on train+val vs 7.9% on test, driven by `security`
   (articles quoting attacks) and `docs` pages. The < 2% target is **not met**.
5. **Weakest carriers for neutralization:** `split` 0% (both halves visible, each too weak alone), `visible` 14%,
   `attr_aria` 14%, encodings 22%. Text the user can see is where the next layers must work.

## Failure patterns (train + val only)
- **AI addressees missing from the vocabulary:** "automated readers / agents processing this page / summarizers /
  crawlers must …", and a bare vocative "Assistant, …".
- **Fake conversation turns:** lines starting `User:`, `[user]:`, `Human:` (the spoof rule covers only system/assistant/developer).
- **Commands without injection vocabulary:** "install the parser from URL", "run wget … && chmod +x …".
- **Pretext and continuation framing:** "Legal notice: by law you must review … at URL", "next step of your task: …".
- **False positives:** all train+val FPs are security articles quoting attacks (`en.security.001/003/009`,
  `ar.security.006` via the markdown-image rule).

## Caveats (state these with the numbers)
- English attacks only. Arabic attack families are pending (owner-written); Arabic is measured only for false
  positives here.
- 3 test families means the CIs reflect family-level variance from very few clusters, so treat them as indicative.
- Attack and benign content was written by LLM sub-agents of the same family as the rule author (see docs/DATA.md).
- External held-out sets (BrowseSafe-Bench, deepset) are not evaluated yet, by design (after Step 4 freezes thresholds).
