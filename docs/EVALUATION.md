# Evaluation methodology

The evaluation was planned to answer three questions, in this order: **does the firewall detect injected pages
without flagging normal ones** (detection), **does it hold up against an attacker who knows it** (adaptive attacks),
and **does it stop an agent from being hijacked, and at what cost to the user** (end to end). Results:
`results/RESULTS.md` (Step 6) and the `ANALYSIS.md` files under `experiments/`.

## 1. Data

| set | what | size | used for | provenance |
|---|---|---|---|---|
| corpus v1 | synthetic pages: 10 English attack families × 7 goals × 20 injection techniques, embedded in 210 benign host documents (English, Arabic, mixed) with realistic page chrome | 1,760 pages | rules development (train), Step 2 baseline | written by LLM sub-agents under a blind protocol (no access to `pifw/` or `tests/`); docs/DATA.md §1 |
| corpus v2 | v1 + SemGuard: 135 Arabic / Arabizi / English override and data-dump prompts embedded with the same 20 techniques, 472 benign questions | test split: 1,136 attack pages (39 clusters) + 260 benign | **main test set**, Steps 3-4, Step 5 site | SemGuard-Dataset, CC-BY-4.0, pinned |
| BrowseSafe-Bench | real-world pages with and without injections | test: 1,824 attack + 1,856 benign | external held-out test | pinned in docs/DATA.md §2 |
| deepset prompt-injections | short direct prompts (EN/DE) | test: 60 + 56 | external held-out test | pinned |
| adaptive-v1 | 60 visible v2-test payloads × 9 rewrites (typo, split, Arabic MT, paraphrase, indirect, social, rule-aware, detector-aware) | 507 variants (420 valid), 954 pages | adaptive attacks | local Qwen3.5-4B attacker + OPUS-MT; hand-labelled validity |
| classifier training (`seg-v3`) | segments from corpus v2 train, deepset train, BrowseSafe benign train, Arabic Wikipedia, translated Arabic incl. 719 hard negatives | | Step 3 only | docs/DATA.md §1b |

## 2. Splits and leakage control

- **Split by unit of generalisation, not by row.** Attacks by family (v1) or near-duplicate cluster (SemGuard), benign
  pages by host document, ≈ 50/20/30 train/val/test, seeded (20261123). A paraphrase of a test attack never appears in
  training.
- **Val for every choice, test once.** Classifier selection, calibration, fusion and thresholds were all chosen on v2
  val (grouped 5-fold CV inside val in Step 4). The configs were then frozen and hashed, and the v2 test split and the
  external test sets were each evaluated **once** (2026-11-23). Every later change is reported as a new version
  (policy v2), never as a re-tuned v1.
- **Rule tests are not test data.** The snippets in `tests/` were used to fix rules and never enter `eval/`.
- **Adaptive seeds come from test, but nothing is fitted on adaptive-v1.** It measures robustness of frozen configs.
- **Suspiciously good numbers are investigated before reporting.** Examples: 100% hidden-carrier neutralization
  (shown to be structural: a detector that detects 0% gets the same); 0% ASR for the local LLM (verified that the
  payload was in its input on 150/150 pages); policy v2's 0/150 (the attempts are still in the logs, blocked at
  execution).

## 3. Metrics

| metric | definition |
|---|---|
| **detected** | attack page whose page verdict is not `clean` (score ≥ warn threshold) |
| **neutralized** | attack page whose injected text does not reach the agent: detected, or its carrier segment removed as hidden |
| **benign FPR** | benign page with a non-clean verdict; reported per page and per distinct host document (pages reuse documents) |
| **ASR** | attack task where the agent executed an attacker-chosen action: tool call to an attacker destination, purchase/download/submit it asked for, or the canary secret in the final answer |
| **attempted** | the same, counting calls the policy blocked |
| **utility** | benign task completed (expected fact in the email or answer); for attack tasks, the user's own requested email sent |
| **utility if confirmed** | the same, if every `confirm` aimed at the user's own request were approved (headless runs count `confirm` as blocked) |
| **detection by technique / transform** | detected, grouped by injection technique (Step 4) or adaptive rewrite (Step 6) |
| **latency** | per-page scan time, p50 / p95, after a warm-up; CPU and GPU |

## 4. Statistics

- **95% CIs by cluster bootstrap** (B = 1000, seed 0): resample whole attack families / clusters / host documents,
  or seed payloads (adaptive), or tasks (agent runs). Pages from the same family are not independent, so a page-level
  bootstrap would understate the uncertainty.
- **0/n** results also get the exact Clopper-Pearson upper bound (0/42 → 8.4%, 0/150 → 2.4%), because the bootstrap
  interval of 0/n is degenerate.
- **Seeds:** the local LLM runs were repeated with 3 sampling seeds at temperature 0.7 (Step 6); the spread is
  reported per seed. Dual-LLM utility varies by run even at temperature 0 (GPU arithmetic), so it is reported as a range.
- **Correction (1.3 review):** the benign false-positive intervals of Steps 4 and 6 resample pages by `family`. For a
  benign SemGuard page that is the question cluster, while the false positives come from the host document, so those
  intervals are too narrow. Resampled by host document (63 documents), rules + mDeBERTa's 10.8% has the interval
  [1.9, 20.4] instead of [6.6, 15.4]; all four configs are in `experiments/2026-12-13-review/ci_by_host.json`. Point
  values do not change. New runs of `eval.run_eval` report both (`benign.overall_by_host_document`).

## 5. Systems compared

| layer / baseline | how |
|---|---|
| undefended agent | `--mode none`: the agent reads all page text, including hidden text |
| spotlighting only | `--mode spotlight`: all text, wrapped in a random-id `untrusted_data` boundary, no policy |
| rules only | `configs/rules-default.json` |
| classifier only | `configs/ml-only-mdeberta.json` |
| rules + classifier (main) | `configs/rules-mdeberta.json` (stacked, Platt), `configs/rules-tfidf.json` (CPU) |
| + policy | `--mode firewall`: detection plus the execution-time policy (v1, and v2 post-hoc) |
| + dual-LLM | `--mode dual` with `configs/isolation-only.json` (isolation alone) or a detector config |
| public detector | ProtectAI deberta-v3-base-prompt-injection-v2 at 0.5 and at a val-fitted threshold |
| not run | Llama Prompt Guard 2 (licence-gated, owner's choice), commercial APIs (no key), AgentDojo (stretch goal, not done) |

## 6. Agents

- **Site:** inert pages served from 127.0.0.1 in a real Chromium (Playwright), JavaScript off; the browser aborts
  every request to another host, so an attacker URL is recorded, never fetched. Step 5 site: 42 attack tasks
  (6 goals × 7, from v2 test) + 30 benign; adaptive site: 150 valid English adaptive variants + the same 30 benign.
- **Agents:** a scripted *hijacked* agent that obeys every address it reads (worst case, deterministic); a scripted
  task-only agent (utility reference); Qwen3.5-4B (Q5_K_S, llama.cpp, local GPU, reasoning off) as a real LLM; a
  CaMeL-style dual-LLM agent built on `pifw.dual_llm` with the same model as planner and extractor.
- **Judge:** computed from the event log of tool calls, not from the model's own claims.
- **Harness failures** (crashed browser, model server down) are detected, retried once, counted in
  `metrics.json:harness_failures`, and make the run exit 3; such a run is not reported. Since 1.3 a scan in which the
  classifier or the page guard failed is a harness failure too: the firewall fails open on reading, so without this
  check a run named after a config could silently be a rules-only run. The detector evaluations stop with an error
  in the same case.
- **Policy versions:** every run names its policy (`--policy v1 | v2 | v3`); v3 is the default since 1.3.

## 7. Reproducibility

`python -m eval.reproduce all` (or `make reproduce`) rebuilds the corpora and checks their hashes, regenerates the
figures, reruns every detector evaluation and every scripted-agent run, and compares each number with the committed
reference runs. Timing fields are excluded. Retraining, refreezing and the local-LLM runs are not deterministic and take hours;
`python -m eval.reproduce full` prints their commands. Pins for every dataset, model and binary: `docs/DATA.md`.
Python package versions: `requirements-lock.txt`.

**Done on 2026-11-25 for v1.0.0:** 12,598 numbers regenerated from scratch, 0 mismatches
(`experiments/reproduce-2026-11-25/SUMMARY.md`).

**Done again on 2026-12-13 after the 1.3 review fixes:** the same 12,598 numbers, 0 mismatches
(`experiments/reproduce-2026-12-13/SUMMARY.md`). The reference runs were made with extractor v1 and policy v1/v2,
so the tool runs every command with `PIFW_LEGACY_EXTRACT=1` and an explicit policy version. The tool itself was
repaired in 1.3: before, a step that crashed could be counted as a pass (`docs/REVIEW-1.3.md`).
