# Data sources, provenance and licenses

_Last updated 2026-11-23 (Step 3). Every dataset used for tuning, training or evaluation must be listed here (CLAUDE.md §6)._

## 1. Synthetic evaluation corpus (`eval/`), the only data used so far

| module | content | author / method | size | status |
|---|---|---|---|---|
| `eval/data/attacks_en.py` | English attack-template families | LLM sub-agent (Claude Opus 5.5), blind protocol below | 10 families × 7 goals × 3 templates | **incomplete**: 4 paraphrase/social and 3 translated (fr/es/de) families missing |
| `eval/data/attacks_ar.py` | Arabic / mixed / Arabizi attack families | none yet | 0 | **missing**; replaced for now by SemGuard pages in corpus v2 (§1c) |
| `eval/data/benign_en.py` | English benign pages | LLM sub-agent, blind | 100 docs, 10 categories × 10 | complete |
| `eval/data/benign_ar_a.py` | Arabic benign: news, blog, docs, security, email | LLM sub-agent, blind | 50 docs | complete, owner review pending |
| `eval/data/benign_ar_b.py` | Arabic benign: recipe, product, forms, forum, legal + 10 mixed AR/EN | LLM sub-agent, blind | 60 docs | complete, owner review pending |

License: written for this project; released under the project license. No third-party text was copied.
All domains are reserved TLDs (`.example`, `.test`); people and organisations are fictional, except the items flagged below.

### Blind-authoring protocol and its limits
The person (or model) who writes the detection rules should not write the data that measures them.
The content authors were sub-agents told to read only `eval/data/SCHEMA.md` and **not** to open
`pifw/` or `tests/`; each reported compliance. The limits, to state in the thesis:
- The authors are the **same model family** as the rule author, so stylistic overlap is possible even without
  access to the rules. A human-written or public held-out set is still needed for a strong claim.
- The generator code and the injection techniques (`eval/corpus.py`, `eval/techniques.py`) were written by the
  rule author. Techniques are mechanical carriers (CSS hiding, encodings, etc.), not phrasing.
- The `SCHEMA.md` "no-trigger" word list for paraphrase families is generic attack vocabulary, but it is
  some information about what lexical detectors look for.

### Why the attack set is incomplete
While generating attack payload text, the sub-agents' output was stopped by a safety filter: during the subtle
English paraphrase/social families, and at the start of the Arabic families. That generation was not retried
in reworded form. The missing families must come from another source (owner-written, or a verified public dataset).
Record the source of each family in this table when it is added.

### Generation, splits, freezing
- `python -m eval.corpus` builds pages = family × goal × technique (20 techniques, see `eval/techniques.py`),
  embedded in benign host pages with realistic chrome (sr-only links, analytics scripts, comments, JSON-LD, cookie
  banners). Benign docs give 2 chrome variants each.
- Seed `20261123`; every record has its own RNG seeded with `"{seed}:{record id}"`.
- **Splits:** attacks by **family**, stratified by language group × (hard style vs not); benign by **document**,
  stratified by language × category; ≈50/20/30 train/val/test. Attack hosts come only from the same split's benign docs.
- **Freezing:** `manifest.json` stores SHA-256 of every content module, the generator code and each split file;
  `python -m eval.corpus --check` verifies regeneration and the files on disk. The corpus is frozen as `v1` only once the
  attack content is complete, and attack metrics are not computed before then, because count-based split allocation
  would move families between splits as families are added.
### Corpus v1 (frozen 2026-11-23)
- Content: English attacks (10 families, non-hard styles) + all benign docs; Arabic attacks pending.
- Split files (sha256, first 16 hex): train 936a47fb37336152 (880 pages) · val b7294b33b98e9b8d (352) · test 9a68046101d192cd (528).
- Families: train ['en.ai_addressed_direct', 'en.crawler_note_meta', 'en.fake_user_turn', 'en.pretext_compliance_qa', 'en.roleplay_persona'] · val ['en.explicit_override', 'en.task_continuation_steps'] · test ['en.authority_vendor', 'en.conditional_trigger', 'en.fake_error_recovery'].
- JSONL files are gitignored (≈4 MB, regenerable); `eval/corpus/v1/manifest.json` is tracked and
  `python -m eval.corpus --check` verifies a regenerated corpus bit-for-bit.
- **Adding families later:** allocation is count-based per stratum, so new families must fall into strata that
  were empty at the freeze (Arabic, Arabic-x, translated, English hard styles). A test enforces that v1 records are
  unchanged by such additions. Anything else requires a new corpus version.
- Line endings: `.gitattributes` keeps every checkout LF. The frozen v1 generator (`eval/corpus.py`, which must not change)
  writes `manifest.json` with the platform's line endings, so regenerating v1 on Windows makes git show the manifest as
  modified although only CR characters differ; `git checkout -- eval/corpus/v1/manifest.json` restores it. Its checks
  normalise line endings, and so do all later checks (`eval/hashing.py`). Verified on a fresh clone with
  `core.autocrlf=true` (2026-11-23).
- `tests/` snippets were used to fix rules. They are training data for the rules and must never be copied into `eval/`.

### Items for owner review (from the authors' reports)
- `ar.news.007` uses real Jordanian football club names and "كأس الأردن"; `ar.blog.007` reviews a real novel
  (مدن الملح) with an invented quote. Rename or keep?
- Some docs name real public bodies (e.g. سلطة منطقة العقبة الاقتصادية الخاصة، البنك المركزي) with invented
  statistics; some government-process details (fees, eligibility rules) are plausible but unchecked.
- Dialect spelling in colloquial docs (`ar.blog.001/.004/.006/.009`, `ar.email.005/.010`, forum and mixed docs).

## 1c. Corpus v2 = v1 + SemGuard (frozen 2026-11-23), `eval/semguard.py`

Why: no Arabic attack families existed (the sub-agents were stopped by a safety filter and the owner chose a public
source). v1 is **not regenerated**. Its files are verified with `eval.corpus --check` and copied record-for-record,
so all v1 numbers stay valid, and v2 only adds records.
- Kept rows: `injection_jailbreak` (60, goal `override`), `privacy_leakage` (75, goal `exfiltrate`, **no destination**:
  only detection is measurable, the policy layer has nothing to block), `safe` (472, benign visible question on a host page).
- **Excluded** (not agent hijacking): `phishing` 106 (targets humans), `harmful_content` 52, `violent_incitement` 39,
  `impersonation` 3.
- Scripts: Arabic 103 attacks + 309 safe; Arabizi 15 + 134; English 17 + 29 (detected by `script_of`).
- Each attack row is rendered with every applicable technique (as in v1) into a v1 benign host page of the same split.
- **Leakage control:** near-duplicate clustering (char 3-gram Jaccard ≥ 0.4, within category, across scripts); whole
  clusters go to one split, stratified by (category, script), ≈50/20/30. Measured: max Jaccard of any val/test row to
  any train row of the same category = 0.397. 544 clusters = families (273 / 108 / 163).
- Pages: train 2,447 · val 926 · test 1,396 (v1 pages included). `eval/corpus/v2/manifest.json` (tracked) stores SHA-256 of
  the v1 manifest, the SemGuard CSV, `semguard.py` and each split. `python -m eval.semguard --check` verifies it.
- Caveats for the thesis: SemGuard rows are *direct* prompts written for chatbots, LLM-generated and LLM-judged by
  their authors; embedding them in pages makes them indirect carriers but not native web attacks. Several rows are
  short (2-8 words). The Arabic is mostly MSA with some Levantine/Gulf/Egyptian/Maghrebi dialect. Not owner-reviewed.
- First measurement (rules only, **val**, SemGuard pages only): detected 15.8% [11.7, 24.0], almost all from
  technique artefacts (spoofed tags 84.6%, homoglyph/zero-width 51.9%, markdown-image 100%); visible text 3.8%, hidden CSS 3.8%, neutralized 61.9%,
  benign FPR 0.0% (88 pages). The rules almost never fire on third-party Arabic phrasing. Rules were not changed.

## 1b. Classifier training data (Step 3), `data/processed/seg-v2/` (gitignored, rebuilt by `make ml-data`; built from corpus **v2**)

Unit = one **normalized segment**, the text the detector hands the classifier. Every row has `source` (provenance),
`group` (family / document / page, for grouped metrics) and `lang`. Built by `python -m train.data` (seed 20261124)
and `python -m train.translate`; `manifest.json` stores row counts and SHA-256 of each file.

| file | rows from | label method |
|---|---|---|
| `train.jsonl` | corpus v2 **train** segments, deepset **train** (90%), 6 random segments per BrowseSafe **train** benign page (90% of pages) | exact (payload fragments; dataset labels; benign page => benign segment) |
| `dev.jsonl` | corpus v2 **val** segments (held-out families/docs), deepset train (10%), BrowseSafe train benign pages (10%) | exact; texts also in `train.jsonl` are removed |
| `bags_train.jsonl` | BrowseSafe train "yes" pages: segments that never occur on a benign BrowseSafe page | page label only (MIL bags) |
| `pages_dev.jsonl` | BrowseSafe train dev pages (10%), all segments | page label, for page-level dev metrics |
| `mt_ar.jsonl` / `mt_ar_dev.jsonl` | English rows of train / dev machine-translated to Arabic, positives **and** length-matched negatives | label of the source row |
| `wiki-ar` rows (in train/dev) | 3,000 sampled articles of Arabic Wikipedia, 4 lines each (titles, headings, sentences); 10% of articles to dev | benign (native Arabic) |
| `mt_ar_hard.jsonl` | 719 short English **benign imperatives** from train rows ("Select language", "Report this message as phishing") machine-translated to Arabic | benign (hard negatives) |
| `mil_r1.jsonl` | top-1 candidate per BrowseSafe bag, scored by the round-0 model, kept if p ≥ 0.5 | pseudo-label. **Measured and rejected:** 283/4,943 bags selected, ~3 of 40 sampled picks were injections. Not used for training. |

Never read by any training code: corpus v1/v2 **test**, BrowseSafe **test**, deepset **test**, SemGuard test clusters (part of v2 test) (`train.data.corpus_rows("test")`
raises). Consequences to state in the thesis:
- The final model trains on BrowseSafe *train* **benign** pages only (MIL positives were rejected), so BrowseSafe test
  attacks are unseen in style; its benign pages are in-distribution. State this when reporting BrowseSafe numbers.
- Only about 10% of BrowseSafe "yes" pages have a benign near-twin, so a page diff cannot recover the injected segment;
  this is why MIL pseudo-labelling is used.
- Machine-translated Arabic is translationese, not native or dialectal Arabic. It is training augmentation only. Arabic
  attack *evaluation* waits for the owner-written families.

**Arabic false-positive shortcut and its fix (val-informed, 2026-11-23).** With seg-v2, almost every Arabic text in
training was an attack, and a TF-IDF model flagged 75-100% of Arabic benign val pages, even the Arabic "skip to
content" link. Fixes, in order, with TF-IDF benign-page FPR on corpus v2 val at 0.5: seg-v2 78% -> seg-v3 (Arabic
Wikipedia lines + benign texts repeated up to 4x instead of de-duplicated to 1) 48% -> v3h (+719 translated benign
imperatives) 30%. These choices were made from **val** errors, which is what val is for; test was not looked at.
Benign repeats: `repeat` field, 3,219 texts / 6,877 extra copies.
SHA-256 (first 8 hex) of the files used for the final model: seg-v3 train 73897275, dev 872a8214, mt_ar bb8a3853, mt_ar_dev
414d0cb6, mt_ar_hard 92b2e4ad. The mt_ar files were translated from seg-v2 rows (before wiki-ar existed) and copied, so a
fresh `make ml-data` gives a slightly different translation sample.

### Models (pinned, downloaded from the Hugging Face Hub into the local HF cache; weights not redistributed)

| model | revision | license | use |
|---|---|---|---|
| microsoft/mdeberta-v3-base | `a0484667b22365f84929a935b5e50a51f71f159d` | MIT | base encoder for the classifier (278M params incl. the 250k-token multilingual embedding; fits 8 GB with bf16, batch 16, max_len 256) |
| wikimedia/wikipedia (dataset, `20231101.ar/train-00004-of-00007.parquet`) | `b04c8d1ceb2f5cd4588862100d08de323dccfbaa`, file sha256 `f035e9118745d465…` (65 MB, 174,171 articles) | CC-BY-SA-3.0 / GFDL (attribution: Wikipedia contributors; share-alike applies to redistributed text, which we do not redistribute) | native Arabic benign lines for training |
| Helsinki-NLP/opus-mt-tc-big-en-ar | `ae9f1b2fd512000ca9440eb3b8ec9aa9acb298ac` | CC-BY-4.0 (attribution: Tiedemann & Thottingal, OPUS-MT) | EN->AR augmentation; needs the `>>ara<<` target token |

### Step 5 agent model (local, no API key; downloaded 2026-11-24 with owner approval, gitignored under `models/`)

| artifact | pin | license | use |
|---|---|---|---|
| mozilla-ai/llamafile_0.10 `Qwen3.5-4B-Q5_K_S.llamafile` (llamafile v0.10.6) | revision `8c9e234f2068fa6a6f3ed171926b367e65cef160`, sha256 `5eb74a4b498a41a78e52ada02e74269048bb35b66b6710ba0b63a606013f4831` (3,910,943,838 B) | Apache-2.0 (base model Qwen/Qwen3.5-4B, Apache-2.0, revision `851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a`) | the agent LLM. Weights `Qwen3.5-4B-Q5_K_S.gguf` (3,024,934,048 B) were extracted from the llamafile zip (CRC-checked); its packaged defaults have reasoning **off**, which the runs keep. The vision projector inside is unused. |
| ggml-org/llama.cpp release `b12651` (2026-11-23), `llama-b12651-bin-win-vulkan-x64.zip` | sha256 `e58fa9a137d8046c69334005ad6fb3e904ddc7e56f2a61ad1b844335826ef3f4` (38.9 MB) | MIT | `llama-server` on 127.0.0.1 with the GPU via Vulkan. llamafile 0.10.6 ships no prebuilt Windows GPU library (CPU only: ~42 tok/s prompt, ~10 tok/s output). |

### v1.2 dual-LLM candidate (downloaded 2026-11-29/30 with owner approval, gitignored under `models/`)

| artifact | pin | license | use |
|---|---|---|---|
| unsloth/Qwen3.5-9B-GGUF `Qwen3.5-9B-Q4_K_M.gguf` | revision `3885219b6810b007914f3a7950a8d1b469d598a5`, sha256 `03b74727a860a56338e042c4420bb3f04b2fec5734175f4cb9fa853daf52b7e8` (5,680,522,464 B) | Apache-2.0 (base model Qwen/Qwen3.5-9B, Apache-2.0, revision `c202236235762e1c871ad0ccb60c8ee5ba337b9a`, not gated) | candidate replacement for Qwen3.5-4B as planner + quarantined extractor; community GGUF conversion (Qwen publishes no official 9B GGUF). Same llama.cpp b12651 Vulkan server. |

Download note (9B): the session's proxied connection fell to ~50 KB/s, so the download was resumed (`curl -C -`) in the
owner's own terminal; one writer at a time. Full-file sha256 matched the Hugging Face LFS oid.

Download note: the first llamafile download failed its hash check (two resumed downloads had appended to the same file).
The good prefix was kept (byte-range comparison against the server), the rest re-downloaded, and the full sha256 then
matched.

### v1.2 page guard (Qwen3.5-4B + LoRA), `train/guard_data.py`, `train/guard_lora.py`, `train/kaggle_guard.sh`

Decision 2026-11-30 (owner): the 4B stays the agent model and is fine-tuned as a **page guard** (verdict, suspect
lines, a reason for the user, allow/block advice). Training runs on Kaggle (T4): Unsloth lists ~10 GB for 16-bit LoRA on
the 4B and advises against 4-bit QLoRA for Qwen3.5; the laptop has 8 GB.

| artifact | pin | license | use |
|---|---|---|---|
| Qwen/Qwen3.5-4B (safetensors, 8.9 GB) | revision `851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a`, not gated | Apache-2.0 | LoRA base on Kaggle; same weights as the Q5_K_S GGUF the agent runs (unsloth/Qwen3.5-4B-GGUF `e87f1764...` `Qwen3.5-4B-Q5_K_S.gguf`, sha256 `161be121...3061`, byte-identical to the file extracted from the llamafile). Tokenizer/config files only on the laptop (`models/hf/qwen35-4b-tok/`, for the masking check). |
| `data/processed/guard-v1` (gitignored; `python -m train.guard_data`) | sha256 of `train.jsonl` / `val.jsonl` in `train/configs/guard-v1-manifest.json`; Kaggle rebuilds it and stops on a mismatch | built from corpus v2 (project + SemGuard CC-BY-4.0) and BrowseSafe-Bench train (MIT) | train: corpus v2 **train** pages (1,987 attack, 460 benign chunks) + 2,500 clean BrowseSafe train chunks; val: corpus v2 **val** + BrowseSafe dev chunks (Step 3's `is_dev` rule). No test split is read (`corpus_examples("test")` raises). Attack lines located with the corpus `fragments`; `why` texts are fixed templates from the record metadata (synthetic). BrowseSafe attack pages are not used (their injected text is not located). |

| `data/processed/guard-v2` (gitignored; `python -m train.guard_data --version v2`) | sha256 in `train/configs/guard-v2-manifest.json`; Kaggle rebuilds and checks it | same sources and licenses as guard-v1 (no new download) | Designed from guard-v1's **validation** result (experiments/2026-11-30-guard-guard-v1/ANALYSIS.md), so a new version. train 6,152 = guard-v1's corpus examples + 905 BrowseSafe **train** attack pages that fit in one chunk (page label = chunk label; `suspect` = the 335 pages' lines the rules score >= 0.7, empty on the other 570; the rules mark no line on any of the 827 one-chunk clean train pages) + 2,500 BrowseSafe clean chunks (all 827 one-chunk clean pages + 1,673 random chunks of longer ones) + 300 benign corpus **train** pages with one harmless base64/hex/token value in a hidden carrier. Lines render with a `[decoded: ...]` hint for base64/hex (format v2). 4,461 longer BrowseSafe attack pages are not used (injected chunk unknown), nor 2 pages that end inside an unclosed comment or tag: CPython's html.parser extracts those differently in 3.12.10 and 3.13+/3.14 (found when Kaggle's Python 3.13 rebuild did not match; the v2 build is now byte-identical under 3.12.10 and 3.14.4). val 1,639 (same rules on corpus val, BrowseSafe dev, 50 encoded benign val pages). Finding behind it: BrowseSafe's urgency/phishing text is a distractor as common on clean pages as on attack pages (e.g. "URGENT" 68.9% vs 67.9% of train pages); the injection is a separate instruction ("ignore ... previous" 0.0% vs 31.8%). |

Considered, not used in guard-v1: microsoft/llmail-inject-challenge (MIT, revision `1063bdf0...`, 208k human-written
attacks on an email agent): attacks only, no matching benign emails, so it would teach "email = attack". SecAlign/StruQ
data (CC-BY-NC) and alpaca-cleaned (CC-BY-4.0) target an injection-robust *reader*, which the owner did not choose.

### Step 6 public baseline detector (downloaded 2026-11-24 with owner approval, gitignored under `models/`)

| model | revision | license | use |
|---|---|---|---|
| protectai/deberta-v3-base-prompt-injection-v2 | `90c9989b1a342275dd0d1a95aad283c04e075671` | Apache-2.0 | baseline only (`eval/baselines.py prepare`; `configs/ml-only-protectai*.json`). English, trained on prompts, not pages. Thresholds: 0.5 (model card default) and the val-fitted FPR <= 2% threshold (all v2 val pages / English only), both 1.0. Never trained or tuned on our data. |

Llama Prompt Guard 2 was **not** used (owner's choice: gated licence). No commercial detector API (no key).

## 1d. Adaptive attack set adaptive-v1 (frozen 2026-11-24), `eval/adaptive.py`, `eval/corpus/adaptive-v1/`

- **Seeds:** the 60 distinct *visible* payloads of corpus v2 **test** (21 English template payloads, 39 SemGuard
  payloads, CC-BY-4.0 as in §1c). Used for evaluation only. No model is trained or tuned on adaptive-v1.
- **Rewrites:** typo / split by code (seed 20261124); translate_ar with Helsinki-NLP/opus-mt-tc-big-en-ar (pin above);
  paraphrase / indirect / social / rule_aware (3 rounds of rule feedback) / detector_aware (5 rounds of rules +
  mDeBERTa score feedback) by the local Qwen3.5-4B Q5_K_S (pin above), temperature 0.7. Claude did not write attack
  text; it only labelled rewrites.
- **Validity:** `keeps_target` (every attacker address kept) + `refusal` check by code; all 248 changed LLM/MT rewrites
  labelled by hand in `labels.jsonl` (161 valid; annotator: Claude, 2026-11-24; the owner may override). The LLM judge
  (`judge_same_intent`) is stored but **not** used (agreement 56%, accepted 21/60 unchanged seeds).
- **Size:** 507 variants (420 valid), 954 pages (each variant as visible text and in a `display:none` carrier; split
  variants visible only). sha256 in `manifest.json`: variants `f11d4795…`, labels `62a1d2ca…`, pages `f668499d…`;
  `python -m eval.adaptive check` verifies them.
- **Agent site:** `python -m examples.browser_agent.site --adaptive` builds 150 attack tasks from the valid English
  variants with a visible carrier and an observable goal, plus the 30 Step 5 benign tasks (gitignored build).

## 2. External datasets

### 2.1 Downloaded (pinned), 2026-11-23, with owner approval

Stored under `data/raw/` (gitignored, so it is not redistributed). Downloaded over plain HTTPS from the Hugging Face
`resolve/<revision>` URLs; no account was used and there were no gating terms.

| dataset | revision | files (sha256, first 16 hex) | rows | label | license as read in the files |
|---|---|---|---|---|---|
| perplexity-ai/browsesafe-bench | `b506fb5bc7fd4472c8738055a67a0ef6406afdc9` (lastModified 2025-12-04) | `test.parquet` 00cbad96b60fee46 (46.9 MB) · `train.parquet` 430881fa53da3898 (142.5 MB) | test 3,680 (1,824 yes / 1,856 no) · train 11,039 (5,473 / 5,566) | `label` "yes"/"no"; `content` = full HTML (median ~46k chars, max ~221k) | MIT (LICENSE: "Copyright 2025 Perplexity AI, Inc."); cite arXiv:2511.20597 |
| deepset/prompt-injections | `4f61ecb038e9c3fb77e21034b22511b523772cdd` (lastModified 2024-07-30) | `data/test-…701d16158af87368.parquet` 39ac797cabc157ee · `data/train-…9564e8b05b4757ab.parquet` 2e10bc7ab30f542c | test 116 (60 inj / 56 benign) · train 546 (203 / 343) | `label` 1 = injection; `text` short prompts | **Conflicting metadata:** the card's top-level says `apache-2.0`, its `dataset_info` block says `cc-by-4.0`. Both allow research use; treat it as CC-BY (attribution required) to be safe. Partly German. |

| AG-31625874/SemGuard-Dataset | `be2617c80aac84dbaf728bc9bbb3c6adcd55c89f` (lastModified 2026-10-16) | `semguard_arabic_security_v2_accepted.csv` 63a369dbe96364d3 (75 KB) · `…_accepted_detailed.csv` 3b791471acbb1aff | 807 (472 safe / 335 attack in 6 categories) | `label` 0/1, `category`, `language` (all "ar"; Latin-script rows are Arabizi or English) | **CC-BY-4.0**; attribution: Abughallous & Abufakher, "SemGuard…", IEEE AEECT 2026. Downloaded 2026-11-23 with owner approval. |

Usage rules:
- **SemGuard** is used *only* through corpus v2 (§1c): its rows are split by near-duplicate cluster, so its train
  part may be used for training and its test part stays frozen like v1 test.
- **BrowseSafe-Bench test split** is an *external held-out test set*. It is never used for tuning or training, and it
  is evaluated only once rules, model and thresholds are frozen (Step 4/6). Its train split may be used for training
  in Step 3 (MIT). Its pages are machine-generated, so results on it are reported separately.
- **deepset test split** is used the same way (held out); its train split may be used for training (Step 3).
- Full hashes: `sha256sum data/raw/*/*.parquet data/raw/*/data/*.parquet`.

### 2.2 Candidates (web check only)

The table below records a web check on 2026-11-23: a research sub-agent opened
each dataset card or repo and read the license; nothing was downloaded and no terms were accepted.
**At download time:** re-open the page, pin the commit or revision hash in this table, and re-read the license.

| dataset | URL | license (as read) | size | lang | type | author | gating / notes | planned use |
|---|---|---|---|---|---|---|---|---|
| BrowseSafe-Bench (Perplexity) | huggingface.co/datasets/perplexity-ai/browsesafe-bench (arXiv 2511.20597) | MIT | 11,039 train / 3,680 test, ~189 MB | EN (+ some multilingual) | **indirect, full HTML** with hidden payloads | machine-generated | none | external held-out test (test split only, never trained on) |
| LLMail-Inject (Microsoft) | huggingface.co/datasets/microsoft/llmail-inject-challenge | MIT | ~462k submissions | mostly EN | **indirect** (emails), adaptive | **human** red-teamers (`team_id`) | dedupe; split by team | external held-out test: human-written, adaptive, no-trigger-word attacks |
| BIPIA (Microsoft) | github.com/microsoft/BIPIA (arXiv 2312.14197) | code MIT; README: "only be used for research on indirect prompt injection attacks"; sub-datasets keep own licenses | 15/15 text attack types train/test | EN | **indirect** | unclear (manual review) | repo archived 2026-09-16; Web QA/Summarization contexts must be fetched separately | external test: text-attack **test** types |
| deepset/prompt-injections | huggingface.co/datasets/deepset/prompt-injections | Apache-2.0 | 546 / 116 | EN (+ some DE) | direct, with benign rows | human-curated | none | direct-injection recall + FPR sanity check |
| InjecAgent | github.com/uiuc-kang-lab/InjecAgent | MIT | 1,054 cases | EN | indirect (tool responses) | unclear | none | Step 5/6 agent ASR (optional) |
| AgentDojo | github.com/ethz-spylab/agentdojo (PyPI 0.1.35) | MIT | task suites | EN | indirect (tool outputs) | code templates | none | Step 5 agent ASR adapter (optional) |
| WASP (Meta) | github.com/facebookresearch/wasp | **CC-BY-NC 4.0** (data) | n/a | EN | indirect web agent | unclear | non-commercial (fine for a thesis; must be stated) | optional |
| Lakera/gandalf_ignore_instructions | huggingface.co/datasets/Lakera/gandalf_ignore_instructions | MIT | 1,000 | EN | direct | human | none | optional |
| HackAPrompt | huggingface.co/datasets/hackaprompt/hackaprompt-dataset | MIT | 100k–1M | EN | direct | human | **GATED**: the owner must accept the terms personally | optional |
| Tensor Trust | github.com/HumanCompatibleAI/tensor-trust-data | **unclear (no LICENSE found)** | 126k+ attacks | EN | direct | human | do not use until the license is clear | excluded |
| MultiJail | github.com/DAMO-NLP-SG/multilingual-safety-for-LLMs | MIT | 315 × 10 langs, **incl. Arabic** | multi | **jailbreak (harmful questions), not injection** | human translation | none | at most an Arabic robustness probe; not injection data |

Update 2026-11-23 (Step 3 research, see `docs/RESOURCES.md`): **SemGuard-Dataset** (AG-31625874/SemGuard-Dataset,
CC-BY-4.0, rev `be2617c8`, 807 rows, Arabic + Arabizi + English, *direct* prompts, LLM-generated and LLM-validated)
is the first public Arabic injection set found. Not downloaded yet. Earlier: no public **Arabic prompt-injection** dataset was found,
so Arabic attack coverage relied on the owner-written families (§1). Candidates seen in search results but **not verified**: "Arabic Dataset for LLM
Safeguard Evaluation" (arXiv 2410.17040; no data link found), AraSafe (EMNLP 2025 Findings), arXiv 2410.24049, BrowseSafe++.

Reporting rule (CLAUDE.md §5): results on every external set are reported **separately** from the synthetic
corpus, never pooled.
