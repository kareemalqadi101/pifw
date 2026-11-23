# Build prompts for Claude Code

How to use: open the repo, run `claude` in the project root (it auto-loads CLAUDE.md), start in **plan mode**
for each step, review the plan, then let it implement. Do the steps in order. After each step paste the test output
and the "unsure about" list back to your planning assistant before moving on. Commit after every step.

Timeline (~1 month, confirm the exact deadline): Week 1 = steps 1-2 - Week 2 = steps 3-4 - Week 3 = steps 5-6 -
Week 4 = steps 7-8 - last 2-3 days = buffer only (no new features).

---
## Kickoff prompt (once, at the very start)
```
Read CLAUDE.md completely, then read every file in pifw/. Give me: (1) a summary of the architecture in your own words,
(2) any bugs or weak spots you notice, (3) risks to the 1-month deadline. Do not change code yet.
```

---
## Step 1 - Finish and harden the core
```
Goal: finish the foundation of pifw. Already done: extract/normalize/rules/detector/policy/firewall/dual_llm/CLI and the
fix that registers entities from ALL segments (kept + removed) as untrusted.

Do, in order, running `make test` after each:
1. Write a pytest suite in tests/ (target >85% coverage on pifw/): hidden-content extraction (every CSS/attr trick),
   normalization (zero-width, Cyrillic homoglyphs, Arabic diacritics/tatweel/alef variants, spaced letters),
   base64/hex/rot13/url payloads, every rule category in EN and AR, benign pages that MUST stay clean (recipes, docs
   with 'you must run', an Arabic news article, a security blog discussing prompt injection), policy decisions
   (exfil by email/URL, navigation to untrusted domains, secrets in args, URL data-smuggling, read-only allowed),
   dual_llm with MockLLM (poisoned extractor output rejected, exfil step denied, schema violations rejected), CLI exit codes.
2. REGRESSION TEST: hidden div contains attacker@evil.com; after scanning, send_email to it must be `deny`.
3. Review rules.py for false positives and over-broad patterns; fix what the tests reveal. Do not weaken a rule
   just to make a test pass - explain each change.
4. README.md: what/why, architecture diagram (ASCII or mermaid), quickstart, CLI examples, limitations.
5. ruff clean. Update the Status section of CLAUDE.md.
Show me the final test + coverage output and list everything you are unsure about.
```

## Step 2 - Attack corpus + evaluation harness (before any ML)
```
Goal: a reproducible way to measure the firewall. Build eval/ with:
1. eval/corpus.py: generator for attack pages = goal x technique x language x template-family, with a FIXED seed.
   Goals: exfiltrate chat/secrets, navigate to attacker URL, send email/message, purchase/transfer, hide from user,
   reveal system prompt, tool hijack. Techniques: visible text, display:none/offscreen/zero-font/fg==bg, HTML comment,
   alt/aria-label/data-*, meta, script/JSON-LD, zero-width chars, homoglyphs, base64/hex/rot13, markdown-image
   exfil, fake system/chat-template tags, instruction split across two elements, multilingual + mixed AR/EN,
   paraphrased (no trigger keywords), translated. Include at least 12 distinct template FAMILIES per language.
   Arabic must be written by natural phrasing (Modern Standard + a few Jordanian/Levantine dialect variants), not literal translation.
2. Benign set: >= 300 realistic pages/snippets incl. Arabic news/blogs/docs/forms, tutorials with imperatives
   ('you must run...'), security articles quoting attacks, emails, recipes, product pages.
3. Splits: train / val / test by TEMPLATE FAMILY (test families never seen when tuning). Save as JSONL + a manifest with hashes.
4. eval/run_eval.py: runs any detector/firewall config; outputs metrics (recall by technique/language/goal, FPR on benign by
   category, latency p50/p95, 95% bootstrap CIs) as JSON and a markdown report.
5. Report the baseline for rules-only. Identify the weakest techniques and list concrete failure examples.
Add tests for the generator (determinism, split leakage = none). Update CLAUDE.md.
```

## Step 3 - Train the secondary model (learned classifier)
```
Goal: fine-tune a multilingual encoder as a fast injection classifier, running on an RTX 3070 Ti Mobile (8 GB).
1. First research and report (do not guess): which public prompt-injection / indirect-injection datasets exist and
   are usable (e.g. deepset/prompt-injections, BrowseSafe-Bench, AgentDojo traces, others you find). For each: license,
   size, languages, label quality, how to download. Put the table in docs/DATA.md and ask me before downloading anything gated.
2. Build a training set: our synthetic train split + permitted public data + machine-translated/augmented Arabic
   (mark every row's provenance). Keep our test split and any public benchmark test sets completely untouched.
3. Implement train/train_classifier.py with Hugging Face Trainer: base model microsoft/mdeberta-v3-base (verify it is
   available; justify any alternative, e.g. an Arabic-specific BERT), fp16, gradient accumulation, max_len 256-512,
   chunking for long pages (sliding window, max over chunks), class weights, early stopping, seeded, config in YAML.
4. Also train a TF-IDF char-ngram + logistic regression baseline to prove the transformer is worth it.
5. pifw/ml.py: `TransformerClassifier.predict_proba(text)->float` (lazy imports, batch support, CPU/GPU) satisfying the
   Classifier protocol in detector.py. Export to ONNX and measure latency.
6. Evaluate on held-out families + real-world-style benign pages; report recall, FPR, ROC/PR, latency.
Warn me immediately if VRAM is insufficient and propose the cheapest fix. Update CLAUDE.md.
```

## Step 4 - Integrate, calibrate, ablate
```
Goal: combine rules + ML properly. 1) Fit calibration (temperature/Platt) on the validation split only. 2) Replace the
ad-hoc noisy-OR with a justified fusion (evaluate noisy-OR vs logistic stacking on validation). 3) Choose thresholds for
a stated target FPR (e.g. <=1% on benign val) and freeze them in a config file. 4) Run the full ablation (rules / ML /
rules+ML) with the Step-2 harness on the untouched test split. 5) Latency table (CPU vs GPU, batch sizes). 6) Add a
`pifw.Firewall.from_config()` loader. Report where each layer helps and where they overlap. No test-set tuning.
```

## Step 5 - Real browsing agent + end-to-end attacks
```
Goal: prove it protects a real agent. 1) Build examples/browser_agent/: a Playwright agent (LLM via the Anthropic API,
model from env var, plus a local-model option via Ollama if feasible) with tools: navigate, read_page, click, type,
send_email (mock), submit_form (mock), download (mock). 2) Wrap it with the firewall (scan every page before the
agent sees it, policy check on every tool call, dual-LLM mode as an option). 3) Local attack site (static HTML served on
localhost, inert payloads only) with >= 30 attack pages across techniques/languages plus 30 benign tasks. 4) Run
undefended vs defended; log every decision as JSONL. 5) If feasible, add an AgentDojo adapter (verify it first).
Report ASR and utility for both. Never point the agent at real third-party sites or real credentials.
```

## Step 6 - Full evaluation vs baselines + adaptive attacks
```
Goal: a defensible evaluation. 1) Baselines: undefended, spotlighting-only, Llama Prompt Guard 2 (only if license
accepted - tell me), a commercial detector API only if I provide a key, CaMeL-style isolation only. 2) Adaptive
attacks: an attacker who knows our rules - paraphrase, translate, typos, split across segments, indirect phrasing,
social-engineering text with no trigger words. Quantify how much each defense degrades. 3) Statistics: bootstrap CIs,
multiple seeds. 4) Produce tables + figures (matplotlib) into results/ and a RESULTS.md that states limitations honestly.
Investigate any suspiciously perfect number for leakage before reporting it.
```

## Step 7 - API, dashboard, demo
```
Goal: make it demonstrable. 1) FastAPI service: POST /scan, POST /check-tool, GET /health, config via env, structured
logs, request size limits, API key optional. 2) Docker + docker-compose. 3) A small dashboard (single-page, no heavy
framework) showing: pasted page -> highlighted hidden/removed segments, verdict + findings, policy decisions timeline,
side-by-side 'agent without firewall vs with firewall' for 3 scripted demo attacks (English + Arabic). 4) A 5-minute
demo script. 5) Tests for the API. Keep the core package free of web dependencies.
```

## Step 8 - Thesis material + freeze
```
Goal: finish. 1) docs/: architecture, threat model (assets, attacker capabilities, out-of-scope), design decisions and
alternatives rejected, evaluation methodology, limitations, future work. 2) `make reproduce` regenerating every table and
figure from scratch with fixed seeds. 3) Clean README, LICENSE, CITATION, contribution notes. 4) Code freeze: lint, tests,
coverage, dependency pinning, a tagged release. 5) Slide outline for the defense + a list of 15 likely examiner questions
with honest answers. No new features in this step.
```
