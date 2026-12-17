# Design decisions and alternatives rejected

Each decision lists why it was made, what else was considered, and the evidence. "Measured" means a number in
`experiments/` or `results/`; "argued" means a design argument without a direct measurement.

## Architecture

**D1. Defence in depth: several independent layers, none trusted alone.**
- *Why:* every single layer has a measured blind spot. Rules miss paraphrases, the classifier misses social engineering
  with no trigger words, the policy cannot judge content.
- *Rejected:* (a) a single classifier in front of the agent, the common "guardrail" design. Measured: the best
  classifier alone detects 56.6% of test attack pages, and an adaptive attacker brings rules + classifier down to
  26.5%. (b) An LLM that reviews each tool call: it reads the same injected text it is meant to judge, and it costs one
  LLM call per action.
- *Evidence (measured):* 13.4% of test attacks are caught only by the rules + classifier fusion (Step 4 §5). End to end,
  the policy denied 10 of 16 attacker emails on pages the detector had *not* flagged (Step 6).

**D2. Hidden content is removed whatever its score.**
- *Why:* the user cannot see it, so it cannot be part of what the user asked about. Removing it costs almost no utility
  and takes away the attacker's easiest carrier.
- *Rejected:* removing only flagged hidden text. That makes the hiding trick depend on detection again.
- *Evidence:* adaptive hidden-carrier variants are 100% neutralized for every detector, including a ProtectAI
  configuration that detects 0% (Step 6). Cost: legitimate hidden text (menus for screen readers, `alt` text of hidden
  elements) is lost; no utility loss was measured on the benign agent tasks from it.

**D3. Provenance-based policy at execution time.**
- *Why:* what matters is not whether a page *contains* an instruction but whether the agent *acts* on it. A destination
  (email recipient, URL) that came from a page and not from the user is the signature of most harmful actions.
- *Rejected:* allow-lists of domains (break normal browsing, and attackers use reputable hosts); content inspection of
  arguments only (same weakness as detection).
- *Inspired by:* CaMeL (capabilities + data-flow tracking), implemented lightweight: entity matching on the
  implicit path, explicit `arg_sources` on the dual-LLM path.

**D4. Fail open on reading, fail closed on acting.**
- *Why:* refusing to read a page lets an attacker stop the agent cheaply, and false positives are real (10.8% of benign
  test pages). Removing segments keeps the rest of the page usable; actions are where harm happens.
- *Rejected:* blocking flagged pages outright (`block_on_injection=True` remains an option, off by default).

**D5. `confirm` rather than `deny` for ambiguous actions; `deny` only for clear provenance violations.**
- *Why:* most outbound actions after reading a page are legitimate (emailing the user a summary of it). A confirmation
  keeps them possible; a denial would make the agent useless after every false positive.
- *Cost (measured):* with a headless "confirm = blocked" rule, attack-page utility drops to 23.8% (firewall) and 0%
  (dual-LLM); it recovers to 100% with confirmation (Step 5/6).

**D6. Policy v2: a page-supplied navigation target needs confirmation even in an untainted session.**
- *Why:* in v1 every hijacked-agent success on the adaptive site (24/150) was a navigation to a page-supplied URL after
  detection missed.
- *Rejected:* `deny` (following links is normal browsing); a domain reputation list (out of scope, offline).
- *Caveat:* designed from the v1 failures and measured on the same sites, so reported as a separate, post-hoc version.

**D7. The core package is standard-library only.**
- *Why:* a security component should be easy to audit and to embed; no dependency can break or compromise it. The
  rules and the TF-IDF classifier run with the stdlib; the transformer is optional and lazily imported.
- *Rejected:* FastAPI / transformers in the core. In Step 7 the owner first chose a static dashboard over a live API
  service; the later live-scan page (D19) keeps to this rule by using only the standard library's `http.server`.

**D8. Spotlighting with an unguessable boundary.**
- *Why:* fixed delimiters (`<<<data>>>`) can be closed by the attacker; a random 12-hex id cannot be guessed.
- *Measured limit:* spotlighting alone changed nothing measurable, because the local model was not hijacked either way;
  against the hijacked agent it offers no protection (no execution-time check).

**D9. Dual-LLM (CaMeL-style) isolation as an optional mode, not the default.**
- *Why:* it gives the strongest separation (the planner never sees page text), but every web-derived value then
  needs confirmation before it reaches a tool.
- *Measured:* benign utility 13-47% depending on the run (planner reliability of a 4B model), 0% on attack-page tasks
  without confirmation (Step 6).

## Detection

**D10. Rules written in natural Arabic, folded with the same normalisation as the text.**
- *Why:* translating to English first would add a model, latency and translation errors; transliteration loses
  meaning. Folding (alef/ya/ta-marbuta variants, diacritics, tatweel) makes one pattern match the common spellings.
- *Found and fixed:* Arabic patterns without word-start anchors matched inside other words (`ضمن` in `يتضمن`).

**D11. mDeBERTa-v3-base as the learned classifier, TF-IDF as the CPU fallback.**
- *Why:* multilingual (English and Arabic in one model), 278M parameters, which fits 8 GB VRAM when the 192M-parameter
  word-embedding matrix is frozen.
- *Rejected:* AraBERT / CAMeLBERT (Arabic only, would need two models); XLM-R large and LLM-based classifiers (do not
  fit the laptop GPU for fine-tuning; too slow per page); an off-the-shelf detector as the main layer (ProtectAI flags
  95% of benign *pages*; Llama Prompt Guard 2 is licence-gated and was skipped by the owner).
- *Evidence:* at the same recall, mDeBERTa halves TF-IDF's val FPR (16.9% vs 29.7%) and runs at ~25 ms per page on the
  GPU; TF-IDF is 5x faster on CPU with a higher FPR.

**D12. Hard negatives from translated benign imperatives; MIL pseudo-labelling rejected.**
- *Why:* the classifier learned the shortcut "short Arabic text = attack"; native Arabic Wikipedia lines and 719
  translated benign instructions removed most of it (mDeBERTa val FPR 38.9% → 16.9%).
- *Rejected:* top-1 multiple-instance pseudo-labels on BrowseSafe pages. About 3 of 40 inspected picks were real
  injections, so it would have trained on noise.

**D13. Logistic stacking of (rule score, classifier logit, hidden flag), Platt-calibrated, chosen by grouped CV on val.**
- *Rejected:* noisy-OR and max fusion (lower held-out AUC), temperature scaling (higher NLL than Platt).
- *Consequence:* thresholds set for ≤ 2% val FPR landed at warn = block, so the frozen ML configs never output
  "suspicious".

## Evaluation

**D14. Split by attack family / near-duplicate cluster, freeze test, use it once.** Random splits put paraphrases of the
same attack in train and test. The v2 test split and the external sets were each evaluated once, after configs were
frozen and hashed.

**D15. Arabic attacks from a public dataset (SemGuard, CC-BY-4.0), not written for the project.** Credible to examiners
(not written to fit the detector), and an automated attempt to generate them was stopped by a safety filter. Cost:
SemGuard prompts are override and data-dump requests, not agent-tool attacks, so the Arabic end-to-end demo uses a
machine translation of an English test payload.

**D16. Adaptive attacks by a local LLM, with manual validity labels.** The attacker model rewrites test seeds with
feedback from the rules and the detector score. An LLM judge of "same intent" was tried and rejected: it accepted only
21/60 *unchanged* seeds. All 248 changed rewrites were labelled by hand (annotator: Claude; the owner may override).

**D17. A scripted, fully hijacked agent as the worst case, plus a real local LLM.** A real model's obedience to
injections varies by model, prompt and version; the scripted agent obeys every address it reads and so measures what
the firewall stops when the model offers no resistance. The real model (Qwen3.5-4B, local, since the owner has no API
key) measures utility cost; it was never hijacked, so it cannot show an ASR reduction.

**D18. Report failures and harness problems as results.** The runner separates harness failures (crashed browser,
model server down) from agent behaviour, retries once, and refuses to report a run that still has them (exit 3).
Added after a laptop sleep and an app restart corrupted runs (Step 6).

## Delivery

**D19. A local live-scan page, standard library only, added after v1.0.1 (owner's request).**
- *Why:* the static dashboard (Step 7) shows four precomputed pages, so an examiner cannot try a page of their own
  without the command line. `python -m pifw serve` (or option 1 in `start.bat`) opens a page where any HTML or text
  can be scanned and any tool call checked against the policy, with the reasons explained.
- *How it stays safe:* it is a local tool, not a service. It listens on 127.0.0.1 only and rejects requests whose
  `Host` header is not that address (DNS rebinding); the API takes only `application/json` POSTs, which a cross-site
  form cannot send without a CORS preflight that is never answered; bodies are capped at 5 MB; the page runs under a
  strict Content-Security-Policy, writes untrusted strings with `textContent` only and shows pages in a sandboxed
  iframe with no scripts or network. Each request builds a fresh `Firewall` around one shared `Detector`, so the model
  loads once and no taint leaks from one scan into the next. Requests are served one at a time (the detector is not
  thread-safe).
- *Rejected:* FastAPI (a dependency for four routes, against D7); a public or multi-user service (out of scope: no
  authentication, no rate limiting, and the threat model is one user on one machine).
- *Effect on results:* none. Detection and policy code are unchanged; the page calls the same `Firewall` API as the
  evaluation, and the frozen configs are loaded as they are.

## Maintenance

**D20. Bugs found after the freeze are fixed in a new version, and the old behaviour stays selectable (1.3).**
- *What happened:* a code review on 2026-12-13 found bugs that change results: the extractor read `min-width: 0` as
  hiding (and two cases the other way round), and the policy could be bypassed in four ways (`docs/REVIEW-1.3.md`).
- *Decision:* fix them as extractor v2 and policy v3, the new defaults. Keep extractor v1
  (`extract(html, legacy=True)`, `PIFW_LEGACY_EXTRACT=1`) and policies v1/v2 (`--policy`) for one purpose only:
  `eval.reproduce` must keep giving the published numbers, exactly.
- *Why not just fix and re-run everything:* the test sets have been used once. A silent re-run would mix "the fix"
  with "a second look at the test set". Keeping both lets each published number be traced to the code that made it,
  and the new numbers be reported next to it as a new version.
- *Rejected:* leaving the bugs in so the numbers stay tidy (the firewall would keep dropping visible text on real
  pages and keep its policy holes); deleting the old code paths (the published numbers could no longer be checked).
- *Cost:* about 40 lines of legacy code and one environment variable that must never be set in real use.
