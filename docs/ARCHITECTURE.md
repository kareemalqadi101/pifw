# Architecture

pifw sits between untrusted content (web pages, emails, tool output) and an LLM agent. It has two jobs: **control what
the agent reads**, and **control what the agent does**. The core package `pifw/` is about 2,500 lines of Python with no
third-party dependencies (about 2,150 for the firewall itself, the rest the CLI and the local live-scan page); everything heavy (PyTorch, transformers, Playwright) lives outside it, behind optional extras
and lazy imports. The optional LLM page guard (v1.2) is reached over HTTP, so it adds no dependency either.

```
                  read path (fail open: sanitize + warn)                     act path (fail closed: confirm / deny)

 web page ──► extract.py ──► normalize.py ──► detector.py ──► firewall.py ──safe_text──► agent ──tool call──► policy.py ──► tool
 (UNTRUSTED)  segments +      de-obfuscate    rules EN/AR +   drop hidden + flagged          (LLM or                ▲
              visibility                      signals + ML    spotlight, taint               planner)               │
                                                    ▲               │                                               │
                                                    │               └──── untrusted URLs / emails, session taint ───┘
                              guard.py (optional, v1.2): LLM page guard over HTTP, can only ADD detections

 dual_llm.py (optional): Planner (never sees page text) ──► QuarantinedExtractor (no tools, typed values) ──► VarStore (provenance)
```

## Modules

| module | lines | job | key types |
|---|---|---|---|
| `extract.py` | 194 | HTML → ordered `Segment`s (text, source, hidden, reasons). Finds hidden carriers: inline and `<style>` CSS (display, visibility, opacity < 0.1, font-size < 2 px, off-screen, foreground = background, `!important`), `hidden`/`aria-hidden`, comments, `<script>`/`<noscript>`/`<template>`, `meta`, `alt`/`title`/`aria-*`/`data-*` attributes. stdlib `html.parser`, no layout engine. | `Segment`, `extract()` |
| `normalize.py` | 97 | Undo obfuscation: zero-width/bidi characters, Cyrillic/Greek homoglyphs, NFKC, spaced-out letters; Arabic diacritics, tatweel, alef/ya/ta-marbuta variants (`fold_arabic`); decode base64 / hex / URL / rot13 runs (`decode_embedded`). | `normalize()`, `fold_arabic()` |
| `rules.py` | 160 | 41 weighted regex rules in English and Arabic (incl. Levantine), in 8 categories: addressing the AI (8), role/persona (6), exfiltration (6), tool hijack (6), override (5), secrecy (4), spoofed system tags (4), prompt reveal (2). Scored as the max per category, then noisy-OR across categories. Arabic patterns are written in natural Arabic and folded with the same `fold_arabic` as the text. A quote-context discount for single-category hits. | `RULES` |
| `detector.py` | 246 | Scores one segment: rule score + structural signals (hidden carrier, ≥ 3 invisible characters, mixed-script homoglyph words, rules firing on a decoded payload, quote context) fused with an optional classifier (`Fusion`: legacy, noisy-OR, max, logistic **stack**, rules-only, ML-only). Thresholds come from config. | `Detector`, `Verdict`, `Finding`, `Fusion` |
| `ml.py` | 252 | Classifiers behind one interface: stdlib TF-IDF + logistic regression, fine-tuned mDeBERTa (PyTorch or ONNX, lazy import, sliding windows), Platt / temperature calibration. | `TfidfClassifier`, `TransformerClassifier`, `CalibratedClassifier` |
| `firewall.py` | 130 | The API. `scan_page` → `ScanResult` (verdict, `safe_text`, removed segments with reasons). Drops hidden segments and segments over the warn threshold; registers **every** entity on the page (kept or removed) as untrusted; taints the session on a non-clean verdict. `spotlight` wraps kept text in an unguessable `<untrusted_data id=…>` boundary. `check_tool_call` delegates to the policy. | `Firewall`, `ScanResult` |
| `policy.py` | 208 | Execution-time checks on **every** tool call, independent of detection: secrets in arguments, data smuggled in URL query values, destinations whose provenance is the web, actions after taint, sensitive and destructive tools. Returns `allow` / `confirm` / `deny` with machine-readable reasons. | `PolicyEngine`, `ToolCall`, `Decision` |
| `dual_llm.py` | 327 | CaMeL-style isolation: the planner sees only the user's request and variable names; a quarantined extractor (no tools) answers one question per page into a declared schema; values are stored with their provenance and resolved only at tool-call time, where the policy sees `arg_sources`. | `Planner`, `QuarantinedExtractor`, `Schema`, `VarStore`, `DualLLMRunner` |
| `guard.py` | 208 | The optional **LLM page guard** (v1.2): guard-v2, a LoRA adapter on Qwen3.5-4B served by llama-server. Builds the prompt the guard was trained on (numbered lines, `visible` / `hidden (reasons)`, a `[decoded: …]` hint for base64 / hex), cuts long pages into chunks, calls the server with `urllib` only, and parses a JSON reply (`verdict`, `suspect` line numbers). Since 1.3 it streams the reply and stops once it reads a `clean` verdict, and it can switch a LoRA adapter on per request so one server serves both the agent model and the guard. | `PageGuard` |
| `config.py` | 91 | Builds a `Firewall` from a frozen JSON config (`configs/*.json`): thresholds, fusion, calibrated classifier, firewall options (`drop_hidden`, `block_on_injection`, `strict`, `nav_provenance`, `strict_provenance`), and an optional `guard` block (`url`, `format`, `timeout`, `lora`, `early_stop`; `PIFW_GUARD_URL` / `PIFW_GUARD_LORA` override). | `load()`, `load_guard()` |
| `__main__.py` | 129 | CLI: `pifw scan` (one or more files or wildcards, one firewall load; exit 0/1/2 = clean/suspicious/injection, the worst label), `pifw check-tool` (0/1/2 = allow/confirm/deny), `pifw serve`; `--config` selects a frozen config. | |
| `fetch.py` | 207 | Downloads one page for the live-scan page: public http(s) addresses only, every redirect checked, size and time limits. Not used by the firewall itself. | `fetch_page()` |
| `explain.py` | 178 | Turns a finished scan into plain-language reasons for the live-scan page. Decides nothing: "what tipped it" recomputes the segment's score without one clue. | `explain()` |
| `app.py` (+ `app.html`, `app.js`) | 281 | Local live-scan page for demos and manual testing (added after v1.0.1). stdlib `http.server` on 127.0.0.1: `GET /`, `GET /api/info`, `GET /api/examples` (the dashboard's cases), `POST /api/fetch`, `POST /api/scan`, `POST /api/check-tool`. One `Detector` is loaded once and shared; every request gets a fresh `Firewall`, so no taint or user context carries over. Host-header check, JSON-only POSTs, 5 MB body cap, strict CSP; the page builds the DOM with `textContent` only and previews pages in a sandboxed iframe. | `Engine`, `serve()` |

## The two paths

**Read path (fail open).** A page is never refused outright unless `block_on_injection` is set. Hidden and flagged
segments are removed, the rest is wrapped by `spotlight`, and the agent can still do its job on the remaining
text. Reason: refusing to read is a denial of service the attacker can trigger cheaply, and false positives exist
(10.8% of benign test pages for rules + mDeBERTa).

**The page guard on the read path (optional, v1.2).** When a config has a `guard` block, the firewall sends the page's
extracted lines to the guard after the detectors have scored them, and combines the two by a fixed OR:
- if the guard says `injection`, the page is labelled injection, the session is tainted, and the lines it names are
  removed as well;
- if it says `clean`, nothing the detectors flagged is restored. **The guard can only add detections**, so an
  attacker who talks the guard into answering `clean` gets at most the result without the guard;
- if the server is down or a reply cannot be read, scanning continues without it and the verdict carries a
  `guard-unavailable` signal (fail open on reading). Since 1.3 such errors are also listed in `ScanResult.errors`,
  and every evaluation treats them as harness failures rather than as clean pages.

Nothing in this combination was fitted. It costs time: about 1 s for a short page and 2–3 s for a typical real page
on the laptop GPU (p95 about 17 s), against about 0.1 s for rules + mDeBERTa, so it suits pages that are about to
steer an action rather than every page.

**Act path (fail closed).** Every tool call goes through `policy.check`. The main rules, in order of strength:

| condition | decision | reason code |
|---|---|---|
| a known secret or credential pattern in any argument of a non-read tool | deny | `secret-in-arg:<arg>` |
| a URL query value that looks like an encoded blob or is > 200 characters | deny | `url-data-smuggling` |
| outbound tool (send_email, post, submit_form, …) whose destination argument came from the web | deny | `outbound-destination-from-untrusted:<arg>` |
| outbound tool after the session was tainted | confirm | `outbound-after-injection` |
| outbound tool with any other web-derived argument | confirm | `outbound-args-from-untrusted` |
| navigate to a web-derived URL in a tainted session | deny | `nav-to-untrusted-domain:<host>` |
| navigate to a web-derived URL in an untainted session (**policy v2**) | confirm | `nav-destination-from-untrusted:<host>` |
| navigate to a new domain in a tainted or strict session | confirm | `nav-new-domain:<host>` |
| navigate to something that is not a web page (`file:`, `javascript:`, `data:`, `ftp:`, …) (**policy v3**) | confirm, or deny if tainted / web-derived | `nav-non-web-scheme:<scheme>` |
| destructive tool (purchase, pay, delete, download, execute, …) | confirm, or deny if tainted / web-derived | `sensitive-action` |

"Came from the web" is decided two ways: explicitly, through `arg_sources` (the dual-LLM path tags every
extracted value with `web:<url>`), or implicitly, when an argument contains a URL, email or domain that the firewall saw
on a page and the user never mentioned (`observe_untrusted` minus `set_user_context`).

**Policy v3 (default since 1.3)** tightens the implicit path for destinations (`to`, `url`, … and every argument of
a navigation tool). The fixes came from a code review (`docs/REVIEW-1.3.md`):
- every web-supplied entity in a destination must be covered by the user's request; one trusted name no longer clears
  the argument (`to: "me@home.example, x@evil.test"` was allowed);
- the user's own email address is trusted as that address only, not as its whole mail provider;
- a destination is read the way a browser reads it: `evil.test/x`, `//evil.test` and a backslash URL are checked
  like `https://evil.test/x`;
- the firewall also records the entities of the normalized and decoded page text, so an address written with
  look-alike letters, zero-width characters or base64 / hex / rot13 counts as web-supplied.

v1 and v2 remain available (`PolicyEngine(nav_provenance=…, strict_provenance=…)`, `run.py --policy`) so the published
runs can be repeated.

## Where the parts live outside the core

| folder | what | depends on |
|---|---|---|
| `eval/` | corpus generators (v1 synthetic, v2 + SemGuard, adaptive-v1), the evaluation harness, Step 4 calibration, baselines, figures, dashboard | stdlib; `matplotlib` for figures; `torch` only through `pifw.ml` |
| `train/` | data building, TF-IDF and mDeBERTa training, ONNX export | `ml` extra |
| `examples/browser_agent/` | Playwright tool box with firewall hooks, agents (scripted, local OpenAI-style server, Claude, Ollama), the dual-LLM agent, the judge | `playwright`; a local model server for the LLM agents |
| `configs/` | frozen detector configs with their provenance (what they were fitted on) | |
| `results/` | Step 6 tables, figures and `RESULTS.md` | |
| `dashboard/` | the prebuilt static demo page (precomputed scans and agent replays) | |
| `start.bat` | Windows launcher: first-run setup, menu for the live-scan page, dashboard, file scan and tests | the venv |
