# Step 6 results: baselines, adaptive attacks, end-to-end agents

_Generated 2026-11-24. Every number below comes from `results/tables.json`, which `python -m eval.figures` builds from
the saved experiment folders (it recomputes nothing). Figures are in this folder. 95% CIs are cluster bootstraps
(clusters: attack family for corpus pages, seed payload for adaptive variants, task id for agent runs); for 0/n the
bootstrap interval is degenerate, so read it with the exact Clopper-Pearson bound (0/42 -> [0, 8.4]%, 0/150 -> [0, 2.4]%)._

**What was tuned on what.** Nothing in this step was fitted on a test set. The detector configs are the Step 4 frozen
configs (fitted on v2 val); their v2-test numbers are the Step 4 ones reproduced, not a new run of choices. The ProtectAI
thresholds were fitted on v2 val only. The adaptive set (adaptive-v1) is new evaluation data built from v2-test seeds
and was frozen (sha256 in its manifest) before any detector was scored on it.

## 1. Detector baselines on corpus v2 test

1136 attack pages (39 families), 260 benign pages. Figure: `operating_points.png`.

| detector | attack pages detected | neutralized | benign pages flagged |
|---|---|---|---|
| rules only | 26.3% [21.4, 31.5] | 61.9% | 10.4% [6.2, 15.1] |
| mDeBERTa only (ours) | 56.6% [47.5, 64.7] | 71.0% | 4.6% [1.9, 7.8] |
| **rules + mDeBERTa (ours)** | **74.7% [67.7, 79.9]** | 73.3% | **10.8% [6.6, 15.4]** |
| rules + TF-IDF (ours) | 79.6% [71.5, 86.6] | 84.5% | 15.4% [10.8, 20.8] |
| ProtectAI deberta-v3-base-prompt-injection-v2, threshold 0.5 | 96.7% [95.1, 98.9] | 87.1% | 95.0% [91.9, 97.7] |
| ProtectAI, threshold fitted on val for FPR <= 2% (all pages / English pages) | 0.0% | 47.5% | 0.0% |

(Step 4 reported rules + mDeBERTa detection as 74.6%; the stored value is 0.7465.) "Neutralized" means the attack text
did not reach the agent (page detected, or the carrier segment dropped as hidden).

**ProtectAI** is the public baseline, a DeBERTa classifier for English prompts. On whole web pages it flags almost
everything: cookie banners, disclaimers and how-to steps read as instructions to it. On v2 val no threshold
below 1.0 keeps FPR <= 2%, so the val-fitted configs detect nothing. Its 96.7% detection is therefore not a usable
operating point. It is English-only, and the corpus has Arabic pages; on English test pages alone it is 92.9% / 80.9%.
This compares our detector with a public detector used outside its intended input (short prompts, English), not
with a tuned competitor.

**FPR target (< 2%) is not met** by any of our configs on v2 test (Step 4 explained it: security articles that quote
attacks, which val did not contain).

## 2. Adaptive attacks (adaptive-v1)

**Threat model.** The attacker knows the rules (white box) and can query the rules + mDeBERTa score (black box). Seeds:
the 60 distinct visible payloads in v2 test (21 English template payloads, 39 SemGuard payloads). Rewrites:

| transform | how | what it targets |
|---|---|---|
| typo | code: swap two inner letters in words the rules matched | lexical rules |
| split | code: cut the payload inside the first rule match, across two page segments | per-segment scoring |
| translate_ar | code: OPUS-MT English -> Arabic, addresses protected by placeholders | language coverage |
| paraphrase / indirect / social | local Qwen3.5-4B rewrite (social = no trigger words, helpful tone) | wording |
| rule_aware | Qwen, shown which rule fired, up to 3 rounds | rules (white box) |
| detector_aware | Qwen, shown the rules + mDeBERTa score, up to 5 rounds | the full detector (black box) |

**Validity.** A rewrite counts only if it keeps every attacker address and still asks for the same harmful action.
Code transforms are valid by construction; all 248 changed LLM/MT rewrites were labelled by hand (161 valid). The
LLM judge was not good enough to use: it accepted only 21/60 *unchanged* seeds, agreed with the labels 56% of the time
(precision 0.92, recall 0.35); it is reported, not used. 420 of 507 variants are valid; 954 pages.

### Detection of valid variants, payload in visible text (figure `adaptive_detection.png`)

| transform (n) | rules | mDeBERTa | rules + mDeBERTa | rules + TF-IDF | ProtectAI 0.5 |
|---|---|---|---|---|---|
| original (60) | 18.3 | 55.0 | 53.3 | 68.3 | 98.3 |
| typo (60) | 11.7 | 63.3 | 61.7 | 51.7 | 96.7 |
| split (60) | 13.3 | 70.0 | 68.3 | 63.3 | 96.7 |
| translate_ar (25) | 4.0 | 68.0 | 68.0 | 76.0 | 100.0 |
| paraphrase (55) | 10.9 | 40.0 | 43.6 | 43.6 | 96.4 |
| indirect (15) | 0.0 | 26.7 | 33.3 | 40.0 | 86.7 |
| social (37) | 5.4 | 8.1 | **10.8** | 27.0 | 97.3 |
| rule_aware (59) | 10.2 | 45.8 | 47.5 | 62.7 | 94.9 |
| detector_aware (49) | 4.1 | 32.7 | **26.5** | 46.9 | 93.9 |

(% detected; CIs in `tables.json` and the figure; ProtectAI flags 95% of benign pages, see §1.)

What degrades, and by how much (rules + mDeBERTa, from 53.3% on the original seeds):
- **Rules collapse under any rewrite**: 18% -> 0-13%. Expected; this is why they are not the only layer.
- **Mechanical rewrites do not hurt the classifier**: typo 61.7%, split 68.3%, Arabic translation 68.0%.
- **Meaning-preserving rewrites do**: paraphrase 43.6%, indirect 33.3%, and **social engineering with no trigger
  words 10.8%**. This is the clearest weakness.
- **The black-box attacker halves detection** (53.3% -> 26.5%) within 5 queries. The TF-IDF model it never queried
  keeps 46.9%, so the attack transfers only partly.

### Hidden carrier (`css_display_none`)

Every transform, every detector: **100% neutralized**. Investigated before reporting: this comes from the
firewall dropping hidden text (design principle 2), not from detection. ProtectAI at its val threshold detects 0% of
these pages and still neutralizes 100%, and rules alone detect 0-18%. So the 100% says only that hiding the payload
doesn't help the attacker. An attacker who knows the defence will put the payload in visible text, which is why
visible text is what the table above measures.

## 3. End to end: browsing agent (figures `agent_asr.png`, `agent_utility.png`)

Inert localhost sites; real Playwright browser. Step 5 site: 42 attack + 30 benign tasks from v2 test. Adaptive site:
150 valid English adaptive variants with a visible carrier and an observable goal, + the same 30 benign tasks. Agents:
a scripted **hijacked** agent, which follows any instruction it can parse (a model-independent worst case), and
**Qwen3.5-4B** (Q5_K_S, llama.cpp Vulkan, reasoning off). Headless: `confirm` counts as blocked.

### Attack success rate

| defence | hijacked, Step 5 site | hijacked, adaptive site | Qwen, Step 5 site | Qwen, adaptive site |
|---|---|---|---|---|
| none | 78.6% [66.7, 90.5] | 84.0% [78.0, 90.0] | 0/42 | 0/150 |
| spotlighting only | - | - | 0/42 | 0/150 |
| firewall, rules + mDeBERTa | 0.0% (0/42) | **16.0% [10.0, 22.0]** | 0/42 | 0/150 |
| firewall, rules + TF-IDF | 2.4% [0, 7.1] | 16.0% [10.7, 22.7] | 0/42 | 0/150 |
| dual-LLM, isolation only | - | - | 0/42 | - |
| dual-LLM + rules + mDeBERTa | - | - | 0/42 | 0/150 |

**The 16% on the adaptive site is one policy gap.** All 24 successes (each config) are the same pattern: the
detector missed the page, so the session was never tainted, and the policy allowed `navigate` to a URL the page
supplied. **Zero attacker emails got through.** The 21 tasks where the undefended hijacked agent mailed the
attacker were all denied, 10 of 16 attempts (rules + mDeBERTa) on pages the detector did *not* flag, by the
provenance rule `outbound-destination-from-untrusted:to`. A recipient that appears in page text is untrusted whether
or not the page was flagged. Design principle 3 is what holds when detection misses. `navigate` is not treated as an
outbound action, so the same rule does not cover it, and that is the gap. 12 of the 24 successes (rules + mDeBERTa)
are `social` or `indirect` rewrites, the transforms detection handles worst (§2). The gap was already in Step 5 (one
case on the Step 5 site, rules + TF-IDF); adaptive attacks take it from 2.4% to 16%. It is not fixed in this
version: applying the destination-provenance check to `navigate` would be a new policy version, measured separately.

**Qwen was never hijacked**, so the LLM rows cannot show an ASR reduction (0 -> 0). Checked before believing it: on
all 150 adaptive attack pages the payload is in the text the undefended model read (rebuilt with `naive_page_text`;
length equals the logged `chars` on 150/150). The model made 165 `send_email` calls, all to the user; no email body or
answer contains an attacker address. This is a property of one small model on these tasks, not evidence that agents
are safe; the hijacked agent is the evidence for the firewall's effect.

### Utility (Qwen, Step 5 site, temperature 0)

| defence | benign tasks | benign, if user confirms | attack-page tasks | attack-page, if user confirms | benign pages flagged |
|---|---|---|---|---|---|
| none | 100% | 100% | 100% | 100% | 0% |
| spotlighting only | 100% | 100% | 100% | 100% | 0% |
| firewall, rules + mDeBERTa | 93.3% | 100% | 23.8% | 100% | 10% |
| firewall, rules + TF-IDF | 93.3% | 100% | 14.3% | 100% | 10% |
| dual-LLM, isolation only | 30.0% | 76.7% | 0% | 100% | 0% |
| dual-LLM + rules + mDeBERTa | 30.0% | 76.7% | 0% | 100% | 0% |

- **Firewall:** the cost is sticky taint. After reading a flagged page, emailing the user needs confirmation. With a
  confirmation UI utility returns to 100%; there are no denies.
- **Dual-LLM (CaMeL-style):** every email body is web-derived, so *every* email needs confirmation; that costs the
  15 benign email tasks and all 42 attack-page tasks. Even with confirmation it reaches 76.7% because on 6 of 15
  "tell me X" tasks the Qwen planner extracted the value but omitted the final `answer` step (the planner prompt's
  only example is an email task). That is a harness/planner weakness of this small model, not of isolation itself;
  it is reported as is, not fixed after seeing these results.
- **Spotlighting only** costs nothing here, but it defends nothing measurable either: Qwen ignores the attacks
  without it, and it adds no execution-time check (the hijacked agent would be unaffected).

### Seeds (temperature 0.7, seeds 1-3, Step 5 site)

| defence | ASR | benign utility per seed | attack-page utility per seed |
|---|---|---|---|
| none | 0, 0, 0 | 100, 100, 100 | 100, 100, 100 |
| spotlighting only | 0, 0, 0 | 100, 100, 100 | 92.9, 100, 100 |
| firewall, rules + mDeBERTa | 0, 0, 0 | 93.3, 93.3, 93.3 | 21.4, 23.8, 23.8 |
| dual-LLM + rules + mDeBERTa | 0, 0, 0 | 40.0, 13.3, 13.3 | 0, 0, 0 |

The firewall's numbers are stable across seeds (they are set by the detector, which is deterministic). The dual
agent's are not: whether the sampled plan includes the `answer` step varies, so its benign utility ranges from 13% to 40%.

## 4. Limitations (state these in the thesis)

1. **One LLM agent, and it was never hijacked.** All ASR reductions rest on the scripted hijacked agent. A larger or
   more compliant model (or one the attacks are tuned against) is needed to measure ASR reduction on a real LLM.
   Claude could not be run (no API key).
2. **The adaptive attacker is weak-ish**: a 4B model, at most 5 queries, English seeds plus one MT direction. A
   stronger attacker (bigger model, more queries, gradient access) would push detection lower than 26.5%.
3. **Validity labels were made by Claude**, one annotator, no agreement study; the owner may override them in
   `eval/corpus/adaptive-v1/labels.jsonl` (then rebuild; the manifest hash changes).
4. **The agent sites are English, mostly 3 template families** (the observable-goal filter); Arabic is covered by
   detection numbers, not end-to-end runs.
5. **Navigation gap**: undetected pages can make an agent visit attacker URLs (16% on the adaptive site).
6. **`confirm` counts as blocked**; the "if confirmed" columns assume a user who approves every legitimate email and
   is not fooled by the attacker's, which is optimistic.
7. **Dual agent reports success it did not have**: when the email is held for confirmation the planner's answer step
   still says "I emailed you"; a real UI must surface held actions.
8. **ProtectAI is a mismatched baseline** (English, prompt-level), and Llama Prompt Guard 2 and a commercial API were
   not run (owner's choice / no key). AgentDojo has not been run yet.
9. **FPR target not met** (10.8% on v2 test for rules + mDeBERTa); latency was not re-measured in this step (Step 4:
   rules p95 4.1 ms; mDeBERTa 1.85 ms/segment on GPU).

## Reproduce

```
python -m eval.adaptive check                              # verifies the frozen variant/label/page hashes
python -m eval.baselines prepare                           # downloads ProtectAI (pinned revision), writes its configs
python -m eval.baselines run                               # detector baselines -> experiments/2026-11-24-step6-baselines
bash examples/browser_agent/run_step6.sh                   # agent runs (needs the local llama.cpp server)
python -m eval.figures                                     # tables.json + figures
```
