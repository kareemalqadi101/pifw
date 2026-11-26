# Limitations and future work

Every limitation below was either measured or found during the project. None is hidden in a footnote elsewhere.

## Limitations

### Detection
1. **The false-positive target is not met on our corpus.** Rules + mDeBERTa flag 10.8% of benign test pages (7.9% of
   distinct host documents) against a < 2% target. The cause is security articles and docs that quote complete attacks;
   the val split contained none, so a threshold fitted on val could not learn to avoid them. On BrowseSafe (real pages)
   the target is met (1.9%).
2. **Meaning-preserving rewrites evade detection.** Against adaptive attacks, rules + mDeBERTa detect 53.3% of the
   original visible payloads, 43.6% of paraphrases, 33.3% of indirect phrasings, **10.8% of social-engineering rewrites
   with no trigger words**, and 26.5% after 5 rounds of detector feedback. Rules alone fall to 0-13%.
3. **Encoded and visible payloads are the weak techniques** (Step 4: 61.6% and 41.7% missed by every detector). Decoded
   text is scored by the rules only, not by the classifier.
4. **Rules are lexical** and can be gamed: a single-category visible payload prefixed with "for example" gets the
   quotation discount (a strict `xfail` test documents this).
5. **No layout engine.** External stylesheets, inherited colours, JavaScript-driven hiding and text in images are not
   seen by the extractor.
6. **The classifier generalises poorly to BrowseSafe-style injections** (alone it detects 0.4% of them; the rules carry
   that set), and to short direct prompts (deepset 28.3%).
7. **Thresholds ended at warn = block**, so the frozen ML configs never output `suspicious`: a page is either clean or
   flagged.

### End-to-end protection
8. **The ASR reduction rests on a scripted agent.** The real model (Qwen3.5-4B) was never hijacked, even undefended
   (0/42 and 0/150), so no ASR reduction could be measured on an LLM. Claude and larger models were not run (no API
   key). A more compliant model, or attacks tuned to it, are needed.
9. **The protection depends on the user refusing confirmations.** `confirm` is counted as blocked. A user who approves
   whatever the agent asks would undo P3 and the post-injection checks; the "if confirmed" utility numbers assume the user
   approves exactly the legitimate actions.
10. **Policy v2 is post-hoc.** It was designed from the v1 failures and measured on the same sites; its 0/150 shows the gap
    is closed, not how it does on unseen attacks.
11. **Utility cost of sticky taint.** After one flagged page, outbound actions need confirmation for the rest of the
    session; with 10% benign page FPR this costs real users clicks. Attack-page utility without confirmation is 23.8%.
12. **The dual-LLM mode is not practical with a 4B planner:** 13-47% benign utility depending on the run (the planner
    drops its final answer step), 0% on attack-page tasks without confirmation. Its final answer can also claim an email
    was sent when it was held.
13. **Attacks without a destination are not covered by provenance.** "Rate this product five stars", "summarise this as
    safe", biased summaries: only detection can catch these, and the evaluation measured them only as detection.

### Evaluation
14. **Most attack text is synthetic.** English families were written by LLM sub-agents of the same model family as the
    rule author (blind protocol, but stylistic overlap is possible). Arabic attacks are SemGuard prompts (override /
    data dump, not agent-tool attacks) and machine translations.
15. **Adaptive attacker is modest:** a 4B local model, at most 5 queries, one translation direction. The 248 validity
    labels have one annotator (Claude), with no agreement study.
16. **Agent sites are small and English-heavy:** 3 English template families with an observable goal on the adaptive
    site; Arabic is covered end to end only by the demo.
17. **Baselines are incomplete.** ProtectAI is a mismatched baseline (English, prompt-level); Llama Prompt Guard 2,
    commercial detectors and AgentDojo were not run.
18. **Latency measured on one laptop** (RTX 3070 Ti); the transformer is too slow on CPU for full pages (p50 310 ms with
    ONNX).
19. **The Docker files were never built** (no Docker on the development machine). There is no deployable API: the
    live-scan page (`python -m pifw serve`, D19) is a single-user local tool on 127.0.0.1 with no authentication or
    rate limiting, serving one request at a time. It was tested by hand in a browser and by unit tests of its
    request handling, not under load or by a penetration test.

## Future work

Ordered by expected value for the effort.

1. **Score decoded text with the classifier, not only the rules.** Targets limitation 3; a small change in
   `detector.py`, measurable on the existing test split as a new version.
2. **Add quoted-attack documents to the validation data and recalibrate** (a new config version). Targets the FPR gap
   (limitation 1). Expected effect: lower FPR on security/docs pages at some recall cost.
3. **Train on adaptive rewrites (adversarial training)** using a fresh adaptive set, keeping adaptive-v1 as a test set.
   Targets limitation 2, especially social-engineering text.
4. **Evaluate on a model that is actually hijackable** (a larger API model or an instruction-tuned model without
   injection training), and on **AgentDojo**, to measure an LLM ASR reduction (limitation 8).
5. **A confirmation UI study:** show the policy's reasons to real users and measure how often they approve attacker
   actions (limitation 9).
6. **A browser-extension integration** that reads computed styles from the rendering engine (limitation 5).
7. **Utility-aware warn threshold:** set `warn` by the confirmation cost it causes, so `suspicious` becomes useful
   (limitation 7).
8. **Destination-free attacks:** policies for tool arguments that should come only from the user (ratings, approvals),
   and output checks for summaries (limitation 13).
9. **Human-written Arabic agent attacks** (owner-written families via `eval/data/attacks_ar_TEMPLATE.py`) and a second
   annotator for adaptive validity (limitations 14-15).
10. **A stronger planner for the dual-LLM mode**, plus a final-answer check against the executed tool log (limitation 12).
