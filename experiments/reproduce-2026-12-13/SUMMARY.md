# Reproduction run, 2026-12-13 (after the 1.3 review fixes)

`python -m eval.reproduce all` on the development laptop (Windows 11, Python 3.12, RTX 3070 Ti,
`requirements-lock.txt`), run after the extractor, policy, harness and reproduce-tool fixes of pifw 1.3
(`docs/REVIEW-1.3.md`). Every rerun folder is here; each was compared with its committed reference.

**Why it matters:** 1.3 changes how pages are extracted and how the policy decides. The published numbers were made
with extractor v1 and policy v1/v2, which stay selectable. This run shows that with those settings every published
number still comes out exactly.

| tier | what was rerun | numbers compared | mismatches |
|---|---|---|---|
| check | corpus v1 regenerated in memory; corpus v2 and the adaptive-v1 pages rebuilt, and the rebuilt manifests compared byte for byte with the frozen ones; frozen config hashes | hashes | 0 |
| figures | `results/` regenerated from the saved runs | `tables.json` byte-identical | 0 |
| detectors | Step 2 rules baseline (v1 test); Step 4 v2 test x 6 configs; external sets x 5 configs; FPR breakdown; Step 6 baselines incl. ProtectAI and adaptive-v1 | 12,118 | 0 |
| agents | all 12 scripted-agent runs (Step 5, Step 6 v1, policy v2), Playwright, no LLM | 480 | 0 |

Total: **12,598 reproducible numbers regenerated, 0 mismatches, 0 problems.** Timing, dates and token usage are
excluded (not reproducible).

How this run differs from the earlier ones (2026-11-25, 2026-11-29):

- Every command ran with `PIFW_LEGACY_EXTRACT=1` (extractor v1) and named its policy version (`--policy v1` / `v2`).
- The tool itself is stricter. A command that exits with any error now counts as a problem (exit code 1 used to be
  accepted, so a crashed step could pass). NaN no longer matches a number. A rebuild that changes a frozen manifest
  is reported. A rerun that writes nothing is reported.

After this run, `results/tables.json` was regenerated once more for a correction: the three-seed "sd" now uses the
sample formula (three values change: 0.0337 → 0.0412, 0.0112 → 0.0137, 0.1257 → 0.154). No report quotes them.

Not rerun (not deterministic, hours): classifier training, Step 4 refreeze, adaptive-v1 generation, local-LLM agent
runs, latency (`python -m eval.reproduce full` lists them). The page guard's own runs (v1.2) are not part of this
tool.
