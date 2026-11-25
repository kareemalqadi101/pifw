# Reproduction run, 2026-11-25 (v1.0.0)

`python -m eval.reproduce check`, `figures`, `detectors`, `agents` on the development laptop (Windows 11, Python 3.12.10,
RTX 3070 Ti, `requirements-lock.txt`). Every rerun folder is here; each was compared with its committed reference.

| tier | what was rerun | numbers compared | mismatches |
|---|---|---|---|
| check | corpus v1 and v2 regenerated bit-for-bit; adaptive-v1 pages rebuilt from variants + labels; frozen config hashes | hashes | 0 |
| figures | `results/` regenerated from the saved runs | `tables.json` byte-identical | 0 |
| detectors | Step 2 rules baseline (v1 test); Step 4 v2 test x 6 configs; external sets x 5 configs; FPR breakdown; Step 6 baselines incl. ProtectAI and adaptive-v1 | 12,118 | 0 |
| agents | all 12 scripted-agent runs (Step 5, Step 6 v1, policy v2), Playwright, no LLM | 480 | 0 |

Total: **12,598 reproducible numbers regenerated, 0 mismatches.** Timing, dates and token usage are excluded (not
reproducible).

One comparator fix during the run: the agent runner gained a `harness_failures` field after the reference runs, so
the first agent comparison reported 12 "mismatches" that were only that new key (value 0, absent in the reference).
The comparator now ignores keys that exist only in the new output; a value missing from the new output still
fails (`tests/test_reproduce.py`). The 480 agent numbers above are the recomparison of the same rerun folders.

Not rerun (not deterministic, hours): classifier training, Step 4 refreeze, adaptive-v1 generation, local-LLM agent
runs, latency (`python -m eval.reproduce full` lists them).
