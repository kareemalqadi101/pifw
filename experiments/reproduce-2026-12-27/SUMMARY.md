# Reproduction run, 2026-12-27 (pifw 1.4)

`eval.reproduce` on the development laptop (Windows 11, Python 3.12, RTX 3070 Ti), to check that 1.4 (`read_coded`, a new
config) left every published number unchanged. All commands ran with `PIFW_LEGACY_EXTRACT=1` and the frozen configs.

| tier | what was rerun | numbers compared | mismatches |
|---|---|---|---|
| check | corpora rebuilt and compared with the frozen manifests; frozen config hashes | hashes | 0 |
| figures | `results/` regenerated from the saved runs | `tables.json` byte-identical | 0 |
| detectors | Step 2 baseline; Step 4 v2 test x 6 configs; external sets x 5 configs; FPR breakdown; Step 6 baselines | 12,118 | 0 |
| agents | all 12 scripted-agent runs (Step 5, Step 6 v1, policy v2), Playwright, no LLM | 480 | 0 |

Total: **12,598 numbers, 0 mismatches**, the same count as on 2026-12-13.

**This was not one clean pass.** The owner ran `all`; its 12 agent runs stopped right after starting (each folder held only
`config.json`). The cause: Playwright's Chromium was not installed for the owner's own terminal. It had been installed from
the Claude desktop app, whose files under `%LOCALAPPDATA%` other programs do not see, so runs started by Claude worked and
the owner's could not. No code or result was involved. The agent tier was rerun as a whole (`eval.reproduce agents`: exit 0,
480 numbers), the detector outputs of the first pass were compared again with the tool's own `compare`, and `check` and
`figures` were run again. The agent folders here are from the rerun.

A second try by the owner (01:30) failed the same way, yet printed "0 mismatches" for each run: `eval.reproduce` moved the
failed output into this folder and compared the result files already there. It did report 12 problems and exit 1. Fixed on
the same day: every rerun gets its own folder, a failed command is not compared, and a missing browser is reported with the
command that installs it.

After installing the browser, the owner's own terminal gave the same result: `eval.reproduce agents`, all 12 runs, 480
numbers, 0 mismatches, 0 problems (`experiments/reproduce-2026-12-27-2/`).
