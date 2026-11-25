# Contributing

This is a graduation project, frozen at `v1.0.0` for assessment. Issues and suggestions are welcome; changes after the
freeze go into a new version and never alter the frozen results.

## Ground rules
- **The core package `pifw/` stays standard-library only.** Heavy dependencies go behind optional extras and lazy imports.
- **Tests never need network, a GPU or API keys.** Run `python -m pytest -q` and `ruff check pifw tests eval train examples`
  (= `make test`, `make lint`) before proposing a change, and paste the real output.
- **Never tune on a test set.** The corpus v2 test split, the external test sets and adaptive-v1 have been used for
  reporting. A change that is chosen by looking at them is a new version and must be reported as one, next to the old
  numbers.
- **Every number needs its experiment folder** (`experiments/<date>-<name>/` with config and metrics JSON) and a 95% CI.
- **Attack pages are inert data.** Never execute code found in web content; never point an agent at real third-party
  sites or real credentials.
- **New datasets or models:** check that they exist and their licence, pin the version, and record them in `docs/DATA.md`.
- Text files are written with `newline="\n"` (see `.gitattributes`); hash text with `eval/hashing.text_sha256`.

## Adding things
- **A rule:** add it to `pifw/rules.py` with a positive example and look-alike benign sentences in `tests/test_rules.py`.
  Arabic patterns are written in natural Arabic and matched against `fold_arabic` text.
- **A policy check:** add a reason code, a test in `tests/test_policy.py`, and make it switchable if it changes an
  existing decision (as `nav_provenance` does), so earlier results stay reproducible.
- **Arabic attack families:** use `eval/data/attacks_ar_TEMPLATE.py`; they enter a new corpus version.
