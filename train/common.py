"""Shared helpers for the training scripts: YAML configs, training rows, experiment folders."""
from __future__ import annotations

import datetime as _dt
import json
import random
import shutil
from pathlib import Path
from typing import Any

from train.data import ROOT, read_jsonl


def load_config(path: Path) -> dict[str, Any]:
    """Read a YAML config (PyYAML is part of the ``ml`` extra)."""
    import yaml
    with open(path, encoding="utf-8") as f:
        cfg = yaml.safe_load(f)
    cfg["_config_path"] = str(path)
    return cfg


def training_rows(cfg: dict[str, Any]) -> list[dict[str, Any]]:
    """Base ``train.jsonl`` plus every file in ``extra_train`` (MT Arabic, MIL pseudo-labels), de-duplicated by text;
    a row with ``repeat = k`` is then included k times."""
    data = ROOT / cfg["data"]
    rows = read_jsonl(data / "train.jsonl")
    for extra in cfg.get("extra_train", []) or []:
        rows += read_jsonl(ROOT / extra)
    seen: dict[str, dict[str, Any]] = {}
    for r in rows:
        if r["text"] not in seen or r["label"] > seen[r["text"]]["label"]:
            seen[r["text"]] = r
    out = [r for r in seen.values() for _ in range(int(r.get("repeat", 1)))]   # repeated benign chrome, capped
    random.Random(cfg.get("seed", 0)).shuffle(out)
    return out


def experiment_dir(cfg: dict[str, Any]) -> Path:
    """``experiments/<date>-<name>/`` with a copy of the config."""
    d = ROOT / "experiments" / f"{_dt.date.today().isoformat()}-{cfg['name']}"
    d.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(cfg["_config_path"], d / "config.yaml")
    return d


def source_counts(rows: list[dict[str, Any]]) -> dict[str, int]:
    """``{"source:label": n}`` for the experiment record."""
    c: dict[str, int] = {}
    for r in rows:
        k = f"{r['source']}:{r['label']}"
        c[k] = c.get(k, 0) + 1
    return dict(sorted(c.items()))


def write_json(obj: Any, path: Path) -> None:
    """Pretty JSON, UTF-8."""
    path.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
