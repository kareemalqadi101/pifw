"""Build a :class:`~pifw.firewall.Firewall` from a frozen JSON config (thresholds, fusion, calibrated classifier).

Configs live in ``configs/*.json`` and are written by ``eval/step4.py`` from validation data only. Paths inside a config
are relative to the config file. Example::

    {"name": "rules+mdeberta", "thresholds": {"warn": 0.62, "block": 0.91},
     "fusion": {"kind": "stack", "weights": {"bias": -4.1, "rule": 5.3, "ml_logit": 0.9, "hidden": 0.4}, "missing_p": 0.01},
     "classifier": {"type": "transformer", "path": "../models/mdeberta-v3h-r0/final",
                    "calibration": {"kind": "temperature", "temperature": 2.1}},
     "firewall": {"drop_hidden": true, "block_on_injection": false},
     "guard": {"url": "http://127.0.0.1:8081", "format": "v2", "timeout": 120}}

``read_coded`` (optional, 1.4) lets the classifier read decoded base64 / hex values instead of the raw characters.
``guard`` (optional, v1.2) attaches the LLM page guard (:mod:`pifw.guard`); the environment variable ``PIFW_GUARD_URL``
overrides its ``url`` and ``PIFW_GUARD_LORA`` its ``lora`` (adapter index on a server shared with the agent model). Only the standard library is used here; a transformer classifier still needs the ``ml`` extra
when it is loaded.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from .detector import BLOCK_T, WARN_T, Detector, Fusion
from .firewall import Firewall

FIREWALL_KEYS = {"drop_hidden", "block_on_injection", "strict", "nav_provenance", "strict_provenance"}
GUARD_KEYS = {"url", "format", "timeout", "lora", "early_stop", "adapter", "note"}   # adapter / note: recorded, not used


def load_classifier(spec: dict[str, Any] | None, base_dir: Path) -> Any:
    """Classifier described by ``spec`` (``None`` -> no classifier), wrapped in its calibration."""
    if not spec:
        return None
    from .ml import CalibratedClassifier, TfidfClassifier, TransformerClassifier
    path = (base_dir / spec["path"]).resolve()
    kind = spec.get("type")
    if kind == "tfidf":
        clf: Any = TfidfClassifier(path)
    elif kind == "transformer":
        clf = TransformerClassifier(path, device=spec.get("device", "auto"), backend=spec.get("backend", "auto"),
                                    batch_size=int(spec.get("batch_size", 32)))
    else:
        raise ValueError(f"unknown classifier type {kind!r}")
    cal = spec.get("calibration") or {"kind": "none"}
    return CalibratedClassifier(clf, kind=cal.get("kind", "none"), temperature=float(cal.get("temperature", 1.0)),
                                a=float(cal.get("a", 1.0)), b=float(cal.get("b", 0.0)))


def load_guard(spec: dict[str, Any] | None) -> Any:
    """Page guard described by ``spec`` (``None`` -> no guard). ``PIFW_GUARD_URL`` overrides ``spec["url"]`` and
    ``PIFW_GUARD_LORA`` (an adapter index, or empty for none) overrides ``spec["lora"]``: the same frozen config
    then works with a dedicated guard server and with one server shared with the agent model."""
    if not spec:
        return None
    unknown = set(spec) - GUARD_KEYS
    if unknown:
        raise ValueError(f"unknown guard options {sorted(unknown)}")
    from .guard import PageGuard
    lora = os.environ["PIFW_GUARD_LORA"] if "PIFW_GUARD_LORA" in os.environ else spec.get("lora")
    return PageGuard(url=os.environ.get("PIFW_GUARD_URL") or spec.get("url", "http://127.0.0.1:8081"),
                     fmt=spec.get("format", "v2"), timeout=float(spec.get("timeout", 120)),
                     lora=None if lora in (None, "") else int(lora), early_stop=bool(spec.get("early_stop", True)))


def detector_from_dict(cfg: dict[str, Any], base_dir: Path = Path(".")) -> Detector:
    """Detector with the config's thresholds, fusion and classifier."""
    th = cfg.get("thresholds", {})
    return Detector(classifier=load_classifier(cfg.get("classifier"), base_dir),
                    fusion=Fusion.from_dict(cfg.get("fusion", {})),
                    warn_t=float(th.get("warn", WARN_T)), block_t=float(th.get("block", BLOCK_T)),
                    read_coded=bool(cfg.get("read_coded", False)))


def firewall_from_dict(cfg: dict[str, Any], base_dir: Path = Path("."), detector: Detector | None = None) -> Firewall:
    """Firewall from an already-parsed config. Pass ``detector`` to share one loaded model between firewalls."""
    fw_opts = cfg.get("firewall", {})
    unknown = set(fw_opts) - FIREWALL_KEYS
    if unknown:
        raise ValueError(f"unknown firewall options {sorted(unknown)}")
    return Firewall(detector=detector or detector_from_dict(cfg, base_dir), guard=load_guard(cfg.get("guard")), **fw_opts)


def read_config(path: str | Path) -> dict[str, Any]:
    """Parse a config file (UTF-8 JSON)."""
    return json.loads(Path(path).read_text(encoding="utf-8"))


def load(path: str | Path) -> Firewall:
    """``Firewall.from_config`` implementation."""
    p = Path(path)
    return firewall_from_dict(read_config(p), p.parent)
