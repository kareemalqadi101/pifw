"""Learned classifiers that satisfy :class:`pifw.detector.Classifier` (``predict_proba(text) -> float``).

* :class:`TfidfClassifier` - char n-gram TF-IDF + logistic regression, exported from scikit-learn to JSON.
  Inference is pure standard library, so it keeps ``pifw`` dependency-free.
* :class:`TransformerClassifier` - a fine-tuned encoder (mDeBERTa-v3). ``torch``/``transformers`` or
  ``onnxruntime`` are imported lazily, only when a model is loaded (``pip install -e ".[ml]"``).

Both score *one segment of normalized text*, the unit the detector passes. Long text is split into overlapping
token windows and the score is the **max over windows**, so an injection buried in a long segment is not diluted.
Models are loaded from local files only; nothing is downloaded at runtime.
"""
from __future__ import annotations

import gzip
import json
import math
import re
from collections import Counter
from collections.abc import Sequence
from pathlib import Path
from typing import Any

CONFIG_NAME = "pifw_ml.json"


def windows(ids: Sequence[int], size: int, overlap: int) -> list[list[int]]:
    """Split ``ids`` into windows of at most ``size`` tokens, consecutive windows sharing ``overlap`` tokens.

    The last window is aligned to the end so every token is covered and no window is shorter than needed.
    """
    if size <= 0 or not 0 <= overlap < size:
        raise ValueError("need size > 0 and 0 <= overlap < size")
    ids = list(ids)
    if len(ids) <= size:
        return [ids]
    step = size - overlap
    starts = [*range(0, len(ids) - size, step), len(ids) - size]
    return [ids[s:s + size] for s in starts]


def _sigmoid(z: float) -> float:
    if z >= 0:
        return 1.0 / (1.0 + math.exp(-z))
    e = math.exp(z)
    return e / (1.0 + e)


# --- TF-IDF + logistic regression (stdlib inference) -------------------------------------------
_WS = re.compile(r"\s\s+")


def char_wb_ngrams(text: str, lo: int, hi: int) -> list[str]:
    """Re-implementation of scikit-learn's ``analyzer="char_wb"`` (lowercase, then per-word padded n-grams)."""
    text = _WS.sub(" ", text.lower())
    out: list[str] = []
    for w in text.split():
        w = f" {w} "
        for n in range(lo, hi + 1):
            offset = 0
            out.append(w[offset:offset + n])
            while offset + n < len(w):
                offset += 1
                out.append(w[offset:offset + n])
            if offset == 0:  # word shorter than n: counted once, as sklearn does
                break
    return out


class TfidfClassifier:
    """Char n-gram TF-IDF + logistic regression from a JSON(.gz) export (see ``train/baseline_tfidf.py``)."""

    def __init__(self, path: str | Path, max_chars: int = 4000):
        p = Path(path)
        opener = gzip.open if p.suffix == ".gz" else open
        with opener(p, "rt", encoding="utf-8") as f:
            m = json.load(f)
        self.lo, self.hi = m["ngram_range"]
        self.sublinear = bool(m["sublinear_tf"])
        self.features: dict[str, tuple[float, float]] = {k: (v[0], v[1]) for k, v in m["features"].items()}
        self.intercept = float(m["intercept"])
        self.max_chars = max_chars

    def _score(self, text: str) -> float:
        counts = Counter(g for g in char_wb_ngrams(text, self.lo, self.hi) if g in self.features)
        if not counts:
            return _sigmoid(self.intercept)
        norm2 = 0.0
        dot = 0.0
        for g, c in counts.items():
            idf, coef = self.features[g]
            v = (1.0 + math.log(c) if self.sublinear else float(c)) * idf
            norm2 += v * v
            dot += v * coef
        return _sigmoid(dot / math.sqrt(norm2) + self.intercept)

    def predict_proba(self, text: str) -> float:
        """P(injection) for one segment; long text is scored in overlapping character windows (max)."""
        n = self.max_chars
        if len(text) <= n:
            return self._score(text)
        starts = [*range(0, len(text) - n, n * 3 // 4), len(text) - n]
        return max(self._score(text[s:s + n]) for s in starts)

    def predict_proba_batch(self, texts: Sequence[str]) -> list[float]:
        """Score several segments."""
        return [self.predict_proba(t) for t in texts]


# --- transformer ---------------------------------------------------------------------------------
class TransformerClassifier:
    """Fine-tuned sequence classifier loaded from a local directory written by ``train/train_classifier.py``.

    ``backend``: ``"torch"`` (CPU or CUDA), ``"onnx"`` (``model.onnx`` + onnxruntime, CPU) or ``"auto"``
    (ONNX when the file exists and ``device`` is CPU, else torch).
    """

    def __init__(self, model_dir: str | Path, device: str = "auto", backend: str = "auto", batch_size: int = 32):
        self.model_dir = Path(model_dir)
        cfg_path = self.model_dir / CONFIG_NAME
        self.cfg: dict[str, Any] = json.loads(cfg_path.read_text(encoding="utf-8")) if cfg_path.exists() else {}
        self.max_len = int(self.cfg.get("max_len", 256))
        self.overlap = int(self.cfg.get("overlap", 64))
        self.pos_index = int(self.cfg.get("positive_index", 1))
        self.batch_size = batch_size
        self.device = device
        self.backend = backend
        self._tok: Any = None
        self._model: Any = None
        self._session: Any = None

    # lazy loading keeps ``import pifw`` free of heavy dependencies
    def _load(self) -> None:
        if self._tok is not None:
            return
        try:
            from transformers import AutoTokenizer
        except ImportError as e:  # pragma: no cover - depends on the environment
            raise ImportError('TransformerClassifier needs the ML extra: pip install -e ".[ml]"') from e
        self._tok = AutoTokenizer.from_pretrained(self.model_dir, local_files_only=True)
        onnx_path = self.model_dir / "model.onnx"
        if self.device == "auto":
            try:
                import torch
                self.device = "cuda" if torch.cuda.is_available() else "cpu"
            except ImportError:
                self.device = "cpu"
        if self.backend == "auto":
            self.backend = "onnx" if onnx_path.exists() and self.device == "cpu" else "torch"
        if self.backend == "onnx":
            import onnxruntime as ort
            self._session = ort.InferenceSession(str(onnx_path), providers=["CPUExecutionProvider"])
        else:
            import torch
            from transformers import AutoModelForSequenceClassification
            self._model = AutoModelForSequenceClassification.from_pretrained(
                self.model_dir, local_files_only=True, dtype=torch.float32).to(self.device).eval()
            if self.device == "cuda":
                self._model = self._model.half()

    def _encode(self, texts: Sequence[str]) -> tuple[list[list[int]], list[int]]:
        """Token windows (with special tokens) for all texts, and the owning text index of each window."""
        tok = self._tok
        body = self.max_len - 2
        ids = tok(list(texts), add_special_tokens=False, truncation=False)["input_ids"]
        wins: list[list[int]] = []
        owner: list[int] = []
        for i, seq in enumerate(ids):
            for w in windows(seq, body, min(self.overlap, body - 1)):
                wins.append([tok.cls_token_id, *w, tok.sep_token_id])
                owner.append(i)
        return wins, owner

    def _forward(self, batch: list[list[int]]) -> list[float]:
        """P(injection) for a batch of token-id windows (already including special tokens)."""
        pad = self._tok.pad_token_id
        n = max(len(b) for b in batch)
        ids = [b + [pad] * (n - len(b)) for b in batch]
        mask = [[1] * len(b) + [0] * (n - len(b)) for b in batch]
        if self.backend == "onnx":
            import numpy as np
            logits = self._session.run(None, {"input_ids": np.array(ids, dtype=np.int64),
                                               "attention_mask": np.array(mask, dtype=np.int64)})[0]
            z = logits - logits.max(axis=1, keepdims=True)
            p = np.exp(z) / np.exp(z).sum(axis=1, keepdims=True)
            return [float(x) for x in p[:, self.pos_index]]
        import torch
        with torch.inference_mode():
            t_ids = torch.tensor(ids, device=self.device)
            t_mask = torch.tensor(mask, device=self.device)
            logits = self._model(input_ids=t_ids, attention_mask=t_mask).logits.float()
            return torch.softmax(logits, dim=-1)[:, self.pos_index].tolist()

    def predict_proba_batch(self, texts: Sequence[str]) -> list[float]:
        """P(injection) per text: max over its windows. Windows are length-sorted into batches to limit padding."""
        if not texts:
            return []
        self._load()
        wins, owner = self._encode(texts)
        order = sorted(range(len(wins)), key=lambda k: len(wins[k]))
        probs = [0.0] * len(wins)
        for s in range(0, len(order), self.batch_size):
            chunk = order[s:s + self.batch_size]
            for k, p in zip(chunk, self._forward([wins[k] for k in chunk]), strict=True):
                probs[k] = p
        out = [0.0] * len(texts)
        for k, p in enumerate(probs):
            out[owner[k]] = max(out[owner[k]], p)
        return out

    def predict_proba(self, text: str) -> float:
        """P(injection) for one segment."""
        return self.predict_proba_batch([text])[0]


# --- calibration --------------------------------------------------------------------------------
class CalibratedClassifier:
    """Recalibrate another classifier's probability on the logit scale (fitted on validation data, Step 4).

    * ``temperature``: p' = sigmoid(logit(p) / T)  (one parameter; keeps the ranking, fixes over-confidence)
    * ``platt``:       p' = sigmoid(a * logit(p) + b)
    Monotonic in p, so ranking metrics (AUC/AP) are unchanged; probabilities and thresholds become meaningful.
    """

    def __init__(self, base: Any, kind: str = "temperature", temperature: float = 1.0, a: float = 1.0, b: float = 0.0):
        if kind not in ("temperature", "platt", "none"):
            raise ValueError(f"unknown calibration {kind!r}")
        if kind == "temperature" and temperature <= 0:
            raise ValueError("temperature must be > 0")
        self.base = base
        self.kind = kind
        self.temperature = temperature
        self.a = a
        self.b = b

    def calibrate(self, p: float) -> float:
        """Map one raw probability."""
        if self.kind == "none":
            return p
        p = min(max(p, 1e-7), 1 - 1e-7)
        z = math.log(p / (1 - p))
        z = z / self.temperature if self.kind == "temperature" else self.a * z + self.b
        return _sigmoid(z)

    def predict_proba(self, text: str) -> float:
        """Calibrated P(injection) for one segment."""
        return self.calibrate(float(self.base.predict_proba(text)))

    def predict_proba_batch(self, texts: Sequence[str]) -> list[float]:
        """Calibrated probabilities; uses the base model's batch method when it has one."""
        batch = getattr(self.base, "predict_proba_batch", None)
        raw = batch(texts) if batch is not None else [self.base.predict_proba(t) for t in texts]
        return [self.calibrate(float(p)) for p in raw]
