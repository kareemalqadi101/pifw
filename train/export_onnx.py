"""Export a fine-tuned classifier to ONNX and measure CPU/GPU latency (Step 3.5).

Writes ``model.onnx`` into the model directory, checks that ONNX and PyTorch probabilities agree on dev segments,
and records latency (p50/p95 per segment and per batch) for: torch CUDA fp16, torch CPU fp32, ONNX Runtime CPU.

Run: ``python -m train.export_onnx models/mdeberta-v3h-r0/final --data data/processed/seg-v3``.
"""
from __future__ import annotations

import argparse
import math
import random
import time
from pathlib import Path
from typing import Any

from pifw.ml import TransformerClassifier
from train.common import write_json
from train.data import ROOT, read_jsonl


def export(model_dir: Path, opset: int = 17) -> Path:
    """Trace the model with dynamic batch/sequence axes and save ``model.onnx``."""
    import torch
    from transformers import AutoModelForSequenceClassification

    model = AutoModelForSequenceClassification.from_pretrained(model_dir, local_files_only=True,
                                                               dtype=torch.float32).eval()

    class Wrap(torch.nn.Module):
        def __init__(self, m: Any):
            super().__init__()
            self.m = m

        def forward(self, input_ids: Any, attention_mask: Any) -> Any:
            return self.m(input_ids=input_ids, attention_mask=attention_mask).logits

    ids = torch.ones(2, 16, dtype=torch.long)
    path = model_dir / "model.onnx"
    torch.onnx.export(Wrap(model), (ids, torch.ones_like(ids)), str(path), input_names=["input_ids", "attention_mask"],
                      output_names=["logits"], opset_version=opset, dynamo=False,
                      dynamic_axes={"input_ids": {0: "batch", 1: "seq"}, "attention_mask": {0: "batch", 1: "seq"},
                                    "logits": {0: "batch"}})
    return path


def _pct(xs: list[float], q: float) -> float:
    s = sorted(xs)
    return round(s[min(len(s) - 1, max(0, math.ceil(q * len(s)) - 1))], 2)


def bench(clf: TransformerClassifier, texts: list[str], batch: int) -> dict[str, float]:
    """Latency in ms: per call of ``batch`` segments (p50/p95), after a warm-up."""
    clf.predict_proba_batch(texts[:batch])
    times = []
    for s in range(0, len(texts), batch):
        t0 = time.perf_counter()
        clf.predict_proba_batch(texts[s:s + batch])
        times.append((time.perf_counter() - t0) * 1000)
    return {"batch": batch, "calls": len(times), "p50_ms": _pct(times, 0.5), "p95_ms": _pct(times, 0.95),
            "ms_per_segment": round(sum(times) / len(texts), 3)}


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("model_dir", type=Path)
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed" / "seg-v3")
    ap.add_argument("--n", type=int, default=512, help="dev segments used for agreement + latency")
    ap.add_argument("--out", type=Path, default=None, help="latency JSON (default: <model_dir>/latency.json)")
    a = ap.parse_args(argv)
    import torch

    path = export(a.model_dir)
    dev = read_jsonl(a.data / "dev.jsonl")
    texts = [r["text"] for r in random.Random(0).sample(dev, min(a.n, len(dev)))]
    cpu = TransformerClassifier(a.model_dir, device="cpu", backend="torch")
    onnx = TransformerClassifier(a.model_dir, device="cpu", backend="onnx")
    p_t, p_o = cpu.predict_proba_batch(texts), onnx.predict_proba_batch(texts)
    diff = max(abs(x - y) for x, y in zip(p_t, p_o, strict=True))
    flips = sum((x >= 0.5) != (y >= 0.5) for x, y in zip(p_t, p_o, strict=True))
    res: dict[str, Any] = {"onnx_file_mb": round(path.stat().st_size / 2**20, 1), "onnx_vs_torch_max_abs_diff": diff,
                           "onnx_vs_torch_label_flips@0.5": flips, "n_segments": len(texts),
                           "cpu_threads": torch.get_num_threads(), "latency": {}}
    for name, clf in (("torch_cpu_fp32", cpu), ("onnx_cpu_fp32", onnx)):
        res["latency"][name] = [bench(clf, texts[:128], 1), bench(clf, texts, 32)]
    if torch.cuda.is_available():
        gpu = TransformerClassifier(a.model_dir, device="cuda", backend="torch")
        p_g = gpu.predict_proba_batch(texts)
        res["cuda_fp16_vs_fp32_max_abs_diff"] = max(abs(x - y) for x, y in zip(p_t, p_g, strict=True))
        res["latency"]["torch_cuda_fp16"] = [bench(gpu, texts[:128], 1), bench(gpu, texts, 32), bench(gpu, texts, 128)]
        res["gpu"] = torch.cuda.get_device_name(0)
    write_json(res, a.out or a.model_dir / "latency.json")
    print(res)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
