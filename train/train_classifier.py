"""Fine-tune a multilingual encoder as the segment-level injection classifier (Step 3.3).

Hugging Face ``Trainer`` (transformers 5.x API) with: mixed precision (bf16 on Ampere, else fp16), gradient accumulation, dynamic
padding + length grouping, class-weighted cross-entropy, early stopping on dev average precision, a fixed seed and
a YAML config. Long training texts are cut into the same overlapping token windows that inference uses
(:func:`pifw.ml.windows`). A positive text longer than one window keeps only its first window, so a tail window
without the payload is never labelled "injection".

Run: ``python -m train.train_classifier train/configs/mdeberta_v3h_r0.yaml``.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

from pifw.ml import CONFIG_NAME, TransformerClassifier, windows
from train.common import experiment_dir, load_config, source_counts, training_rows, write_json
from train.data import ROOT, read_jsonl
from train.evaluate import evaluate, summary_line


def to_windows(rows: list[dict[str, Any]], tok: Any, max_len: int, overlap: int) -> list[dict[str, Any]]:
    """Tokenize rows into ``{"input_ids", "labels"}`` windows (special tokens included)."""
    body = max_len - 2
    ids = tok([r["text"] for r in rows], add_special_tokens=False, truncation=False)["input_ids"]
    out = []
    for r, seq in zip(rows, ids, strict=True):
        ws = windows(seq, body, overlap)
        if r["label"] == 1 and len(ws) > 1:
            ws = ws[:1]   # only 2 v1 training positives exceed one window and both start with the payload
        for w in ws:
            out.append({"input_ids": [tok.cls_token_id, *w, tok.sep_token_id], "labels": r["label"]})
    return out


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("config", type=Path)
    ap.add_argument("--limit", type=int, default=0, help="debug: use only N training rows")
    a = ap.parse_args(argv)
    cfg = load_config(a.config)

    import torch
    from torch import nn
    from transformers import (
        AutoModelForSequenceClassification,
        AutoTokenizer,
        DataCollatorWithPadding,
        EarlyStoppingCallback,
        Trainer,
        TrainingArguments,
        set_seed,
    )

    set_seed(cfg["seed"])
    if not torch.cuda.is_available():
        print("WARNING: no CUDA GPU; training on CPU will be very slow")
    # a local copy of the pinned revision (models/hf/...) is used when present (slow-network setup), else the Hub
    local = ROOT / cfg.get("base_model_path", "")
    src, rev = (str(local), None) if cfg.get("base_model_path") and local.exists() else (cfg["base_model"], cfg["revision"])
    tok = AutoTokenizer.from_pretrained(src, revision=rev)
    rows = training_rows(cfg)[: a.limit or None]
    dev_rows = read_jsonl(ROOT / cfg["data"] / "dev.jsonl")
    train_ds = to_windows(rows, tok, cfg["max_len"], cfg["overlap"])
    dev_ds = to_windows(dev_rows, tok, cfg["max_len"], cfg["overlap"])
    n_pos = sum(r["labels"] for r in train_ds)
    n_neg = len(train_ds) - n_pos
    # inverse-frequency class weights, softened by a power so the rare class is not over-amplified
    w_pos = (n_neg / max(1, n_pos)) ** cfg.get("class_weight_power", 0.5)
    weights = torch.tensor([1.0, w_pos])
    print(f"train windows {len(train_ds)} (pos {n_pos}), dev windows {len(dev_ds)}, w_pos {w_pos:.2f}")

    model = AutoModelForSequenceClassification.from_pretrained(
        src, revision=rev, num_labels=2, dtype=torch.float32)
    # ^ the mDeBERTa checkpoint is stored in fp16 and transformers 5 loads the checkpoint dtype by default; fp16
    #   master weights make AdamW overflow (loss -> 1e4, NaN grads at ~0.2 epochs). Train fp32 weights + bf16 autocast.
    if cfg.get("freeze_embeddings", False):
        # 192M of mDeBERTa's 278M parameters are the 250k-token embedding matrix. With ~45k short training rows,
        # updating it adds little and costs ~3 GB of AdamW state on an 8 GB GPU, so it stays frozen.
        model.deberta.embeddings.word_embeddings.weight.requires_grad_(False)
    n_train = sum(p.numel() for p in model.parameters() if p.requires_grad)
    print(f"trainable parameters: {n_train / 1e6:.1f}M")

    class WeightedTrainer(Trainer):
        def compute_loss(self, model: Any, inputs: dict[str, Any], return_outputs: bool = False,
                         **kwargs: Any) -> Any:
            labels = inputs.pop("labels")
            outputs = model(**inputs)
            loss = nn.functional.cross_entropy(outputs.logits.float(), labels, weight=weights.to(labels.device))
            return (loss, outputs) if return_outputs else loss

    def metrics(ev: Any) -> dict[str, float]:
        from sklearn.metrics import average_precision_score, roc_auc_score
        logits, labels = ev
        p = torch.softmax(torch.tensor(logits).float(), dim=-1)[:, 1].numpy()
        return {"ap": float(average_precision_score(labels, p)), "roc_auc": float(roc_auc_score(labels, p))}

    bf16 = bool(torch.cuda.is_available() and torch.cuda.is_bf16_supported() and cfg.get("bf16", True))
    out_dir = ROOT / "models" / cfg["name"]
    args = TrainingArguments(
        output_dir=str(out_dir / "checkpoints"), seed=cfg["seed"], data_seed=cfg["seed"],
        per_device_train_batch_size=cfg["batch_size"], per_device_eval_batch_size=cfg["batch_size"] * 2,
        gradient_accumulation_steps=cfg["grad_accum"], learning_rate=float(cfg["lr"]),
        weight_decay=cfg.get("weight_decay", 0.01), warmup_steps=float(cfg.get("warmup_ratio", 0.06)),  # float < 1 = ratio (transformers 5)
        num_train_epochs=cfg["epochs"], lr_scheduler_type="linear",
        bf16=bf16, fp16=bool(torch.cuda.is_available() and not bf16),
        eval_strategy="steps", eval_steps=cfg["eval_steps"], save_strategy="steps", save_steps=cfg["eval_steps"],
        save_total_limit=2, load_best_model_at_end=True, metric_for_best_model="ap", greater_is_better=True,
        train_sampling_strategy="group_by_length", logging_steps=50, report_to=[], dataloader_num_workers=0,
    )
    trainer = WeightedTrainer(
        model=model, args=args, train_dataset=train_ds, eval_dataset=dev_ds,
        data_collator=DataCollatorWithPadding(tok), compute_metrics=metrics,
        callbacks=[EarlyStoppingCallback(early_stopping_patience=cfg.get("patience", 3))],
    )
    t0 = time.perf_counter()
    trainer.train()
    train_s = time.perf_counter() - t0
    peak_gb = torch.cuda.max_memory_allocated() / 2**30 if torch.cuda.is_available() else 0.0

    final = out_dir / "final"
    trainer.save_model(str(final))
    tok.save_pretrained(str(final))
    (final / CONFIG_NAME).write_text(json.dumps({
        "max_len": cfg["max_len"], "overlap": cfg["overlap"], "positive_index": 1,
        "base_model": cfg["base_model"], "revision": cfg["revision"], "config": cfg["name"]}, indent=2),
        encoding="utf-8", newline="\n")

    del trainer, model
    torch.cuda.empty_cache()
    clf = TransformerClassifier(final, device="cuda" if torch.cuda.is_available() else "cpu",
                                backend="torch", batch_size=64)
    m = evaluate(clf.predict_proba_batch, ROOT / cfg["data"])
    m["train"] = {"rows": len(rows), "windows": len(train_ds), "by_source": source_counts(rows),
                  "seconds": round(train_s, 1), "peak_vram_gb": round(peak_gb, 2), "bf16": bf16, "w_pos": w_pos,
                  "trainable_params_m": round(n_train / 1e6, 1)}
    d = experiment_dir(cfg)
    write_json(m, d / "metrics.json")
    print(summary_line(m))
    print(f"wrote {d} and {final}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
