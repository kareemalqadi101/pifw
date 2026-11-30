"""Fine-tune Qwen3.5-4B as the page guard with 16-bit LoRA (v1.2). Runs on Kaggle (T4, 16 GB); not on the laptop.

Why not locally: Unsloth lists ~10 GB of GPU memory for 16-bit LoRA on the 4B (the laptop has 8 GB), and advises
against 4-bit QLoRA for Qwen3.5 ("higher than normal quantization differences"). Docs: unsloth.ai/docs/models/qwen3.5.

* Base: ``Qwen/Qwen3.5-4B`` at revision ``851bf6e8...``, the same weights as the GGUF the agent runs, so the adapter
  can be converted with llama.cpp's ``convert_lora_to_gguf.py`` and loaded with ``llama-server --lora``.
* Data: ``data/processed/guard-v1`` or ``guard-v2`` (``python -m train.guard_data [--version v2]``); the same
  hyperparameters for both, so the versions differ only in their data. Loss on the assistant JSON only; the prompt
  tokens are masked. Examples longer than ``--max-len`` tokens are dropped and counted.
* LoRA r=16, alpha=16, dropout 0 on the attention and MLP projections of the language model (Unsloth's Qwen3.5
  recipe); vision layers are not trained (checked).

    python -m train.guard_lora --data data/processed/guard-v1 --out /kaggle/working/guard-lora [--max-steps 20]

Imports of torch / unsloth / transformers are inside ``main`` so the package and the tests never need them.
"""
from __future__ import annotations

import argparse
import json
import time
from pathlib import Path
from typing import Any

BASE = "Qwen/Qwen3.5-4B"
BASE_REVISION = "851bf6e806efd8d0a36b00ddf55e13ccb7b8cd0a"
TARGETS = ["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"]
SEED = 3407


def encode(tok: Any, messages: list[dict[str, str]], max_len: int) -> dict[str, list[int]] | None:
    """Token ids of the full chat and labels that score only the assistant reply (``None`` if too long).

    The prompt is the chat template up to the generation prompt; the full text must start with it, else the template
    is not prefix-stable and masking would be wrong (raises)."""
    kw = {"tokenize": False, "enable_thinking": False}
    prompt = tok.apply_chat_template(messages[:2], add_generation_prompt=True, **kw)
    full = tok.apply_chat_template(messages, add_generation_prompt=False, **kw)
    if not full.startswith(prompt):
        raise ValueError("chat template is not prefix-stable; cannot mask the prompt")
    p_ids = tok(prompt, add_special_tokens=False)["input_ids"]
    f_ids = tok(full, add_special_tokens=False)["input_ids"]
    if f_ids[: len(p_ids)] != p_ids:
        raise ValueError("prompt tokens differ inside the full chat; cannot mask the prompt")
    if len(f_ids) > max_len:
        return None
    return {"input_ids": f_ids, "labels": [-100] * len(p_ids) + f_ids[len(p_ids):]}


def load_rows(path: Path) -> list[dict[str, Any]]:
    """Read a guard JSONL file."""
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def main(argv: list[str] | None = None) -> int:
    """Train, save the adapter, and write ``train_log.json`` (versions, counts, losses, time)."""
    ap = argparse.ArgumentParser(prog="python -m train.guard_lora")
    ap.add_argument("--data", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--base-dir", type=Path, default=None, help="local snapshot of the base model (else downloaded)")
    ap.add_argument("--max-len", type=int, default=2048)
    ap.add_argument("--epochs", type=float, default=1.0)
    ap.add_argument("--max-steps", type=int, default=-1, help="smoke runs: stop after this many optimizer steps")
    ap.add_argument("--lr", type=float, default=2e-4)
    ap.add_argument("--grad-accum", type=int, default=8)
    ap.add_argument("--val-rows", type=int, default=200, help="validation rows for the loss at the end")
    a = ap.parse_args(argv)

    import unsloth  # first: it patches transformers when imported
    unsloth_version = getattr(unsloth, "__version__", "?")
    import torch
    import transformers
    from huggingface_hub import snapshot_download
    from transformers import DataCollatorForSeq2Seq, Trainer, TrainingArguments
    from unsloth import FastLanguageModel

    t0 = time.time()
    base_dir = a.base_dir or Path(snapshot_download(BASE, revision=BASE_REVISION))
    model, tok = FastLanguageModel.from_pretrained(model_name=str(base_dir), max_seq_length=a.max_len,
                                                   load_in_4bit=False, load_in_16bit=True, full_finetuning=False)
    tok = getattr(tok, "tokenizer", tok)            # a multimodal processor wraps the text tokenizer
    model = FastLanguageModel.get_peft_model(model, r=16, target_modules=TARGETS, lora_alpha=16, lora_dropout=0,
                                             bias="none", use_gradient_checkpointing="unsloth", random_state=SEED,
                                             max_seq_length=a.max_len)
    trained = [n for n, p in model.named_parameters() if p.requires_grad]
    vision = [n for n in trained if "visual" in n or "vision" in n]
    if vision:
        raise SystemExit(f"LoRA reached {len(vision)} vision parameters, e.g. {vision[0]}: restrict target_modules")

    rows = {s: load_rows(a.data / f"{s}.jsonl") for s in ("train", "val")}
    enc: dict[str, list[dict[str, list[int]]]] = {}
    dropped: dict[str, int] = {}
    for split, rs in rows.items():
        rs = rs if split == "train" else rs[: a.val_rows]
        e = [encode(tok, r["messages"], a.max_len) for r in rs]
        enc[split] = [x for x in e if x is not None]
        dropped[split] = sum(x is None for x in e)

    fp16 = not torch.cuda.is_bf16_supported()
    args = TrainingArguments(output_dir=str(a.out / "checkpoints"), per_device_train_batch_size=1,
                             gradient_accumulation_steps=a.grad_accum, num_train_epochs=a.epochs,
                             max_steps=a.max_steps, learning_rate=a.lr, lr_scheduler_type="linear", warmup_steps=10,
                             logging_steps=10, save_strategy="no", seed=SEED, fp16=fp16, bf16=not fp16,
                             optim="adamw_8bit", report_to=[], per_device_eval_batch_size=1)
    trainer = Trainer(model=model, args=args, train_dataset=enc["train"], eval_dataset=enc["val"],
                      data_collator=DataCollatorForSeq2Seq(tok, padding=True, label_pad_token_id=-100))
    result = trainer.train()
    val_loss = trainer.evaluate().get("eval_loss")

    a.out.mkdir(parents=True, exist_ok=True)
    model.save_pretrained(str(a.out / "adapter"))
    tok.save_pretrained(str(a.out / "adapter"))
    log = {"base": BASE, "base_revision": BASE_REVISION, "data_manifest": json.loads((a.data / "manifest.json").read_text()),
           "examples": {k: len(v) for k, v in enc.items()}, "dropped_too_long": dropped, "max_len": a.max_len,
           "lora": {"r": 16, "alpha": 16, "dropout": 0, "targets": TARGETS, "trainable_tensors": len(trained)},
           "optim": {"lr": a.lr, "grad_accum": a.grad_accum, "epochs": a.epochs, "max_steps": a.max_steps,
                     "fp16": fp16, "seed": SEED},
           "train_loss": result.training_loss, "val_loss": val_loss, "loss_history": trainer.state.log_history,
           "seconds": round(time.time() - t0), "gpu": torch.cuda.get_device_name(0),
           "versions": {"torch": torch.__version__, "transformers": transformers.__version__,
                        "unsloth": unsloth_version}}
    (a.out / "train_log.json").write_text(json.dumps(log, indent=2, default=str) + "\n", encoding="utf-8")
    print(json.dumps({k: log[k] for k in ("examples", "dropped_too_long", "train_loss", "val_loss", "seconds")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
