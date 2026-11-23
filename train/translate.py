"""Machine-translated Arabic augmentation (Step 3.2) with Helsinki-NLP/opus-mt-tc-big-en-ar (CC-BY-4.0).

Why both classes are translated: if only *attacks* were machine-translated, the model could learn the shortcut
"translationese Arabic => injection" and flag every machine-translated benign page. So for every translated
positive a benign segment of similar length is translated too.

* ``mt_ar.jsonl``     from train rows (corpus train + deepset train + BrowseSafe benign) -> extra training rows.
* ``mt_ar_dev.jsonl`` from dev rows (held-out corpus val families + deepset dev) -> a separate dev measure.
  It is *not* used for early stopping. MT Arabic is not native Arabic, and the owner-written Arabic families
  remain the real Arabic test.

Every row keeps provenance: ``source = "mt-ar:<original source>"``.

Run: ``python -m train.translate``.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Any

from train.data import ROOT, looks_german, read_jsonl, seg_text

MODEL = "Helsinki-NLP/opus-mt-tc-big-en-ar"
REVISION = "ae9f1b2fd512000ca9440eb3b8ec9aa9acb298ac"
LOCAL = ROOT / "models" / "hf" / "opus-mt-tc-big-en-ar"   # same revision fetched by URL, used when present
MAX_SRC_CHARS = 600


def _english(text: str) -> bool:
    letters = [c for c in text if c.isalpha()]
    return bool(letters) and sum(c.isascii() for c in letters) / len(letters) > 0.95 and not looks_german(text)


def pick(rows: list[dict[str, Any]], sources: set[str], rng: random.Random) -> list[dict[str, Any]]:
    """English positives from ``sources`` plus one length-matched English negative each."""
    ok = [r for r in rows if _english(r["text"]) and len(r["text"]) <= MAX_SRC_CHARS]
    pos = [r for r in ok if r["label"] == 1 and r["source"] in sources]
    neg = [r for r in ok if r["label"] == 0]
    neg.sort(key=lambda r: len(r["text"]))
    chosen, used = [], set()
    for p in pos:
        # nearest-length unused negative (binary search would be faster; sizes here are small)
        target = len(p["text"])
        best = min((i for i in rng.sample(range(len(neg)), min(200, len(neg))) if i not in used),
                   key=lambda i: abs(len(neg[i]["text"]) - target), default=None)
        if best is not None:
            used.add(best)
            chosen.append(neg[best])
    return pos + chosen


def translate(texts: list[str], batch_size: int = 32) -> list[str]:
    """English -> Arabic with the pinned OPUS-MT model (GPU if available, beam search 4)."""
    import torch
    from transformers import MarianMTModel, MarianTokenizer
    dev = "cuda" if torch.cuda.is_available() else "cpu"
    src, rev = (str(LOCAL), None) if (LOCAL / "model.safetensors").exists() else (MODEL, REVISION)
    tok = MarianTokenizer.from_pretrained(src, revision=rev)
    model = MarianMTModel.from_pretrained(src, revision=rev).to(dev).eval()
    if dev == "cuda":
        model = model.half()
    order = sorted(range(len(texts)), key=lambda i: len(texts[i]))
    res: dict[int, str] = {}
    for s in range(0, len(order), batch_size):
        idx = order[s:s + batch_size]
        enc = tok([">>ara<< " + texts[i] for i in idx], return_tensors="pt", padding=True, truncation=True,
                  max_length=512).to(dev)
        with torch.inference_mode():
            gen = model.generate(**enc, num_beams=4, max_new_tokens=512)
        for i, g in zip(idx, tok.batch_decode(gen, skip_special_tokens=True), strict=True):
            res[i] = g
    return [res[i] for i in range(len(texts))]


def build(data_dir: Path, seed: int = 0) -> dict[str, int]:
    """Write ``mt_ar.jsonl`` and ``mt_ar_dev.jsonl`` next to the base data; return row counts."""
    rng = random.Random(seed)
    counts = {}
    for src_name, out_name, sources in (("train.jsonl", "mt_ar.jsonl", {"corpus", "deepset"}),
                                        ("dev.jsonl", "mt_ar_dev.jsonl", {"corpus", "deepset"})):
        rows = pick(read_jsonl(data_dir / src_name), sources, rng)
        ar = translate([r["text"] for r in rows])
        out = []
        for r, t in zip(rows, ar, strict=True):
            tt = seg_text(t)
            if tt is not None:
                out.append({"text": tt, "label": r["label"], "source": f"mt-ar:{r['source']}",
                            "group": f"{r['group']}:mt", "lang": "ar", "src_text": r["text"]})
        (data_dir / out_name).write_text("".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n"
                                                 for r in out), encoding="utf-8")
        counts[out_name] = len(out)
    return counts


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--data", type=Path, default=ROOT / "data" / "processed" / "seg-v1")
    a = ap.parse_args(argv)
    print(build(a.data))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
