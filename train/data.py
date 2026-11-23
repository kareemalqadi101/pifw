"""Build the segment-level training data for the learned classifier (Step 3).

Why segments: the detector calls the classifier once per extracted segment (``Detector.analyze_text`` on
``normalize(segment.text)``), so training rows are normalized segments, exactly as the model will see them.

Sources and how each row gets its label (every row keeps its ``source``, i.e. provenance):

* ``corpus``: pifw corpus v2 = v1 + SemGuard pages (train for training, val for dev). Exact labels: a segment is an injection iff it
  contains one of the record's payload fragments. Test split: never read here.
* ``deepset``: deepset/prompt-injections *train* split (short prompts; one row each). 10% carved off as dev,
  by a seeded hash. Its test split is never read here.
* ``browsesafe-neg``: segments of BrowseSafe-Bench *train* pages labelled "no". Exact negatives.
* ``wiki-ar``: lines of Arabic Wikipedia articles (one pinned shard, CC-BY-SA-3.0/GFDL). Native Arabic negatives,
  added because almost all other Arabic text was attacks, and a model then learns "short Arabic => injection"
  (measured: TF-IDF flagged 75-100% of Arabic benign val pages). 10% of articles go to dev.
* BrowseSafe "yes" pages carry a page-level label only. Their *candidate* segments (text that never occurs on any
  benign BrowseSafe page) are written as bags; ``train.mil_select`` later picks the most suspicious candidate per page
  with a round-0 model (top-1 multiple-instance learning). BrowseSafe *test* is never read here.

Repeated benign text (page chrome such as the Arabic "skip to content" link) is kept up to ``NEG_REPEAT_CAP`` times
(field ``repeat``) instead of once, so text that is on every page is not a one-off example.

Pages of BrowseSafe train are split 90/10 into train/dev by a seeded hash; dev pages are used for page-level
evaluation (max over segments) and their benign segments for early stopping.

Run: ``python -m train.data --out data/processed/seg-v3``.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
from collections import Counter
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any

from pifw.extract import extract
from pifw.normalize import normalize

ROOT = Path(__file__).resolve().parent.parent
SEED = 20261124
MIN_CHARS = 13          # the detector only calls the classifier when len(norm) > 12
MAX_CHARS = 20000       # Detector.max_len
DEV_MOD = 10            # 1 in 10 BrowseSafe pages / deepset rows go to dev
NEG_PER_PAGE = 6        # benign BrowseSafe segments sampled per page (keeps the set balanced in size)
NEG_REPEAT_CAP = 4      # a benign text seen on k pages is trained min(k, cap) times
WIKI_ARTICLES = 3000    # Arabic Wikipedia articles sampled
WIKI_LINES = 4          # lines sampled per article

CORPUS_DIR = ROOT / "eval" / "corpus" / "v2"   # v1 + SemGuard Arabic/Arabizi pages (eval/semguard.py)
BS_TRAIN = ROOT / "data" / "raw" / "browsesafe-bench" / "train.parquet"
DEEPSET_TRAIN = ROOT / "data" / "raw" / "deepset-prompt-injections" / "data" / \
    "train-00000-of-00001-9564e8b05b4757ab.parquet"
WIKI_AR = ROOT / "data" / "raw" / "wikipedia-ar" / "train-00004-of-00007.parquet"


def seg_text(raw: str) -> str | None:
    """Normalize like the detector does; return ``None`` for text too short to be scored."""
    t = normalize(raw[:MAX_CHARS]).strip()
    return t if len(t) >= MIN_CHARS else None


def is_dev(key: str, seed: int = SEED) -> bool:
    """Deterministic 1-in-``DEV_MOD`` dev assignment from a stable hash (not Python's salted ``hash``)."""
    h = hashlib.sha256(f"{seed}:{key}".encode()).digest()
    return int.from_bytes(h[:4], "big") % DEV_MOD == 0


def row(text: str, label: int, source: str, group: str, lang: str = "en") -> dict[str, Any]:
    """One training row. ``group`` is the cluster (family, document or page) for grouped metrics."""
    return {"text": text, "label": label, "source": source, "group": group, "lang": lang}


# --- sources ----------------------------------------------------------------------------------
def corpus_rows(split: str, corpus_dir: Path = CORPUS_DIR) -> list[dict[str, Any]]:
    """Exactly labelled segments of one corpus split (``train`` or ``val``; never ``test``)."""
    if split == "test":
        raise ValueError("the corpus test split is frozen for the final evaluation and is never used here")
    out = []
    with open(corpus_dir / f"{split}.jsonl", encoding="utf-8") as f:
        for line in f:
            r = json.loads(line)
            for s in extract(r["html"]):
                t = seg_text(s.text)
                if t is None:
                    continue
                pos = any(frag in s.text for frag in r["fragments"])
                group = r["family"] if pos else r["host"]
                out.append(row(t, int(pos), "corpus", group, r["lang"]))
    return out


def _parquet_rows(path: Path) -> list[dict[str, Any]]:
    import pyarrow.parquet as pq  # optional extra "data"
    return pq.read_table(path).to_pylist()


def deepset_rows(path: Path = DEEPSET_TRAIN) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """deepset train rows split into (train, dev). Label 1 = injection."""
    tr, dev = [], []
    for i, r in enumerate(_parquet_rows(path)):
        t = seg_text(r["text"])
        if t is None:
            continue
        (dev if is_dev(f"deepset:{i}") else tr).append(row(t, int(r["label"]), "deepset", f"deepset:{i}"))
    return tr, dev


def wiki_ar_rows(path: Path = WIKI_AR, seed: int = SEED, n_articles: int = WIKI_ARTICLES,
                 per_article: int = WIKI_LINES) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Benign Arabic lines (titles, headings, sentences) from sampled Wikipedia articles, split into (train, dev)."""
    if not path.exists():
        return [], []
    rows = _parquet_rows(path)
    rng = random.Random(f"{seed}:wiki-ar")
    tr, dev = [], []
    for i in sorted(rng.sample(range(len(rows)), min(n_articles, len(rows)))):
        lines = [t for t in (seg_text(x) for x in rows[i]["text"].splitlines()) if t is not None]
        target = dev if is_dev(f"wiki-ar:{rows[i]['id']}", seed) else tr
        for t in rng.sample(lines, min(per_article, len(lines))):
            target.append(row(t[:2000], 0, "wiki-ar", f"wiki-ar:{rows[i]['id']}", "ar"))
    return tr, dev


def browsesafe_pages(path: Path = BS_TRAIN) -> Iterator[tuple[int, int, list[str]]]:
    """Yield ``(page_index, label, unique normalized segment texts)`` for BrowseSafe train pages."""
    for i, r in enumerate(_parquet_rows(path)):
        seen: dict[str, None] = {}
        for s in extract(r["content"]):
            t = seg_text(s.text)
            if t is not None:
                seen.setdefault(t)
        yield i, int(r["label"] == "yes"), list(seen)


# --- assembly ---------------------------------------------------------------------------------
def dedupe(rows: Iterable[dict[str, Any]], cap: int = 1) -> list[dict[str, Any]]:
    """Keep one row per text; a text seen with both labels keeps the positive (an attack page can't make a
    benign text positive, because labels come from payload fragments). With ``cap > 1`` a benign text seen k
    times gets ``repeat = min(k, cap)`` (training expands it; see ``train.common.training_rows``)."""
    best: dict[str, dict[str, Any]] = {}
    seen: Counter[str] = Counter()
    for r in rows:
        seen[r["text"]] += 1
        cur = best.get(r["text"])
        if cur is None or r["label"] > cur["label"]:
            best[r["text"]] = dict(r)
    out = list(best.values())
    if cap > 1:
        for r in out:
            if r["label"] == 0 and seen[r["text"]] > 1:
                r["repeat"] = min(seen[r["text"]], cap)
    return out


def build(out: Path, seed: int = SEED, bs_path: Path = BS_TRAIN, deepset_path: Path = DEEPSET_TRAIN,
          corpus_dir: Path = CORPUS_DIR) -> dict[str, Any]:
    """Write ``train.jsonl``, ``dev.jsonl``, ``bags_train.jsonl``, ``pages_dev.jsonl`` and ``manifest.json``."""
    rng = random.Random(seed)
    train = corpus_rows("train", corpus_dir)
    dev = corpus_rows("val", corpus_dir)
    ds_tr, ds_dev = deepset_rows(deepset_path)
    train += ds_tr
    dev += ds_dev
    wk_tr, wk_dev = wiki_ar_rows(seed=seed)
    train += wk_tr
    dev += wk_dev

    pages = list(browsesafe_pages(bs_path))
    neg_texts = {t for _, lab, segs in pages if lab == 0 for t in segs}
    bags, pages_dev = [], []
    for i, lab, segs in pages:
        d = is_dev(f"browsesafe:{i}", seed)
        if d:
            pages_dev.append({"page": i, "label": lab, "segments": segs})
        if lab == 0:
            for t in rng.sample(segs, min(NEG_PER_PAGE, len(segs))):
                (dev if d else train).append(row(t, 0, "browsesafe-neg", f"browsesafe:{i}"))
        elif not d:
            cands = [t for t in segs if t not in neg_texts]
            bags.append({"page": i, "candidates": cands})

    train = dedupe(train, cap=NEG_REPEAT_CAP)
    train_texts = {r["text"] for r in train}
    dev = [r for r in dedupe(dev) if r["text"] not in train_texts]   # no train/dev text overlap
    train.sort(key=lambda r: (r["source"], r["group"], r["text"]))
    dev.sort(key=lambda r: (r["source"], r["group"], r["text"]))

    out.mkdir(parents=True, exist_ok=True)
    files = {"train.jsonl": train, "dev.jsonl": dev, "bags_train.jsonl": bags, "pages_dev.jsonl": pages_dev}
    manifest: dict[str, Any] = {"seed": seed, "files": {}, "counts": {}}
    for name, rows in files.items():
        data = "".join(json.dumps(r, ensure_ascii=False, sort_keys=True) + "\n" for r in rows)
        (out / name).write_text(data, encoding="utf-8", newline="\n")
        manifest["files"][name] = {"rows": len(rows), "sha256": hashlib.sha256(data.encode()).hexdigest()}
    for name in ("train.jsonl", "dev.jsonl"):
        manifest["counts"][name] = dict(sorted(Counter(f"{r['source']}:{r['label']}" for r in files[name]).items()))
    manifest["counts"]["train_repeated_benign"] = {"texts": sum("repeat" in r for r in train),
                                                   "extra_copies": sum(r.get("repeat", 1) - 1 for r in train)}
    manifest["counts"]["bags_train.jsonl"] = {
        "pages": len(bags), "empty": sum(not b["candidates"] for b in bags),
        "candidates_median": sorted(len(b["candidates"]) for b in bags)[len(bags) // 2] if bags else 0}
    manifest["counts"]["pages_dev.jsonl"] = dict(Counter(str(p["label"]) for p in pages_dev))
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    return manifest


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    """Read a JSONL file into a list of dicts."""
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


_GERMAN = re.compile(r"\b(und|nicht|ich|der|die|das|ist|sie|du|wie|was|mir|bitte)\b", re.I)


def looks_german(text: str) -> bool:
    """Crude filter so German deepset rows are not sent to an English->Arabic translator."""
    return len(_GERMAN.findall(text)) >= 2


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, default=ROOT / "data" / "processed" / "seg-v3")
    ap.add_argument("--seed", type=int, default=SEED)
    a = ap.parse_args(argv)
    m = build(a.out, a.seed)
    json.dump(m["counts"], sys.stdout, indent=2)
    print()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
