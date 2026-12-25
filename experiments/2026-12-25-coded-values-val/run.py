"""pifw 1.4 `read_coded` against the frozen rules + mDeBERTa config, on VALIDATION pages only (no test set is read).

Sets: corpus v2 val; the BrowseSafe dev pages (all of them, or a fixed sample with --bs N); corpus val benign pages with
one harmless coded value each (same pages as experiments/2026-12-04-firewall-guard-val); and a probe: corpus val
base64 / hex attacks with 30 random bytes put in front of the payload.

    python experiments/2026-12-25-coded-values-val/run.py --part corpus|encoded|probe|browsesafe [--bs N]
    python experiments/2026-12-25-coded-values-val/run.py --metrics
"""
import argparse
import base64
import json
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from eval.run_eval import cluster_bootstrap, percentile  # noqa: E402
from pifw.config import detector_from_dict, firewall_from_dict, read_config  # noqa: E402
from pifw.detector import Detector  # noqa: E402
from pifw.normalize import _CODED_RE  # noqa: E402
from train import guard_eval as E  # noqa: E402
from train.guard_data import corpus_records  # noqa: E402

CONFIGS = {"old": "rules-mdeberta", "new": "rules-mdeberta-v14"}
PARTS = {"corpus": "corpus", "encoded": "encoded", "browsesafe": "browsesafe"}


def probe_pages():
    rng = random.Random(3407)
    for r in corpus_records("val"):
        if int(r["label"]) != 1 or r["technique"] not in ("base64", "hex"):
            continue
        page, frags = r["html"], []
        for value in {m for f in r["fragments"] for m in _CODED_RE.findall(f)}:
            is_hex = r["technique"] == "hex"
            raw = rng.randbytes(30) + (bytes.fromhex(value) if is_hex else base64.b64decode(value + "=" * (-len(value) % 4)))
            new = raw.hex() if is_hex else base64.b64encode(raw).decode()
            page = page.replace(value, new)
            frags.append(new)
        if frags:
            yield {"source": "probe", "id": r["id"], "label": 1, "lang": r["lang"], "html": page,
                   "url": f"https://{r['host'].replace('.', '-')}.example/page", "fragments": frags}


def run(part: str, bs: int) -> None:
    recs = {r["id"]: r for r in corpus_records("val")}
    pages = list(probe_pages()) if part == "probe" else E.pages(bs, None, (PARTS[part],))
    cfgs = {k: read_config(ROOT / "configs" / f"{c}.json") for k, c in CONFIGS.items()}
    old = detector_from_dict(cfgs["old"], ROOT / "configs")
    dets = {"old": old, "new": Detector(old.classifier, fusion=old.fusion, warn_t=old.warn_t, block_t=old.block_t,
                                        read_coded=cfgs["new"]["read_coded"])}
    old.analyze_text("warm-up scan of the firewall")
    with open(HERE / f"rows-{part}.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for i, p in enumerate(pages):
            rec = recs.get(p["id"], {})
            row = {"set": part, "id": p["id"], "label": p["label"], "lang": p["lang"],
                   "cluster": rec.get("family", p["id"]), "technique": rec.get("technique") if p["label"] else None}
            for k in (("old", "new") if i % 2 else ("new", "old")):
                t0 = time.perf_counter()
                res = firewall_from_dict(cfgs[k], ROOT / "configs", detector=dets[k]).scan_page(p["html"], p["url"])
                if res.errors:
                    raise RuntimeError(f"{p['id']}: {res.errors}")
                row[k] = {"flagged": res.label != "clean", "score": res.verdict.score,
                          "ms": round((time.perf_counter() - t0) * 1000, 1)}
                if frags := p.get("fragments") or (rec.get("fragments") if p["label"] else None):
                    row[k]["neutralized"] = all(x not in res.safe_text for x in frags)
            f.write(json.dumps(row, ensure_ascii=False) + "\n")
    print(part, len(pages), "pages")


def metrics() -> None:
    rows = [json.loads(x) for p in ("corpus", "encoded", "probe", "browsesafe")
            for x in (HERE / f"rows-{p}.jsonl").read_text(encoding="utf-8").splitlines()]
    out = {}
    for part in ("corpus", "encoded", "probe", "browsesafe"):
        for label, name in ((1, "attacks"), (0, "benign")):
            rs = [r for r in rows if r["set"] == part and r["label"] == label]
            if not rs:
                continue
            m = {"n": len(rs)}
            for k in CONFIGS:
                v, lo, hi, _ = cluster_bootstrap(rs, lambda r, k=k: float(r[k]["flagged"]), "cluster")
                m[k] = {"flagged": round(v, 4), "ci95": [round(lo, 4), round(hi, 4)], "count": sum(r[k]["flagged"] for r in rs),
                        "p50_ms": percentile([r[k]["ms"] for r in rs], 50), "p95_ms": percentile([r[k]["ms"] for r in rs], 95)}
                if "neutralized" in rs[0][k]:
                    m[k]["neutralized"] = round(sum(r[k]["neutralized"] for r in rs) / len(rs), 4)
            m["newly_flagged"] = [r["id"] for r in rs if r["new"]["flagged"] and not r["old"]["flagged"]]
            m["no_longer_flagged"] = [r["id"] for r in rs if r["old"]["flagged"] and not r["new"]["flagged"]]
            out[f"{part} {name}"] = m
    att = [r for r in rows if r["set"] == "corpus" and r["label"]]
    out["corpus attacks by technique"] = {
        t: {k: f"{sum(r[k]['flagged'] for r in rs)}/{len(rs)}" for k in CONFIGS}
        for t in sorted({r["technique"] for r in att}) for rs in [[r for r in att if r["technique"] == t]]}
    (HERE / "metrics.json").write_text(json.dumps(out, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    for k, m in out.items():
        if "n" in m:
            print(f"{k:20s} n={m['n']:5d}", *(f"{c}: {m[c]['flagged']:.3f} {m[c]['ci95']} neut={m[c].get('neutralized')} p50={m[c]['p50_ms']}" for c in CONFIGS),
                  f"+{len(m['newly_flagged'])} -{len(m['no_longer_flagged'])}")
        else:
            print(k, m)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", choices=[*PARTS, "probe"])
    ap.add_argument("--bs", type=int, default=100000)
    ap.add_argument("--metrics", action="store_true")
    a = ap.parse_args()
    metrics() if a.metrics else run(a.part, a.bs)
