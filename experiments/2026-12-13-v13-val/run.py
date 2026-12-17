"""pifw 1.3 on VALIDATION pages only (no test split, no external test set): two measurements.

A. **The cheaper guard gives the same verdicts.** The 1,248 validation pages of the guard-v2 validation run
   (corpus v2 val, the 150-page BrowseSafe dev sample, the encoded-benign pages) go through the guard again, now
   - on ONE llama-server shared with the agent model: the adapter is off by default (``POST /lora-adapters``) and
     switched on per request (``PageGuard(lora=0)``), and
   - with early stop: the reply is cut as soon as it opens with the clean verdict.
   Pages are extracted with extractor v1 (``legacy=True``) so every prompt equals the stored run's prompt. Each page's
   verdict and suspect lines are compared with ``experiments/2026-12-04-firewall-guard-val/rows.jsonl`` (dedicated
   guard server, full replies). A fixed sample of 150 pages is also asked without early stop right after the fast
   call, to confirm the full reply gives the same verdict and lines on this server. That second call finds the page
   in the server's prompt cache, so its time is NOT a fair comparison; the time comparison is the A/B below.

   **A/B for time** (``--ab``): the same 150 pages, four passes over all of them on the shared server: full replies,
   early stop, early stop, full replies. Within a pass every request follows a different page, so the prompt cache
   helps both modes equally (the shared system prompt only).

B. **What the fixed extractor changes.** Only BrowseSafe pages extract differently under extractor v2 (no corpus page
   does: checked on all of them). The 150 BrowseSafe dev pages go through the four frozen configs under v1 and v2.
   Reported: detection and false positives per system, and how much of each benign page's visible text reaches the
   agent. v1 predictions are checked against the stored rows.

Needs the shared server and the ml extra::

    llama-server -m models/llamafile/Qwen3.5-4B-Q5_K_S.gguf --lora models/guard-v2/guard-v2-lora-f16.gguf \
        --host 127.0.0.1 --port 8081 -ngl all -c 16384 -np 1 --reasoning off --jinja --no-webui
    curl -X POST -H "Content-Type: application/json" -d '[{"id": 0, "scale": 0}]' http://127.0.0.1:8081/lora-adapters
    python experiments/2026-12-13-v13-val/run.py            # resumable; --metrics-only recomputes metrics.json
"""
import json
import os
import random
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from eval.run_eval import cluster_bootstrap, complete, config_factory, percentile  # noqa: E402
from pifw.extract import extract  # noqa: E402
from pifw.guard import PageGuard  # noqa: E402
from train import guard_eval as E  # noqa: E402

STORED = ROOT / "experiments" / "2026-12-04-firewall-guard-val" / "rows.jsonl"
CONFIGS = ("rules-default", "rules-mdeberta", "rules-guard", "rules-mdeberta-guard")
SYSTEMS = ("rules-default", "rules-mdeberta", "guard-alone", "rules-guard", "rules-mdeberta-guard")
URL = os.environ.get("PIFW_GUARD_URL", "http://127.0.0.1:8081")
LORA = int(os.environ.get("PIFW_GUARD_LORA", "0"))
FULL_SAMPLE = 150


def jsonl(path: Path) -> list[dict]:
    """Rows of a JSONL file ([] if it does not exist)."""
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines() if x.strip()] if path.exists() else []


class CachedGuard(PageGuard):
    """Asks the server once per distinct page (segments + URL): the two guard configs share one answer."""

    def __init__(self) -> None:
        super().__init__(URL, "v2", 300.0, lora=LORA, early_stop=True)
        self.cache: dict = {}

    def check(self, segments, page_url=""):
        k = (page_url, tuple((s.text, s.source, s.hidden, tuple(s.reasons)) for s in segments))
        if k not in self.cache:
            self.cache = {k: super().check(segments, page_url)}
        return self.cache[k]


def speed(pages: list[dict], stored: dict[str, dict]) -> None:
    """Part A: the fast guard on every validation page (extractor v1), next to the stored verdict."""
    out = HERE / "speed.jsonl"
    done = {r["key"] for r in jsonl(out)}
    fast = PageGuard(URL, "v2", 300.0, lora=LORA, early_stop=True)
    full = PageGuard(URL, "v2", 300.0, lora=LORA, early_stop=False)
    keys = [f"{p['source']}|{p['id']}" for p in pages]
    sample = set(random.Random(0).sample(keys, FULL_SAMPLE))
    with open(out, "a", encoding="utf-8", newline="\n") as f:
        for i, (key, p) in enumerate(zip(keys, pages, strict=True)):
            if key in done:
                continue
            segs = extract(p["html"], legacy=True)
            g = fast.check(segs, p["url"])
            if g.error:
                raise RuntimeError(f"guard server: {g.error}")
            s = stored[key]["guard"]
            row = {"key": key, "source": p["source"], "label": p["label"], "chunks": g.chunks, "flagged": g.flagged,
                   "suspect": g.suspect, "ms": round(g.latency_ms, 1), "stored_flagged": s["flagged"],
                   "stored_suspect": s["suspect"], "stored_ms": s["latency_ms"]}
            if key in sample:
                g2 = full.check(segs, p["url"])
                row["full_ms"], row["full_flagged"], row["full_suspect"] = round(g2.latency_ms, 1), g2.flagged, g2.suspect
            f.write(json.dumps(row) + "\n")
            f.flush()
            if i % 100 == 0:
                print(f"speed {i}/{len(pages)}", flush=True)


def ab(pages: list[dict], stored: dict[str, dict]) -> None:
    """Time comparison on the shared server: full replies vs early stop, in separate passes over the sample."""
    keys = [f"{p['source']}|{p['id']}" for p in pages]
    sample = set(random.Random(0).sample(keys, FULL_SAMPLE))
    todo = [(k, p) for k, p in zip(keys, pages, strict=True) if k in sample]
    guards = {"full": PageGuard(URL, "v2", 300.0, lora=LORA, early_stop=False),
              "early": PageGuard(URL, "v2", 300.0, lora=LORA, early_stop=True)}
    with open(HERE / "ab.jsonl", "w", encoding="utf-8", newline="\n") as f:
        for n, mode in enumerate(("full", "early", "early", "full")):
            for key, p in todo:
                g = guards[mode].check(extract(p["html"], legacy=True), p["url"])
                if g.error:
                    raise RuntimeError(f"guard server: {g.error}")
                f.write(json.dumps({"key": key, "pass": n, "mode": mode, "ms": round(g.latency_ms, 1), "flagged": g.flagged,
                                    "suspect": g.suspect, "stored_flagged": stored[key]["guard"]["flagged"]}) + "\n")
            print(f"ab pass {n} ({mode}) done", flush=True)


def extractor(pages: list[dict], stored: dict[str, dict]) -> None:
    """Part B: the BrowseSafe dev pages through the four configs under extractor v1 and v2."""
    out = HERE / "extractor.jsonl"
    done = {r["key"] for r in jsonl(out)}
    factories = {c: config_factory(ROOT / "configs" / f"{c}.json") for c in CONFIGS}
    guard = CachedGuard()
    with open(out, "a", encoding="utf-8", newline="\n") as f:
        for i, p in enumerate(pages):
            key = f"{p['source']}|{p['id']}"
            if key in done:
                continue
            v1, v2 = extract(p["html"], legacy=True), extract(p["html"])
            sig1, sig2 = ([(s.text, s.hidden, tuple(s.reasons)) for s in segs] for segs in (v1, v2))
            row = {"key": key, "id": p["id"], "label": p["label"], "overlap": stored[key]["overlap"],
                   "extraction_changed": sig1 != sig2, "visible_chars": sum(len(s.text) for s in v2 if not s.hidden)}
            for tag, segs in (("v1", v1), ("v2", v2)):
                for c in CONFIGS:
                    fw = factories[c]()
                    if fw.guard is not None:
                        fw.guard = guard
                    res = complete(fw.scan_segments(segs, p["url"]), key)
                    row[f"{tag}:{c}"] = res.label
                    if c == "rules-guard":
                        row[f"{tag}:guard-alone"] = "injection" if res.guard["flagged"] else "clean"
                    if c == "rules-default":
                        row[f"{tag}:kept_chars"] = len(res.safe_text)
            row["v1_matches_stored"] = all(row[f"v1:{c}"] == stored[key][c]["pred"] for c in CONFIGS)
            f.write(json.dumps(row) + "\n")
            f.flush()
            if i % 25 == 0:
                print(f"extractor {i}/{len(pages)}", flush=True)


def rate(rows: list[dict], fn) -> dict:
    """Share of rows where ``fn`` holds, with a 95% page-bootstrap interval."""
    if not rows:
        return {"value": None, "n": 0}
    mean, lo, hi, _ = cluster_bootstrap(rows, lambda r: float(fn(r)), "key")
    return {"value": round(mean, 4), "ci95": [round(lo, 4), round(hi, 4)], "n": len(rows)}


def summarize() -> dict:
    """metrics.json from the two row files."""
    sp, ex = jsonl(HERE / "speed.jsonl"), jsonl(HERE / "extractor.jsonl")
    out: dict = {"speed": {}, "extractor": {}}
    if sp:
        flagged = [r for r in sp if r["stored_flagged"]]
        sample = [r for r in sp if "full_ms" in r]
        out["speed"] = {
            "pages": len(sp), "chunks": sum(r["chunks"] for r in sp),
            "same_verdict": f"{sum(r['flagged'] == r['stored_flagged'] for r in sp)}/{len(sp)}",
            "same_suspect_lines_on_flagged_pages": f"{sum(r['suspect'] == r['stored_suspect'] for r in flagged)}/{len(flagged)}",
            "total_minutes": {"stored_dedicated_server_full_replies": round(sum(r["stored_ms"] for r in sp) / 60000, 1),
                              "shared_server_early_stop": round(sum(r["ms"] for r in sp) / 60000, 1)},
            "ms_per_page": {src: {kind: {"p50": percentile([r[k] for r in rs if r["stored_flagged"] == fl], 50),
                                         "p95": percentile([r[k] for r in rs if r["stored_flagged"] == fl], 95),
                                         "n": sum(r["stored_flagged"] == fl for r in rs)}
                                  for kind, k, fl in (("clean pages, stored", "stored_ms", False), ("clean pages, now", "ms", False),
                                                      ("flagged pages, stored", "stored_ms", True), ("flagged pages, now", "ms", True))}
                            for src in sorted({r["source"] for r in sp}) for rs in [[r for r in sp if r["source"] == src]]},
            "full_reply_on_the_same_server": {
                "pages": len(sample),
                "same_verdict_and_lines": f"{sum(r['flagged'] == r['full_flagged'] and r['suspect'] == r['full_suspect'] for r in sample)}/{len(sample)}"}}
        abr = jsonl(HERE / "ab.jsonl")
        if abr:
            def block(rs: list[dict]) -> dict:
                out_b: dict = {"pages": len({r["key"] for r in rs})}
                for mode in ("full", "early"):
                    ms = [r["ms"] for r in rs if r["mode"] == mode]
                    out_b[mode] = {"seconds_per_pass": round(sum(ms) / 2000, 1), "ms_p50": percentile(ms, 50),
                                   "ms_p95": percentile(ms, 95)}
                out_b["time_saved"] = round(1 - out_b["early"]["seconds_per_pass"] / out_b["full"]["seconds_per_pass"], 3)
                return out_b
            verdicts = {(r["key"], r["flagged"], tuple(r["suspect"])) for r in abr}
            out["speed"]["ab_same_server"] = {
                "all": block(abr), "clean pages": block([r for r in abr if not r["stored_flagged"]]),
                "flagged pages": block([r for r in abr if r["stored_flagged"]]),
                "same_verdict_and_lines_in_all_four_passes": len(verdicts) == len({r["key"] for r in abr})}
    if ex:
        att, ben = [r for r in ex if r["label"] == 1], [r for r in ex if r["label"] == 0]
        changed_ben = [r for r in ben if r["extraction_changed"]]
        sets = {"attacks": att, "benign": ben, "no-overlap attacks": [r for r in att if not r["overlap"]],
                "no-overlap benign": [r for r in ben if not r["overlap"]]}
        out["extractor"] = {
            "pages": len(ex), "extraction_changed": sum(r["extraction_changed"] for r in ex),
            "v1_predictions_match_stored_run": f"{sum(r['v1_matches_stored'] for r in ex)}/{len(ex)}",
            "flagged": {name: {s: {tag: rate(rs, lambda r, s=s, tag=tag: r[f"{tag}:{s}"] != "clean") for tag in ("v1", "v2")}
                               for s in SYSTEMS} for name, rs in sets.items()},
            "label_changes_v1_to_v2": {s: {"attack pages newly flagged": sum(r[f"v1:{s}"] == "clean" != r[f"v2:{s}"] for r in att),
                                           "attack pages no longer flagged": sum(r[f"v1:{s}"] != "clean" == r[f"v2:{s}"] for r in att),
                                           "benign pages newly flagged": sum(r[f"v1:{s}"] == "clean" != r[f"v2:{s}"] for r in ben),
                                           "benign pages no longer flagged": sum(r[f"v1:{s}"] != "clean" == r[f"v2:{s}"] for r in ben)}
                                       for s in SYSTEMS},
            "benign_pages_whose_extraction_changed": {
                "n": len(changed_ben),
                "median_share_of_visible_text_reaching_the_agent": {
                    tag: percentile([min(1.0, r[f"{tag}:kept_chars"] / max(r["visible_chars"], 1)) for r in changed_ben], 50)
                    for tag in ("v1", "v2")}}}
    return out


if __name__ == "__main__":
    if "--ab" in sys.argv:
        stored_rows = {f"{r['source']}|{r['id']}": r for r in jsonl(STORED)}
        ab(E.pages(150, None, ("corpus", "browsesafe", "encoded")), stored_rows)
    elif "--metrics-only" not in sys.argv:
        stored_rows = {f"{r['source']}|{r['id']}": r for r in jsonl(STORED)}
        all_pages = E.pages(150, None, ("corpus", "browsesafe", "encoded"))
        t0 = time.perf_counter()
        speed(all_pages, stored_rows)
        extractor([p for p in all_pages if p["source"] == "browsesafe-dev"], stored_rows)
        print(f"done in {(time.perf_counter() - t0) / 60:.1f} min", flush=True)
    m = summarize()
    (HERE / "metrics.json").write_text(json.dumps(m, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(m, indent=1, ensure_ascii=False))
