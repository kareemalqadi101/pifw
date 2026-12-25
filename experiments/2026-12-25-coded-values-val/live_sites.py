"""An illustration, not a measurement: a few public homepages scanned with the old and the new config (they change daily)."""
import json
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))
from pifw.config import detector_from_dict, firewall_from_dict, read_config  # noqa: E402
from pifw.detector import Detector  # noqa: E402
from pifw.extract import Segment, extract  # noqa: E402
from pifw.fetch import FetchError, fetch_page  # noqa: E402

SITES = ("www.youtube.com", "github.com", "www.wikipedia.org", "ar.wikipedia.org", "www.bbc.com", "www.bbc.com/arabic",
         "www.aljazeera.net", "stackoverflow.com", "www.python.org", "developer.mozilla.org", "www.microsoft.com",
         "www.apple.com", "www.ju.edu.jo", "news.ycombinator.com", "www.nasa.gov")


def get(site):
    try:
        return fetch_page(site)
    except FetchError as e:
        return str(e)


cfg = read_config(ROOT / "configs" / "rules-mdeberta-v14.json")
new = detector_from_dict(cfg, ROOT / "configs")
old = Detector(new.classifier, fusion=new.fusion, warn_t=new.warn_t, block_t=new.block_t)
with ThreadPoolExecutor(8) as ex:
    pages = list(ex.map(get, SITES))
rows = []
for site, p in zip(SITES, pages, strict=True):
    row = {"site": site}
    if isinstance(p, str):
        row["error"] = p
    else:
        segs = extract(p.content) if p.kind == "html" else [Segment(p.content, "text")]
        for name, d in (("old", old), ("new", new)):
            r = firewall_from_dict(cfg, ROOT / "configs", detector=d).scan_segments(segs, p.url)
            top = max(segs, key=lambda s: d.analyze_text(s.text, s.hidden, s.reasons, s.source).score)
            row[name] = {"label": r.label, "score": r.verdict.score, "top_source": top.source, "top": top.text[:90]}
    rows.append(row)
    print(json.dumps(row, ensure_ascii=False))
(HERE / "live_sites.json").write_text(json.dumps(rows, indent=1, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n")
