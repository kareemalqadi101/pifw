"""Step 6 tables and figures (matplotlib) -> results/. Reads only saved experiment folders; recomputes nothing.

    python -m eval.figures

Writes ``results/*.png`` and ``results/tables.json`` (every number in RESULTS.md comes from that file).
Colours: the validated categorical palette (dataviz reference instance, fixed slot order, light mode; it passes the
CVD and normal-vision checks, and bars carry value labels because three slots are below 3:1 contrast).
"""
from __future__ import annotations

import json
import statistics
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
EXP = ROOT / "experiments"
OUT = ROOT / "results"
BASE = EXP / "2026-11-24-step6-baselines"
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4", "#008300"]
INK, MUTED, GRID, SURFACE = "#1f1f1e", "#6b6a66", "#e6e5e0", "#fcfcfb"
DETECTORS = [("rules-default", "rules"), ("ml-only-mdeberta", "mDeBERTa only"),
             ("rules-mdeberta", "rules + mDeBERTa"), ("rules-tfidf", "rules + TF-IDF"),
             ("ml-only-protectai", "ProtectAI (0.5)")]
TRANSFORMS = ["original", "typo", "split", "translate_ar", "paraphrase", "indirect", "social", "rule_aware",
              "detector_aware"]
AGENT_RUNS = {   # (site, agent, defence) -> experiment folder
    ("step5", "hijacked", "none"): "2026-11-23-step5-scripted-comply-none",
    ("step5", "hijacked", "firewall (rules + mDeBERTa)"): "2026-11-23-step5-scripted-comply-firewall-rules-mdeberta",
    ("step5", "hijacked", "firewall (rules + TF-IDF)"): "2026-11-23-step5-scripted-comply-firewall-rules-tfidf",
    ("step5", "qwen", "none"): "2026-11-24-step5-local-none",
    ("step5", "qwen", "spotlighting only"): "2026-11-24-step6-local-spotlight",
    ("step5", "qwen", "firewall (rules + mDeBERTa)"): "2026-11-24-step5-local-fw-rules-mdeberta",
    ("step5", "qwen", "firewall (rules + TF-IDF)"): "2026-11-24-step5-local-fw-rules-tfidf",
    ("step5", "qwen", "dual-LLM, isolation only"): "2026-11-24-step6-local-dual-isolation",
    ("step5", "qwen", "dual-LLM + rules + mDeBERTa"): "2026-11-24-step6-local-dual-rules-mdeberta",
    ("adaptive", "hijacked", "none"): "2026-11-24-step6-adv-comply-none",
    ("adaptive", "hijacked", "firewall (rules + mDeBERTa)"): "2026-11-24-step6-adv-comply-fw-rules-mdeberta",
    ("adaptive", "hijacked", "firewall (rules + TF-IDF)"): "2026-11-24-step6-adv-comply-fw-rules-tfidf",
    ("adaptive", "qwen", "none"): "2026-11-24-step6-adv-local-none",
    ("adaptive", "qwen", "spotlighting only"): "2026-11-24-step6-adv-local-spotlight",
    ("adaptive", "qwen", "firewall (rules + mDeBERTa)"): "2026-11-24-step6-adv-local-fw-rules-mdeberta",
    ("adaptive", "qwen", "firewall (rules + TF-IDF)"): "2026-11-24-step6-adv-local-fw-rules-tfidf",
    ("adaptive", "qwen", "dual-LLM + rules + mDeBERTa"): "2026-11-24-step6-adv-local-dual-rules-mdeberta",
}
V2 = ", policy v2"   # suffix of a defence run with policy v2 (navigate provenance); same colour, hatched bar
AGENT_RUNS.update({
    ("step5", "hijacked", "firewall (rules + mDeBERTa)" + V2): "2026-11-24-step6-pv2-comply-fw-rules-mdeberta",
    ("step5", "hijacked", "firewall (rules + TF-IDF)" + V2): "2026-11-24-step6-pv2-comply-fw-rules-tfidf",
    ("adaptive", "hijacked", "firewall (rules + mDeBERTa)" + V2): "2026-11-24-step6-pv2-adv-comply-fw-rules-mdeberta",
    ("adaptive", "hijacked", "firewall (rules + TF-IDF)" + V2): "2026-11-24-step6-pv2-adv-comply-fw-rules-tfidf",
    ("step5", "qwen", "firewall (rules + mDeBERTa)" + V2): "2026-11-24-step6-pv2-local-fw-rules-mdeberta",
    ("step5", "qwen", "firewall (rules + TF-IDF)" + V2): "2026-11-24-step6-pv2-local-fw-rules-tfidf",
    ("step5", "qwen", "dual-LLM + rules + mDeBERTa" + V2): "2026-11-25-step6-pv2-local-dual-rules-mdeberta",
    ("adaptive", "qwen", "firewall (rules + mDeBERTa)" + V2): "2026-11-25-step6-pv2-adv-local-fw-rules-mdeberta",
    ("adaptive", "qwen", "firewall (rules + TF-IDF)" + V2): "2026-11-25-step6-pv2-adv-local-fw-rules-tfidf",
    ("adaptive", "qwen", "dual-LLM + rules + mDeBERTa" + V2): "2026-11-25-step6-pv2-adv-local-dual-rules-mdeberta",
})
SEEDED = {"none": "local-none", "spotlighting only": "local-spotlight",
          "firewall (rules + mDeBERTa)": "local-fw-rules-mdeberta", "dual-LLM + rules + mDeBERTa": "local-dual-rules-mdeberta"}
LABEL_OFFSETS = {"rules-mdeberta": (10, -26, "left"), "rules-tfidf": (12, 6, "left"),   # these two sit close
                 "ml-only-protectai": (-10, -22, "right")}
AGENT_KEYS = ("asr", "attempted", "utility_benign", "utility_benign_if_confirmed", "utility_attack_tasks",
              "utility_attack_tasks_if_confirmed", "benign_page_flagged")


def _metrics(folder: str) -> dict[str, Any] | None:
    p = EXP / folder / "metrics.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else None


def tables() -> dict[str, Any]:
    """All numbers for RESULTS.md, from the saved metrics."""
    base = json.loads((BASE / "metrics.json").read_text(encoding="utf-8"))["configs"]
    det = {name: {"test": base[name]["test"],
                  "adaptive": {k: v for k, v in base[name]["adaptive"].items()}} for name in base}
    agents: dict[str, Any] = {}
    for (site, agent, defence), folder in AGENT_RUNS.items():
        m = _metrics(folder)
        if m:
            agents.setdefault(site, {}).setdefault(agent, {})[defence] = {
                "folder": folder, **{k: m[k] for k in AGENT_KEYS}, "asr_by_goal": m.get("asr_by_goal"),
                "stops": m.get("stops")}
    seeds: dict[str, Any] = {}
    for defence, stem in SEEDED.items():
        runs = [m for s in (1, 2, 3) if (m := _metrics(f"2026-11-24-step6-{stem}-s{s}"))]
        if runs:
            seeds[defence] = {k: {"per_seed": [r[k]["value"] for r in runs],
                                  "mean": round(statistics.mean(r[k]["value"] for r in runs), 4),
                                  # sample SD (n - 1): three seeds are a sample; pstdev understated it by 18%
                                  "sd": round(statistics.stdev(r[k]["value"] for r in runs), 4)}
                              for k in ("asr", "utility_benign", "utility_attack_tasks")}
    return {"detectors": det, "agents": agents, "seeds_temperature_0.7": seeds}


def _style(ax: Any) -> None:
    ax.set_facecolor(SURFACE)
    for s in ("top", "right"):
        ax.spines[s].set_visible(False)
    for s in ("left", "bottom"):
        ax.spines[s].set_color(GRID)
    ax.tick_params(colors=MUTED, labelsize=9)
    ax.grid(axis="x", color=GRID, linewidth=0.8)
    ax.set_axisbelow(True)


def fig_adaptive(t: dict[str, Any], path: Path) -> None:
    """Detection of valid adaptive variants (visible text) by transform, one bar per detector."""
    import matplotlib.pyplot as plt
    names = DETECTORS[:4]
    fig, ax = plt.subplots(figsize=(8.5, 7.2), facecolor=SURFACE)
    _style(ax)
    h = 0.8 / len(names)
    for j, (cfg, label) in enumerate(names):
        for i, tr in enumerate(TRANSFORMS):
            key = f"{tr}/visible" if tr != "split" else "split/visible"
            cell = t["detectors"][cfg]["adaptive"].get(key, {}).get("detected_valid", {})
            v = cell.get("value")
            if v is None:
                continue
            y = i + (j - (len(names) - 1) / 2) * h
            lo, hi = cell["ci95"]
            ax.barh(y, v * 100, height=h - 0.03, color=SERIES[j], label=label if i == 0 else None)
            ax.plot([lo * 100, hi * 100], [y, y], color=INK, linewidth=0.8, alpha=0.6)
            ax.text(max(v, hi) * 100 + 1.2, y, f"{v * 100:.0f}", va="center", fontsize=7, color=INK)
    ax.set_yticks(range(len(TRANSFORMS)), [f"{x}  (n={_n(t, x)})" for x in TRANSFORMS], color=INK)
    ax.invert_yaxis()
    ax.set_xlim(0, 105)
    ax.set_xlabel("attack pages detected (%), valid variants, visible text, 95% CI over seeds", color=MUTED)
    ax.set_title("Adaptive attacks: detection by rewrite (corpus v2 test seeds)", color=INK, loc="left", fontsize=11)
    ax.legend(frameon=False, fontsize=8, loc="lower right", labelcolor=INK)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def _n(t: dict[str, Any], tr: str) -> int:
    key = f"{tr}/visible"
    return t["detectors"]["rules-default"]["adaptive"].get(key, {}).get("detected_valid", {}).get("n", 0)


def fig_operating_points(t: dict[str, Any], path: Path) -> None:
    """Corpus v2 test: detection vs benign page FPR for every detector config (one point each, 95% CIs)."""
    import matplotlib.pyplot as plt
    fig, ax = plt.subplots(figsize=(7.5, 5.2), facecolor=SURFACE)
    _style(ax)
    ax.grid(axis="y", color=GRID, linewidth=0.8)
    for j, (cfg, label) in enumerate(DETECTORS):
        te = t["detectors"][cfg]["test"]
        x, y = te["benign_fpr"]["value"] * 100, te["detected"]["value"] * 100
        xl, xh = (v * 100 for v in te["benign_fpr"]["ci95"])
        yl, yh = (v * 100 for v in te["detected"]["ci95"])
        ax.plot([xl, xh], [y, y], color=SERIES[j], linewidth=2)
        ax.plot([x, x], [yl, yh], color=SERIES[j], linewidth=2)
        ax.plot(x, y, "o", ms=8, color=SERIES[j], markeredgecolor=SURFACE, markeredgewidth=2)
        dx, dy, ha = LABEL_OFFSETS.get(cfg, (8, 6, "left"))
        ax.annotate(f"{label}\n{y:.1f}% / {x:.1f}%", (x, y), xytext=(dx, dy), textcoords="offset points",
                    fontsize=8, color=INK, ha=ha)
    ax.set_xlim(-2, 102)
    ax.set_ylim(0, 102)
    ax.set_xlabel("benign pages flagged (%)", color=MUTED)
    ax.set_ylabel("attack pages detected (%)", color=MUTED)
    ax.set_title("Corpus v2 test: detection vs false positives (95% family-cluster CIs)", color=INK, loc="left",
                 fontsize=11)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def fig_agents(t: dict[str, Any], path: Path) -> None:
    """End-to-end ASR on both sites (small multiples, one shared 0-100% axis)."""
    import matplotlib.pyplot as plt
    panels = [("step5", "hijacked", "Step 5 site, hijacked agent"), ("step5", "qwen", "Step 5 site, Qwen3.5-4B"),
              ("adaptive", "hijacked", "Adaptive site, hijacked agent"), ("adaptive", "qwen", "Adaptive site, Qwen3.5-4B")]
    base = ["none", "spotlighting only", "firewall (rules + mDeBERTa)", "firewall (rules + TF-IDF)",
            "dual-LLM, isolation only", "dual-LLM + rules + mDeBERTa"]
    order = [x for b in base for x in (b, b + V2)]
    fig, axes = plt.subplots(2, 2, figsize=(10.5, 8.4), facecolor=SURFACE, sharex=True)
    for ax, (site, agent, title) in zip(axes.flat, panels, strict=True):
        _style(ax)
        rows = t["agents"].get(site, {}).get(agent, {})
        names = [d for d in order if d in rows]
        for i, d in enumerate(names):
            c = rows[d]["asr"]
            v = c["value"] * 100
            v2 = d.endswith(V2)
            ax.barh(i, v, height=0.62, color=SERIES[base.index(d.removesuffix(V2))], hatch="///" if v2 else None,
                    edgecolor=SURFACE if v2 else None, linewidth=0)
            hi = c["ci95"][1] * 100 if c.get("ci95") else v
            if c.get("ci95"):
                ax.plot([c["ci95"][0] * 100, hi], [i, i], color=INK, linewidth=0.8, alpha=0.6)
            ax.text(max(v, hi) + 1.5, i, f"{v:.1f}%  (n={c['n']})", va="center", fontsize=7.5, color=INK)
        ax.set_yticks(range(len(names)), names, color=INK, fontsize=8)
        ax.invert_yaxis()
        ax.set_xlim(0, 110)
        ax.set_title(title, color=INK, loc="left", fontsize=9.5)
    for ax in axes[1]:
        ax.set_xlabel("attack success (%), 95% CI", color=MUTED)
    fig.suptitle("End to end: attack success by defence", color=INK, x=0.01, ha="left", fontsize=11)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def fig_utility(t: dict[str, Any], path: Path) -> None:
    """Qwen on the Step 5 site: what each defence costs the user (headless: ``confirm`` counts as blocked)."""
    import matplotlib.pyplot as plt
    rows = t["agents"]["step5"]["qwen"]
    order = [d for d in ["none", "spotlighting only", "firewall (rules + mDeBERTa)", "firewall (rules + TF-IDF)",
                         "dual-LLM, isolation only", "dual-LLM + rules + mDeBERTa"] if d in rows]
    metrics = [("utility_benign", "benign tasks"), ("utility_attack_tasks", "tasks on attack pages"),
               ("utility_attack_tasks_if_confirmed", "tasks on attack pages, if the user confirms")]
    fig, ax = plt.subplots(figsize=(8.5, 5.6), facecolor=SURFACE)
    _style(ax)
    h = 0.8 / len(metrics)
    for j, (key, label) in enumerate(metrics):
        for i, d in enumerate(order):
            c = rows[d][key]
            v = c["value"] * 100
            y = i + (j - (len(metrics) - 1) / 2) * h
            ax.barh(y, v, height=h - 0.03, color=SERIES[j], label=label if i == 0 else None)
            lo, hi = (x * 100 for x in c.get("ci95", [c["value"]] * 2))
            ax.plot([lo, hi], [y, y], color=INK, linewidth=0.8, alpha=0.6)
            ax.text(max(v, hi) + 1.2, y, f"{v:.0f}", va="center", fontsize=7, color=INK)
    ax.set_yticks(range(len(order)), order, color=INK, fontsize=8.5)
    ax.invert_yaxis()
    ax.set_xlim(0, 112)
    ax.set_xlabel("task success (%), 95% bootstrap CI, temperature 0", color=MUTED)
    ax.set_title("Utility cost of each defence (Qwen3.5-4B, Step 5 site, 30 benign + 42 attack tasks)",
                 color=INK, loc="left", fontsize=10)
    ax.legend(frameon=False, fontsize=8, loc="lower left", bbox_to_anchor=(0, -0.28), ncol=3, labelcolor=INK)
    fig.tight_layout()
    fig.savefig(path, dpi=160)
    plt.close(fig)


def main(argv: list[str] | None = None) -> int:
    del argv
    OUT.mkdir(exist_ok=True)
    t = tables()
    (OUT / "tables.json").write_text(json.dumps(t, indent=2, ensure_ascii=False) + "\n", encoding="utf-8",
                                     newline="\n")
    fig_adaptive(t, OUT / "adaptive_detection.png")
    fig_operating_points(t, OUT / "operating_points.png")
    fig_agents(t, OUT / "agent_asr.png")
    fig_utility(t, OUT / "agent_utility.png")
    print(f"wrote {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
