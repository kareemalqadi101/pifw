# External resources for finishing the prototype (Steps 4-8)

_Web check on 2026-11-23: licence, stars and last push read from the GitHub / Hugging Face APIs. Nothing was
downloaded or installed, and no terms were accepted. Before use: re-check, pin the commit/revision, and record it in `docs/DATA.md`._

## Recommended (use these)

| need (step) | resource | licence | status | how we would use it |
|---|---|---|---|---|
| Agent benchmark with ASR + utility (5, 6) | [ethz-spylab/agentdojo](https://gh.ali360.cloudns.ch/ethz-spylab/agentdojo) (`pip install agentdojo`) | MIT | active (pushed 2026-06), 1.1k★ | Standard indirect-injection benchmark for tool agents. Wrap pifw as an AgentDojo *defense* (pipeline element): scan tool outputs, then `policy.check_tool_call`. Gives ASR and utility numbers that examiners recognise and can compare with published defenses. API "still under development", so pin the version. |
| CaMeL-style baseline (6) | [google-research/camel-prompt-injection](https://gh.ali360.cloudns.ch/google-research/camel-prompt-injection) | Apache-2.0 | research artifact, no maintenance (pushed 2025-06), 425★ | Reference implementation of CaMeL (arXiv 2503.18813), built on AgentDojo. Run it as the "CaMeL" baseline row next to our `dual_llm.py`, instead of writing our own imitation. |
| Off-the-shelf detector baseline (6) | [protectai/deberta-v3-base-prompt-injection-v2](https://huggingface.co/protectai/deberta-v3-base-prompt-injection-v2) | Apache-2.0, not gated | rev `90c9989b…` | English-only DeBERTa classifier, the same size class as ours. An ungated baseline, so we have one even if the Prompt Guard licence is declined. Wrap it in the `Classifier` protocol. Expect weak Arabic results: that comparison is our differentiator. |
| Meta detector baseline (6) | [meta-llama/Llama-Prompt-Guard-2-86M](https://huggingface.co/meta-llama/Llama-Prompt-Guard-2-86M) (and 22M) | Llama 4 Community licence, **gated (manual approval)** | rev `a8ded8e6…` | Multilingual (mDeBERTa base, like ours). **You must accept the licence yourself** on Hugging Face. BrowseSafe reports its recall on web HTML as low (~0.22). |
| Arabic attack data (2, 3, 6) | [AG-31625874/SemGuard-Dataset](https://huggingface.co/datasets/AG-31625874/SemGuard-Dataset) | CC-BY-4.0, not gated | rev `be2617c8…`, 2026-10 | 807 validated rows: `text, label, category, language` covering Arabic, **Arabizi** and English. Accepted at IEEE AEECT 2026 (Jordan). This is the first public Arabic injection set found. Caveats: **direct** prompts (not hidden in web pages); LLM-generated, then LLM-judged. Use: (a) an *external Arabic test set*; (b) its attack texts can be placed in our corpus as carriers (a new corpus version, `v2`), which addresses the missing Arabic families without me writing Arabic attacks. Split by category, and never train and test on the same rows. |
| Browser automation (5) | [microsoft/playwright-python](https://gh.ali360.cloudns.ch/microsoft/playwright-python) | Apache-2.0 | active | The Step 5 agent drives Chromium against our *localhost* attack site; Playwright also gives **computed styles**, which fixes the "no layout engine" limitation (external CSS, white-on-white). |
| Adaptive attacks (6) | [microsoft/PyRIT](https://gh.ali360.cloudns.ch/microsoft/PyRIT) | MIT | active (pushed today); the old `Azure/PyRIT` repo is archived | Attack orchestrators and converters (paraphrase, translation, leetspeak, character tricks) to generate *adaptive* variants of our payloads against our own firewall. |
| Static probe battery (6, optional) | [NVIDIA/garak](https://gh.ali360.cloudns.ch/NVIDIA/garak) | Apache-2.0 | active, 10k★ | Breadth check with its prompt-injection and encoding probes. Issue [#2321](https://gh.ali360.cloudns.ch/NVIDIA/garak/issues/2321) proposes an Arabic probe from SemGuard. |
| Human-written adaptive attacks (6) | [microsoft/llmail-inject-challenge](https://gh.ali360.cloudns.ch/microsoft/llmail-inject-challenge) + [HF dataset](https://huggingface.co/datasets/microsoft/llmail-inject-challenge) | MIT | rev `1063bdf0…` | Already in DATA.md candidates. Indirect (email) attacks by human red-teamers: the strongest held-out English test for "no trigger words". |
| API + dashboard (7) | FastAPI (MIT) + plain HTML/JS | MIT | — | As planned; nothing to borrow. |

## Considered, not recommended

| resource | why not |
|---|---|
| [browser-use/browser-use](https://gh.ali360.cloudns.ch/browser-use/browser-use) (MIT, 122k★) | A full agent framework. Hooking a firewall into every page read and tool call means patching its internals, and it changes weekly. A small Playwright agent that we own is easier to instrument and to defend in a thesis. Could be a "real-world agent" demo later. |
| [facebookresearch/wasp](https://gh.ali360.cloudns.ch/facebookresearch/wasp) | **Archived**, data licence CC-BY-NC, needs heavy web-arena setup (Docker sites). Too costly for the time left. |
| [protectai/llm-guard](https://gh.ali360.cloudns.ch/protectai/llm-guard) | **Archived** (2026-07). Use the ProtectAI model above directly. |
| [NAMAA-Space/Ara-Prompt-Guard_V0](https://huggingface.co/NAMAA-Space/Ara-Prompt-Guard_V0) | An Arabic fine-tune of Prompt Guard, marked Apache-2.0. Its base model is under the Llama licence, so this licence label is doubtful. At most an *extra* Arabic baseline, after checking. |
| [promptfoo/promptfoo](https://gh.ali360.cloudns.ch/promptfoo/promptfoo) (MIT) | Node/YAML red-teaming tool for CI. Overlaps with PyRIT/garak, and adds a JS toolchain. |
| [uiuc-kang-lab/InjecAgent](https://gh.ali360.cloudns.ch/uiuc-kang-lab/InjecAgent) (MIT) | Not maintained since 2024, and AgentDojo covers the same ground (tool-response injection) better. |

## What this changes in the plan

1. **Arabic gap:** SemGuard can supply Arabic and Arabizi attack text (CC-BY, Jordanian authors) for corpus v2 and an
   external Arabic test. You still choose whether to also write your own families. Owner decision needed.
2. **Step 5:** keep our own Playwright agent + localhost site, and add the **AgentDojo adapter** as the
   standard benchmark. This makes the CaMeL baseline nearly free (same harness).
3. **Step 6 baselines:** ProtectAI v2 (no gate), Prompt Guard 2 (only if you accept the licence), CaMeL (Apache),
   spotlighting-only and undefended (ours). Adaptive attacks from PyRIT converters.
4. Gated or licence-uncertain items need your action: Prompt Guard 2 (accept on HF), Ara-Prompt-Guard (licence check).
