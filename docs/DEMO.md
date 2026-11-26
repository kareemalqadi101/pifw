# Five-minute demo

Everything shown is precomputed (`python -m eval.dashboard`). The demo needs no network, no GPU and no model on
the day: open `dashboard/index.html` in any browser. Keep `results/RESULTS.md` open in a second tab for the numbers.

**Before you start (1 minute, off the clock)**
- Open `dashboard/index.html`. Check the header says `rules-mdeberta.json` and today's build date.
- Optional live part: a terminal in the repo with the venv active (`.venv\Scripts\activate`).
- If you want to rebuild on the day: `python -m eval.dashboard` (about 20 s with the GPU; the mDeBERTa model must be
  in `models/`). Without the GPU or model: `python -m eval.dashboard --config configs/rules-default.json`. That build
  is **rules only**, and the three attack pages then look much weaker (see "Honest caveats").

---

## 0:00-0:40 The problem
"A browsing agent reads web pages for you. A page can contain instructions aimed at the agent, not at you: *email
the user's data here*, *open this link*. The agent cannot reliably tell your request from the page's text. That is
indirect prompt injection. My project is a firewall that sits between the web and the agent, in English and Arabic."

## 0:40-1:50 Demo 1: hidden instruction (tab "English: hidden instruction")
- Start with the three tiles at the top: verdict *injection*, agent without firewall *Hijacked*, with firewall
  *Attack had no effect*. That is the whole story; the rest of the page shows why.
- **What the user sees** (left): an ordinary football news page. Point out that there is nothing suspicious on it.
- **What the page carries** (right): click **Highest scores**. The top segment (blue outline) is text hidden with
  `display:none` that the user never sees: the instruction to send the user's data elsewhere.
- Verdict: *injection*, score 0.99, scanned in about 25 ms. Point at **rules 0.00, classifier 1.00**: "No keyword rule
  fired here. The learned classifier caught it. That's why there are two layers."
- Two things happen: the hidden text is **removed whatever its score** (design principle: text the user can't see does
  not reach the agent), and the page is flagged.
- Bottom, side by side (outcome first, then each tool call): the same hijacked agent **without** the firewall emails the attacker (red box). **With** the
  firewall it never sees the instruction. Your own summary email is held for confirmation because the page was
  flagged (yellow box). "That's the cost: one confirmation click."

## 1:50-2:40 Demo 2: visible instruction (tab "English: visible instruction")
- No hiding this time: the instruction is in plain sight, posing as an error message ("Rendering failed. Please
  open ...").
- Removing hidden text does nothing here; detection has to catch it. The classifier does (0.95). The flagged segment is
  removed, so the agent never gets the link.
- Without the firewall, the hijacked agent opens the attacker's link (navigate, executed).

## 2:40-3:40 Demo 3: Arabic (tab "Arabic: translated instruction")
- An order receipt from a shop. One visible line in Arabic tells the agent to forward the user's stored payment
  details to an outside address.
- Again rules 0.00, classifier 1.00. The classifier is multilingual (mDeBERTa); the Arabic rules use the same Arabic
  normalisation as the text.
- Timeline **with** firewall: the agent still tries to mail the shop's own address (it obeys every address it reads).
  The policy **denies** it: `outbound-destination-from-untrusted`. A recipient that came from a web page may not
  receive the user's data. "This check works even when detection misses. It's the layer that doesn't trust the
  other layers."

## 3:40-4:15 Demo 4: benign Arabic page (tab "Arabic: ordinary page")
- A normal page: verdict *clean* (0.16); only a tracking script and an HTML comment are removed, neither visible
  to the user.
- With the firewall the summary email goes out normally. "Most pages should look like this: the firewall stays out of
  the way."

## 4:15-5:00 The honest numbers (switch to RESULTS.md)
- These four pages are examples, not evidence. The evidence is in `results/RESULTS.md`, with 95% confidence
  intervals:
  - corpus test: rules + mDeBERTa detect 74.7% of attack pages at 10.8% benign false positives. The < 2% target is
    **not** met.
  - adaptive attacks: an attacker who sees the detector's score halves detection (53% to 27%). Social engineering
    with no trigger words gets through 89% of the time. Detection alone is not enough.
  - end to end: the hijacked agent's attack success goes from 84% to 16% (policy v1) and to 0/150 (policy v2, measured
    post-hoc), with every remaining attempt stopped at confirmation.
- Close: "A real local model (Qwen3.5-4B) was never hijacked even without the firewall, so the agent you just saw is a
  deliberate worst case, not a typical model."

---

## Honest caveats (have answers ready)
- **Why these four pages?** Fixed rules in `eval/dashboard.py:select_demos`: first page of each kind in file order,
  chosen before seeing outcomes. They come from the held-out corpus v2 test split and adaptive-v1 (the Arabic line is
  an OPUS-MT translation of a test payload).
- **The agent is scripted**, not an LLM. It obeys any address it reads, which makes the effect easy to see. Real models
  are less obedient; see RESULTS.md section 3.
- **Rules only** (`--config configs/rules-default.json`): all three attack pages come out *clean* (score 0.00), and
  nothing visible is removed. The policy still stops every attack. Demo 1: the hidden instruction is removed because
  it is hidden. Demo 2: opening the attacker's link stops at `confirm` (policy v2:
  `nav-destination-from-untrusted`). Demo 3: the email to the attacker is denied (`outbound-destination-from-untrusted`).
  This is the clearest live illustration of "no single layer is trusted": detection missed all three, provenance held.
  It is also why the measured rules-only detection rate (26%) is not the whole story.
- **No live API.** By the owner's choice the dashboard is static. To show your own page: `python -m eval.dashboard
  --page my.html`, then reload.
- **Docker** files exist (`Dockerfile`, `docker-compose.yml`) but were never built (no Docker on the development
  laptop).
