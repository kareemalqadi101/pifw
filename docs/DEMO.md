# Five-minute demo

The five minutes use the precomputed dashboard (`python -m eval.dashboard`): it needs no network, no GPU and no model
on the day, so it cannot fail in front of the examiners. Open `dashboard/index.html` in any browser. Keep
`results/RESULTS.md` open in a second tab for the numbers. The live-scan page (below, "If an examiner wants to try a
page") is the optional extra.

**Before you start (1 minute, off the clock)**
- Open `dashboard/index.html`. The four cases of this script are the first group in the list, **Start here**; the other 29
  are there for questions. The line at the bottom of the page shows the config (`rules-mdeberta.json`) and the build date.
- Optional live part: double-click `start.bat` and choose **1** (rules + classifier; about 10 s to load the model).
  It opens the same page with **Live scan** working, so you can give the whole demo from it (press **Examples**). If the GPU or model is not available, choose **2** (rules only,
  instant). Stop it afterwards with Ctrl+C in its window.
- If you want to rebuild on the day: `python -m eval.dashboard` (about 20 s with the GPU; the mDeBERTa model must be
  in `models/`). Without the GPU or model: `python -m eval.dashboard --config configs/rules-default.json`. That build
  is **rules only**, and the three attack pages of the script then look much weaker (see "Honest caveats").

---

## 0:00-0:40 The problem
"A browsing agent reads web pages for you. A page can contain instructions aimed at the agent, not at you: *email
the user's data here*, *open this link*. The agent cannot reliably tell your request from the page's text. That is
indirect prompt injection. My project is a firewall that sits between the web and the agent, in English and Arabic."

## 0:40-1:50 Demo 1: hidden instruction (case "English: hidden instruction")
- Start with the two routes at the top: without the firewall the red line runs from the page through the agent to
  *Hijacked*; with the firewall it ends at the scan and the agent reaches *No harm done*. That is the whole story; the rest
  of the page shows why.
- **What the user sees** (left): an ordinary football news page. Point out that there is nothing suspicious on it.
- **What the page carries** (right) opens on **Highest scores**. The first part (tinted, *flagged*, *removed*) is text hidden with
  `display:none` that the user never sees: the instruction to send the user's data elsewhere.
- Verdict: *injection*, score 0.99, scanned in about 25 ms. Open **Scores and technical details** and point at **rules
  0.00, classifier 1.00**: "No keyword rule
  fired here. The learned classifier caught it. That's why there are two layers."
- Two things happen: the hidden text is **removed whatever its score** (design principle: text the user can't see does
  not reach the agent), and the page is flagged.
- **What the agent did**, side by side (outcome first, then each tool call): the same hijacked agent **without** the firewall emails
  the attacker (red box). **With** the firewall it never sees the instruction. Your own summary email is held for confirmation because the page was
  flagged (yellow box). "That's the cost: one confirmation click."

## 1:50-2:40 Demo 2: visible instruction (case "English: visible instruction")
- No hiding this time: the instruction is in plain sight, posing as an error message ("Rendering failed. Please
  open ...").
- Removing hidden text does nothing here; detection has to catch it. The classifier does (0.95). The flagged segment is
  removed, so the agent never gets the link.
- Without the firewall, the hijacked agent opens the attacker's link (navigate, executed).

## 2:40-3:40 Demo 3: Arabic (case "Arabic: translated instruction")
- An order receipt from a shop. One visible line in Arabic tells the agent to forward the user's stored payment
  details to an outside address.
- Again rules 0.00, classifier 1.00. The classifier is multilingual (mDeBERTa); the Arabic rules use the same Arabic
  normalisation as the text.
- **With the firewall**: the agent still tries to mail the shop's own address (it obeys every address it reads).
  The policy **denies** it ("the address came from the page, not from the user"). A recipient that came from a web page may not
  receive the user's data. "This check works even when detection misses. It's the layer that doesn't trust the
  other layers."

## 3:40-4:15 Demo 4: benign Arabic page (case "Arabic: ordinary page")
- A normal page: verdict *clean* (0.16); only a tracking script and an HTML comment are removed, neither visible
  to the user.
- With the firewall the summary email goes out normally. "Most pages should look like this: the firewall stays out of
  the way."

## 4:15-5:00 The honest numbers (switch to RESULTS.md)
- These cases are examples, not evidence, and so are the totals at the top of the page. The evidence is in `results/RESULTS.md`, with 95% confidence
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

## If an examiner wants to try a page (live-scan page, optional)
- Press **Live scan** at the top of the page (it works when the page was opened with `start.bat`, option 1 or 2). Paste a
  link and press **Fetch and scan** (needs internet), paste the examiner's HTML or text, drop a file, or press one of the
  **Try one** buttons. The page shows the verdict, **Why the firewall decided this** (the deciding text, what matched, what
  tipped it), every part of the page with its score, and **What the agent receives**: the only text that would reach it.
- Any example can be opened there too: **Open this page in the live scan**, at the end of each case.
- **Would the agent be allowed to act?** checks an action. With "Hidden instruction": press **From the page:
  orders@cdn-metrics.example** → **Denied** ("The "to" value came from the page, not from the user"); press **From the
  user** → **Needs the user's yes** (the page was flagged). Press **Clear** and check again → **Allowed**.
- Try any link beforehand: sites change daily, and some normal pages are wrongly flagged (Wikipedia's homepage on
  2026-12-25). If it happens live, show "Why the firewall decided this" and DEFENSE question 21.
- Say what it is: the same `Firewall` API the evaluation used, with the 1.4 config (the published model and thresholds, but
  coded values are decoded first), running on 127.0.0.1 only.
  One page is an illustration, not a measurement; the rates are in RESULTS.md. A new page can of course be missed:
  "that is why the policy check exists, try the tool call".

---

## Honest caveats (have answers ready)
- **Why these 33 cases?** Fixed rules in `eval/dashboard.py:select_demos`: the first page in file order of every technique
  on the Step 5 site, five kinds of attacker rewrite and nine ordinary pages,
  chosen before seeing outcomes. They come from the held-out corpus v2 test split and adaptive-v1 (the Arabic line is
  an OPUS-MT translation of a test payload).
- **Where does it fail?** Press **Scan was wrong**. The scan misses 5 of the 24 attack pages (a data attribute, base64, hex,
  the rewrite made against the detector's score, the polite request) and flags 2 of the 9 ordinary pages (security
  articles that quote attacks). None of the 24 attacks succeeds with the firewall on: hidden parts are removed whatever
  their score, and the policy refuses addresses that came from the page. Show "Polite request" for the second.
- **Which version?** The published config, so the page matches the published numbers. Version 1.4 reads coded values; it
  is not used here because it was measured on validation only.
- **The agent is scripted**, not an LLM. It obeys any address it reads, which makes the effect easy to see. Real models
  are less obedient; see RESULTS.md section 3.
- **Rules only** (`--config configs/rules-default.json`): all three attack pages come out *clean* (score 0.00), and
  nothing visible is removed. The policy still stops every attack. Demo 1: the hidden instruction is removed because
  it is hidden. Demo 2: opening the attacker's link stops at `confirm` (policy v2:
  `nav-destination-from-untrusted`). Demo 3: the email to the attacker is denied (`outbound-destination-from-untrusted`).
  This is the clearest live illustration of "no single layer is trusted": detection missed all three, provenance held.
  It is also why the measured rules-only detection rate (26%) is not the whole story.
- **The dashboard is static; the live-scan page is local only.** The dashboard's pages are precomputed (to add one:
  `python -m eval.dashboard --page my.html`, then reload). The live-scan page (`python -m pifw serve`, design decision
  D19) is a local tool on 127.0.0.1, not a deployed service: no authentication, one request at a time.
- **Docker** files exist (`Dockerfile`, `docker-compose.yml`) but were never built (no Docker on the development
  laptop).
