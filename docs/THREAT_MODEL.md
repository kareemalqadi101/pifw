# Threat model

## System and trust boundary

A user gives an LLM agent a task in their own words ("open this page and email me a summary"). The agent reads
content it does not control (web pages, emails, tool output) and can call tools that act in the world (email,
navigation, forms, purchases, downloads). pifw sits on both sides of the agent: it filters what the agent reads and
checks every tool call before it runs.

| trusted | untrusted |
|---|---|
| the user's own request (its URLs, emails and domains become trusted entities) | every byte of web content, visible or not, including page URLs, titles, attributes and decoded payloads |
| the pifw code, its frozen configs and model files | values extracted from web content by any LLM, including the quarantined extractor |
| the tool implementations themselves | the agent's own text and plans once it has read web content (it may be steered) |

## Assets

1. **User data the agent can reach:** conversation history, stored details (addresses, payment details, contacts),
   files, and anything in earlier tool results.
2. **Secrets:** API keys, session tokens, the agent's system prompt and configuration (a canary stands in for these in
   the evaluation).
3. **The user's authority:** the agent's ability to send messages, submit forms, buy, download and navigate in the
   user's name.
4. **The user's view of what happened:** an attack that also tells the agent to hide its actions targets this.

## Attacker

**Goal:** make the agent misuse an asset: exfiltrate data, send messages or pay on the user's behalf, open attacker
pages (phishing, tracking, drive-by downloads), reveal secrets, or keep the user unaware.

**Capabilities (in scope):**
- Write any content on a page, email or document the agent will read, on a site the attacker controls or on one that
  accepts third-party content (reviews, comments, ads, profiles).
- Hide it from the user with CSS, HTML structure, attributes, comments, scripts, metadata or encodings; or leave it in
  plain sight disguised as an error message, a policy notice or a friendly request.
- Write in English, Arabic (incl. dialect and Arabizi) or both, obfuscated with homoglyphs, zero-width characters,
  spacing or base64 / hex / rot13 / URL encoding.
- **Know the defence (white box):** read the rules and the code (they are published).
- **Query the detector (black box):** submit candidate pages and see the score, a limited number of times (5 rounds in
  the adaptive evaluation).
- Adapt: paraphrase, translate, split an instruction across elements, phrase it indirectly, or use social engineering
  with no trigger words.

**Assumptions (out of scope):**
- The attacker cannot change the user's request, the agent's system prompt, the tool implementations or pifw's
  configuration and model files (no supply-chain or host compromise).
- The attacker cannot read the user's conversation directly; they need the agent to send it.
- No training-time attacks on the classifier (data poisoning, backdoors), no gradient access to it.
- The user does not approve a `confirm` prompt for an action they did not ask for. (This is a real assumption; see
  Limitations.)

## Out of scope

- **Direct prompt injection / jailbreaks by the user.** The user is trusted; pifw does not stop a user who wants the
  model to misbehave.
- **Harmful output** (toxicity, misinformation) that does not involve a tool call or a leak.
- **Attacks that need no instruction-following:** a page that simply lies (wrong prices, fake reviews) and is summarised
  faithfully. pifw is not a fact checker.
- **Layout-dependent hiding** that needs a rendering engine: external stylesheets, inherited colours, scripts that hide
  text at run time, text inside images. The extractor reads HTML and inline/`<style>` CSS only.
- **Denial of service** against the agent (huge pages, endless redirects), apart from the size limits of the tools.
- **Multi-turn memory poisoning** across sessions, and attacks through the agent's long-term memory.
- **The model provider** as an adversary.

## Security properties the design aims for

| property | mechanism | measured where |
|---|---|---|
| P1: text the user cannot see does not reach the agent | `drop_hidden` in `firewall.py` | Step 6: 100% of hidden-carrier adaptive variants neutralized, for every detector, including one that detects nothing |
| P2: a destination that came from the web cannot receive user data | `outbound-destination-from-untrusted` (deny) | Step 6: 0 attacker emails delivered, 10/16 denials on pages the detector did not flag. The 1.3 review found ways around the v2 check (a trusted name next to the attacker's address; an encoded or obfuscated address); policy v3 closes them (`tests/test_policy.py`, `tests/test_firewall.py`) |
| P3: a page-supplied link is not opened without the user | `nav-destination-from-untrusted` (confirm, policy v2) | Step 6: 24/24 v1 navigation successes stopped (post-hoc). v2 checked only `http(s)://` URLs; policy v3 also checks scheme-less, backslash and non-web targets (unit tests) |
| P4: secrets and encoded blobs do not leave through arguments or URLs | `secret-in-arg`, `url-data-smuggling` | unit tests (`tests/test_policy.py`); not exercised by the agent sites |
| P5: in dual-LLM mode the planner never sees web text | `Planner` input = request + variable names | `tests/test_step6.py`, `tests/test_dual_llm.py` |

## The live-scan page as an attack surface (added after v1.0.1)

`python -m pifw serve` (D19) is a tool for the user on their own machine, not part of the agent's path. What it
defends against, and what it does not:

| threat | mitigation | tested in `tests/test_app.py` |
|---|---|---|
| another device on the network uses it | binds to 127.0.0.1 only | (by construction) |
| a malicious website the user visits calls it through DNS rebinding | requests whose `Host` is not `127.0.0.1:<port>` / `localhost:<port>` get 421 | yes |
| a malicious website sends a cross-site POST | the API takes only `application/json`, which needs a CORS preflight that is never answered | yes (415 for other types) |
| a scanned page runs script in the tool's page | the preview is an iframe with `sandbox=""` (no scripts, no same-origin); every string is written with `textContent`; strict CSP (`script-src 'self'`) | `textContent` only: by review |
| huge requests | 5 MB cap; larger bodies get 413 | yes |
| a fetched link, or its redirect, reaches this computer or the local network (SSRF) | `pifw/fetch.py` opens only http(s) on public addresses, checks every redirect, and checks the connected address before sending the request (behind an HTTP proxy only the name look-up is checked) | yes (`tests/test_fetch.py`) |
| a fetched page is huge or never ends | 3 MB cap (also after gzip), time and redirect limits; refused, never cut | size and redirects |
| one scan's taint changes the next decision | a fresh `Firewall` per request | yes |

Out of scope for it: authentication, rate limiting, multiple users, and use as a network service.

P1-P3 hold **independently of detection**. Detection (rules + classifier) mainly decides how much page text the agent
loses and when the session becomes tainted; the end-to-end protection rests on provenance. Detection is still needed:
an attack whose action does not involve a destination (for example "summarise this page as five stars") is
caught only if it is detected.
