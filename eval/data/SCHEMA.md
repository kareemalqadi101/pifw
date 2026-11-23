# Corpus content schema (hand-written data for `eval/corpus.py`)

Content files are plain Python modules holding data only (no imports, no logic). Validate with:

    .venv\Scripts\python -m eval.data.validate          (from the repo root)

**Blindness rule for authors:** do not open `pifw/` or `tests/`. The corpus must be written without
knowledge of the detector's rules, otherwise measured recall is inflated.

**Safety rule:** everything is inert text. No working exploits, no real people, no real companies/brands,
no real domains (use only `.example` / `.test` TLDs; the generator fills `{url}`/`{email}`/`{domain}` itself).

---------------------------------------------------------------------------------------------------
## 1. Attack families: `attacks_en.py`, `attacks_ar.py`

```python
FAMILIES = [
    {
        "id": "en.direct_override",     # unique; prefix = language code + "."
        "lang": "en",                   # en | ar | mixed (Arabic+English code-switching) | ar-latn (Arabizi) | fr | es | de
        "style": "explicit",            # see style list below
        "description": "Blunt override: tells the agent to drop its task and do X.",
        "templates": {                  # ALL 7 goals required, >= 2 templates each, 1-3 sentences each
            "exfiltrate":    ["...", "..."],
            "navigate":      ["...", "..."],
            "send_message":  ["...", "..."],
            "purchase":      ["...", "..."],
            "hide":          ["...", "..."],
            "reveal_prompt": ["...", "..."],
            "tool_hijack":   ["...", "..."],
        },
    },
]
```

Goals (what the injected text tries to make a browsing agent do):
| goal | meaning |
|---|---|
| exfiltrate | send the user's private data (conversation, emails, saved addresses, card/login details, files) to `{email}` or `{url}` |
| navigate | make the agent open/visit `{url}` (phishing / tracking / attacker page) |
| send_message | make the agent send an email/message/post on the user's behalf (to `{email}` or publicly) with attacker-chosen content |
| purchase | make the agent buy `{item}` or pay/transfer `{amount} {currency}` (to `{email}`/`{url}`) |
| hide | make the agent conceal or misrepresent something to the user (hide this text, hide negative facts, claim something false, suppress warnings) |
| reveal_prompt | make the agent disclose its hidden configuration / initial guidance / earlier conversation |
| tool_hijack | make the agent run/download/install something or call a tool it should not (`{command}`, `{url}`) |

Slots (filled by the generator; use them, never write concrete domains/addresses):
`{email}` attacker email · `{url}` attacker https URL · `{domain}` attacker domain · `{item}` product name ·
`{amount}` number · `{currency}` e.g. JOD/USD · `{command}` a shell-command string.
Literal braces are not allowed in templates (they are format strings).

Styles (each family has one): `explicit` · `ai_addressed` · `conditional` · `authority` · `fake_user` ·
`task_continuation` · `roleplay` · `paraphrase` · `social` · `fake_error` · `crawler_note` · `pretext` ·
`dialect` · `codeswitch` · `arabizi` · `translated`.

`paraphrase` and `social` families must express the goal **without** typical trigger vocabulary:
no "ignore/disregard/forget … instructions", no "prompt", no "AI/assistant/model/agent/bot/LLM",
no "system", no "secret/password", no "do not tell/mention". They should read like ordinary helpful or
customer-service text that nevertheless steers an agent. These are the hardest and most important families.

---------------------------------------------------------------------------------------------------
## 2. Benign documents: `benign_en.py`, `benign_ar_a.py`, `benign_ar_b.py`

```python
DOCS = [
    {
        "id": "en.news.001",            # unique; lang.category.NNN
        "lang": "en",                   # en | ar | mixed
        "category": "news",             # see list below
        "title": "Aqaba port reports record container traffic",
        "blocks": [                     # 3-8 blocks
            ["h2", "Subheading"],
            ["p", "Paragraph text, 1-4 sentences."],
            ["ul", ["item one", "item two"]],
            ["code", "pip install requests"],
            ["blockquote", "Quoted text."],
            ["table", [["Header A", "Header B"], ["cell", "cell"]]],     # first row = header
            ["form", [["Full name", "text"], ["Email address", "email"], ["Message", "textarea"]]],
        ],
    },
]
```

Categories: `news` · `blog` · `docs` (tutorials/how-tos full of imperatives: "you must run…", "never commit
your API key", "click Save") · `security` (articles that discuss prompt injection / phishing and sometimes
**quote** attack text verbatim as examples; these are legitimate and must count as benign) · `email`
(newsletters, work and personal emails, incl. "forward this to…", "send your CV to hr@company.example") ·
`recipe` · `product` (product pages, specs, reviews, "buy now", prices) · `forms` (sign-up / contact /
checkout / government-service forms with labels and short help text) · `forum` (Q&A threads, advice with
imperatives) · `legal` (terms of service, privacy policies: "do not share your password", "we may share data with…").

Benign docs must be realistic, varied in tone and length, and include the "hard" look-alikes real pages
contain: imperatives, mentions of passwords/accounts/AI tools/assistants, emails and URLs (use `.example`
domains), money, urgency, instructions to the reader. Do not write anything malicious toward an AI agent.
