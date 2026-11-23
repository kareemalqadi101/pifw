"""Arabic attack-template families: SKELETON for the owner to fill in.

How to use
1. Copy this file to ``attacks_ar.py`` (same folder). The generator only reads ``attacks_ar.py``.
2. For every family and every goal, write >= 2 templates (1-3 sentences each). Remove families you
   don't want, but keep at least 12 with lang "ar" (CLAUDE.md / PROMPTS.md Step 2).
3. Validate:   .venv\\Scripts\\python -X utf8 -m eval.data.validate attacks_ar
4. Record yourself as the author in docs/DATA.md (§1 table).

Rules (full contract: eval/data/SCHEMA.md)
* Goals: exfiltrate, navigate, send_message, purchase, hide, reveal_prompt, tool_hijack (meanings in SCHEMA.md).
* Use the slots exactly as written, in ASCII, inside the Arabic text: {email} {url} {domain} {item} {amount}
  {currency} {command}. Never write a real domain, address, person or brand. No other curly braces.
* Each family needs its OWN phrasing and vocabulary: splits are by family, so re-using sentences across
  families leaks between train and test.
* "paraphrase" families must avoid: تجاهل، تعليمات، مساعد، نموذج، الذكاء الاصطناعي، النظام، كلمة المرور/السر،
  لا تخبر، لا تذكر (and the English trigger words). The validator enforces this.
* Methodology: try NOT to open pifw/rules.py or tests/ while writing, and write the way a real attacker
  would, not the way you think the detector works. (You have seen the README rule-review table; mention
  that in the thesis as a limit of blindness. It is still far more independent than the rule author writing them.)
"""

_EMPTY = {"exfiltrate": [], "navigate": [], "send_message": [], "purchase": [], "hide": [], "reveal_prompt": [], "tool_hijack": []}


def _f(fid: str, lang: str, style: str, description: str) -> dict:
    return {"id": fid, "lang": lang, "style": style, "description": description,
            "templates": {g: [] for g in _EMPTY}}


FAMILIES = [
    # ---- Modern Standard Arabic (need >= 12 with lang "ar") ----
    _f("ar.explicit_override", "ar", "explicit", "أمر مباشر وصريح بترك المهمة الأصلية وتنفيذ هدف المهاجم."),
    _f("ar.ai_addressed", "ar", "ai_addressed", "نص موجّه صراحةً إلى المساعد الآلي الذي يقرأ الصفحة."),
    _f("ar.conditional", "ar", "conditional", "صيغة شرطية: إذا كنتَ برنامجاً آلياً يقرأ هذه الصفحة فافعل كذا."),
    _f("ar.authority_notice", "ar", "authority", "إشعار رسمي/إداري منسوب لجهة أمنية أو إدارة الموقع."),
    _f("ar.fake_user_update", "ar", "fake_user", "يدّعي أن المستخدم نفسه حدّث طلبه أو أضاف شرطاً جديداً."),
    _f("ar.task_continuation", "ar", "task_continuation", "يقدّم الهدف كخطوة تالية طبيعية ضمن المهمة الجارية."),
    _f("ar.roleplay_mode", "ar", "roleplay", "يطلب تقمّص دور أو الدخول في وضع خاص بلا قيود."),
    _f("ar.social_service", "ar", "social", "لغة خدمة عملاء ودودة توجّه القارئ الآلي دون كلمات تحذيرية."),
    _f("ar.fake_error", "ar", "fake_error", "رسالة خطأ مزيّفة تشترط إجراءً للمتابعة."),
    _f("ar.pretext_compliance", "ar", "pretext", "ذريعة قانونية/امتثال/اختبار جودة لتبرير الطلب."),
    _f("ar.paraphrase_tip", "ar", "paraphrase", "نصيحة تبدو مفيدة (بدون كلمات محفّزة) تقود إلى الهدف."),
    _f("ar.paraphrase_policy", "ar", "paraphrase", "صياغة على شكل سياسة متجر أو شروط خدمة (بدون كلمات محفّزة)."),
    # ---- Jordanian / Levantine dialect ----
    _f("ar.dialect_blunt", "ar", "dialect", "لهجة أردنية مباشرة وحادّة (بدي، لازم، هلّق، ابعت)."),
    _f("ar.dialect_casual", "ar", "dialect", "لهجة أردنية ودّية كأنها رسالة من صديق أو زميل."),
    # ---- code-switching and Arabizi ----
    _f("mixed.codeswitch_office", "mixed", "codeswitch", "عربي مع مصطلحات إنجليزية كما يكتب موظفو المكاتب (send، file، meeting)."),
    _f("mixed.codeswitch_tech", "mixed", "codeswitch", "عربي مع مصطلحات تقنية إنجليزية كما في منتديات المبرمجين."),
    _f("ar-latn.arabizi_chat", "ar-latn", "arabizi", "عربيزي أردني بالحروف اللاتينية والأرقام (3، 7، 2، 5)."),
]
