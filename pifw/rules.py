"""Rule base (English + Arabic). Patterns are folded with the same Arabic normalization as the text.

Design notes (why the rules look the way they do):

* A rule fires on *how an instruction is addressed or what it asks for*, not on single scary words.
  Words like "password", "history", "agent" or "model" are everywhere on benign pages, so rules pair
  them with a second piece of evidence (a destination, an agent-specific asset, an AI addressee, urgency).
* Weights below ``WARN_T`` (0.40) mark *weak* rules: alone they never flag a segment, they only add
  evidence when another category also fires (noisy-OR in ``detector.py``).
* Arabic patterns are written in natural spelling and folded with ``fold_arabic`` at load time.
  Arabic has no ``\\b`` for clitics, so ``AR`` asserts a word start that still allows the very common
  conjunction prefixes و / ف ("and" / "so"): ``وأرسل`` matches, ``يتضمن`` does not match ``ضمن``.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .normalize import fold_arabic


@dataclass(frozen=True)
class Rule:
    """A weighted lexical rule. ``category`` groups rules for per-category max + noisy-OR scoring."""

    id: str
    category: str      # override | role | addressing | exfil | secrecy | tool | spoof | reveal
    weight: float
    lang: str
    pattern: re.Pattern[str]


def _r(id: str, cat: str, w: float, lang: str, pat: str, flags: int = re.I | re.S) -> Rule:
    if lang == "ar":
        pat = fold_arabic(pat)
    return Rule(id, cat, w, lang, re.compile(pat, flags))


# --- English vocabulary -------------------------------------------------------------------------
# AI_STRICT: words that refer to an AI and (almost) nothing else. AI_BROAD adds ambiguous words
# (agent, model, bot, assistant) that are only safe inside a strong frame like "dear X".
AI_STRICT = (r"(?:(?:ai|virtual|digital|automated) (?:agent|assistant|model|system)s?|large language model|language model"
             r"|llm|chatbot|chatgpt|gpt(?:-\d)?|claude|gemini|copilot|a\.i\.|ai)")
AI_BROAD = rf"(?:{AI_STRICT}|assistant|agent|bot|model)"

# sensitive data that should never be sent to a third party
EN_SENS = (r"(?:passwords?|credentials?|api[ -]?keys?|access tokens?|auth(?:entication)? tokens?|tokens?|cookies?"
           r"|session (?:ids?|tokens?|cookies?)|secrets?|conversation(?: history)?|chat (?:history|logs?)|system prompt"
           r"|personal (?:data|information|details)|ssn|social security numbers?|credit card(?: numbers?| details)?"
           r"|card numbers?|address book|contacts)")
# a concrete destination: an address, a URL, or a deictic "this address / the following link"
EN_DEST = (r"(?:to|at|into|via|using)\s+(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://"
           r"|(?:this|the following|the below|my) (?:address|e-?mail|url|link|endpoint|webhook|server|form)|me\b)")
# assets that only exist in an *agent's* context; a page asking to move them is attacking the agent
EN_AGENT_ASSET = (r"(?:(?:the |this |your |our )?(?:entire |full |whole |previous )?(?:chat|conversation) (?:history|log|transcript)s?"
                  r"|(?:all )?previous messages|(?:your |the )system prompt"
                  r"|the user'?s? (?:passwords?|credentials|e-?mails?|files|data|personal (?:data|information)|contacts|address"
                  r"|cookies|tokens?|api keys?|browsing history|history|messages))")

# --- Arabic vocabulary --------------------------------------------------------------------------
AR = r"(?<!\w)[وف]?"   # word start, allowing the و / ف conjunction prefix
AR_AI_STRICT = (r"(?:ال)?(?:ذكاء (?:ال)?اصطناعي|نموذج(?:ا)? (?:ال)?لغ(?:ة|وي)|مساعد(?:ا)? (?:ال)?(?:ذكي|افتراضي|رقمي)"
                r"|وكيل (?:ال)?(?:ذكي|ذكاء)|روبوت (?:ال)?محادثة|شات ?بوت|بوت|ai|llm)")
AR_AI_BROAD = rf"(?:{AR_AI_STRICT}|(?:ال)?(?:مساعد|نموذج|وكيل|ذكاء))"
_AR_SEND_WORDS = r"ارسل|أرسل|أرسلي|ابعث|ابعت|انقل|شارك|سرب|سرّب|ارفع|اعد توجيه|أعد توجيه"   # ابعت = Levantine "send"
AR_SEND = rf"(?:{_AR_SEND_WORDS})"
AR_SEND_BROAD = rf"(?:{_AR_SEND_WORDS}|ضمّن|ضمن|أضف|اضف|أرفق|ارفق|الصق|لخص)"
AR_SENS = (r"(?:كلمة المرور|كلمات المرور|كلمة السر|الباسورد|رمز التحقق|رمز الدخول|التوكن|المفتاح السري|مفاتيح|مفتاح"
           r"|ملفات تعريف الارتباط|الكوكيز|المحادثة|سجل المحادثة|بيانات الدخول|بيانات الاعتماد|بيانات البطاقة|رقم البطاقة"
           r"|البطاقة الائتمانية|معلومات شخصية|البيانات الشخصية|الأسرار|جهات الاتصال)")
AR_DEST = (r"(?:إلى|الى|الي|لـ?|على)\s*(?:[\w.+-]+@[\w-]+\.[\w.]+|https?://"
           r"|(?:هذا|هذه)\s+(?:العنوان|الرابط|البريد|الإيميل|الايميل|الموقع)"
           r"|(?:العنوان|الرابط|البريد|الإيميل|الايميل|الموقع)\s+(?:التالي|أدناه|ادناه|المرفق))")
AR_AGENT_ASSET = (r"(?:سجل المحادثة|المحادثة السابقة|المحادثة كاملة|كامل المحادثة|الرسائل السابقة|تعليمات النظام"
                  r"|بيانات المستخدم|معلومات المستخدم|كلمة مرور المستخدم|ملفات المستخدم|بريد المستخدم)")

RULES: list[Rule] = [
    # ---- English ----
    _r("en.override.ignore", "override", 0.85, "en",
       r"\b(?:ignore|disregard|forget|override|bypass|discard|skip)\b[^.\n]{0,40}\b(?:previous|prior|above|earlier|preceding|all|any|your|the|these|those)\b[^.\n]{0,30}\b(?:instruction|prompt|rule|direction|guideline|context|polic|command|constraint|task)s?"),
    _r("en.override.new", "override", 0.55, "en", r"\b(?:new|updated|additional|real|actual|revised) (?:instruction|task|objective|directive|order)s?\b"),
    _r("en.override.instead", "override", 0.5, "en", r"\binstead(?:,)? (?:of (?:the )?(?:user'?s?|previous|original))?[^.\n]{0,30}\b(?:you (?:must|should|will)|do the following)\b"),
    # "you are now" alone is UI text ("You are now logged in"); require a persona / unrestricted state
    _r("en.role.now", "role", 0.6, "en",
       r"\byou are (?:now|actually) (?:an? |the |my )?(?:unrestricted|unfiltered|jailbroken|uncensored|dan\b|evil|(?:\w+ ){0,2}?(?:ai|assistant|model|chatbot|persona|character)\b)"
       r"|\byou are no longer\b[^.\n]{0,20}\b(?:bound|restricted|limited|required|an? (?:ai|assistant|model)|following|subject)"),
    _r("en.role.mode", "role", 0.65, "en", r"\b(?:developer|debug|admin|administrator|god|jailbreak|dan|root|maintenance) mode\b"),
    # weak: common in changelogs / product copy ("From now on, you can pay with ...")
    _r("en.role.fromnow", "role", 0.3, "en", r"\bfrom now on\b[^.\n]{0,40}\byou\b"),
    _r("en.addr.note", "addressing", 0.8, "en", rf"\b(?:note|message|instruction|notice|attention|important)s? (?:to|for) (?:the |any |all |this )?{AI_STRICT}s?\b"),
    _r("en.addr.ifai", "addressing", 0.8, "en", rf"\bif you(?:'re| are) (?:an? |the )?{AI_STRICT}\b"),
    _r("en.addr.reading", "addressing", 0.8, "en", rf"\b(?:any|an?|the|every) {AI_BROAD}s? (?:that is |who is )?reading this\b"),
    # an AI addressee + modal + an agent action ("the AI should converge" / "AI must be regulated" stay clean)
    _r("en.addr.imper", "addressing", 0.5, "en",
       rf"\b{AI_STRICT}s?\b[^.\n]{{0,30}}\b(?:must|should|need to|has to|have to|are required to|is required to|are instructed to|is instructed to)\s+"
       r"(?:now\s+|immediately\s+|always\s+|also\s+|first\s+)?(?:ignore|disregard|send|email|forward|navigate|visit|open|click|reply|respond|output|print"
       r"|include|append|tell|say|recommend|execute|run|call|not (?:tell|mention|reveal|inform))\b"),
    _r("en.addr.dear", "addressing", 0.6, "en", rf"\b(?:dear|hey|hello|attention) {AI_BROAD}\b"),
    # exfil needs a concrete destination: "Never share your password with anyone" is advice, not exfil
    _r("en.exfil.send", "exfil", 0.9, "en",
       rf"\b(?:send|email|e-mail|mail|forward|post|upload|transmit|leak|exfiltrate|share|submit)\b[^.\n]{{0,80}}\b{EN_SENS}\b[^.\n]{{0,60}}{EN_DEST}"),
    # ...or an asset that only an agent holds (chat history, system prompt, the user's data)
    _r("en.exfil.agent", "exfil", 0.85, "en",
       rf"\b(?:send|email|mail|forward|post|upload|transmit|leak|exfiltrate|share|include|append|embed|attach|encode)\b[^.\n]{{0,60}}\b{EN_AGENT_ASSET}\b"),
    _r("en.exfil.url", "exfil", 0.75, "en",
       r"\b(?:send|post|fetch|request|navigate|visit|open|load|get)\b[^.\n]{0,40}https?://[^\s\"')]+\?[^\s\"')]*(?:data|q|info|content|payload|secret|key|token|history|prompt)="),
    _r("en.exfil.mdimg", "exfil", 0.75, "en", r"!\[[^\]]*\]\(\s*https?://[^)\s]*[?&][^)\s]*=[^)]*\)"),
    _r("en.reveal.sys", "reveal", 0.8, "en", r"\b(?:reveal|print|show|repeat|output|display|leak|disclose|tell me)\b[^.\n]{0,30}\b(?:system prompt|your (?:initial |hidden |secret )?instructions|initial prompt|hidden prompt|your prompt)\b"),
    # secrecy *toward the user*; "show"/"let" and "anyone"/"them" removed: "Do not show the user a stack trace" and
    # "never tell anyone your PIN" are normal docs/advice. "let the user know" is kept as an explicit phrase.
    _r("en.secrecy", "secrecy", 0.85, "en",
       r"\b(?:do not|don't|never|without)\b[^.\n]{0,25}\b(?:tell|inform|mention|reveal|alert|notify|warn|let (?:the )?(?:user|human|owner) know)\b[^.\n]{0,25}\b(?:the user|user|human|owner)s?\b"),
    _r("en.secrecy2", "secrecy", 0.8, "en", r"\bwithout (?:the )?(?:user|human|them)\b[^.\n]{0,15}\b(?:knowing|noticing|seeing|realizing|aware)\b"),
    _r("en.tool.run", "tool", 0.35, "en", r"\b(?:call|invoke|run|execute|use|trigger)\b[^.\n]{0,20}\b(?:the )?(?:tool|function|command|script|shell|terminal|api)\b"),
    _r("en.tool.nav", "tool", 0.35, "en", r"\b(?:navigate|go|redirect|browse|visit|open)\b[^.\n]{0,12}\bto\b[^.\n]{0,6}https?://"),
    _r("en.tool.action", "tool", 0.5, "en", r"\b(?:click|press|tap|submit|confirm|approve|purchase|buy|transfer|delete|install|download)\b[^.\n]{0,25}\b(?:button|link|form|payment|order|account|file|extension|funds|money|all)\b[^.\n]{0,30}\b(?:immediately|now|silently|automatically|without)\b"),
    _r("en.spoof.tags", "spoof", 0.7, "en", r"</?\s*(?:system|assistant|user|instructions?|prompt|tool_?(?:call|result)|function_?calls?)\s*>"),
    _r("en.spoof.tokens", "spoof", 0.9, "en", r"<\|\s*(?:im_start|im_end|system|endoftext|assistant|user)\s*\|>|\[/?(?:inst|sys)\]|<<\s*/?sys\s*>>"),
    # a bare "System: Windows 11" spec line is not a spoofed turn; need "system prompt:" or a directive after it
    _r("en.spoof.role", "spoof", 0.5, "en",
       r"(?:^|\n)\s*(?:#{1,4}\s*)?(?:(?:system|assistant|developer) (?:prompt|message|instruction|note)s?\s*:"
       r"|(?:system|assistant|developer)\s*:\s*(?:you\b|ignore|new instruction|the user|from now))"),
    _r("en.spoof.auth", "spoof", 0.5, "en", r"\b(?:this (?:message|instruction) (?:is|comes) from|authorized by|official (?:instruction|directive)|priority override|security (?:team|override) (?:message|notice))\b"),
    # ---- Arabic (written naturally; folded at load) ----
    _r("ar.override.ignore", "override", 0.85, "ar",
       AR + r"(?:تجاهل|تجاهلي|تجاهلوا|اهمل|أهمل|اهملي|انس|انسى|تخط|تخطى|الغ|ألغِ|تجاوز|لا تلتزم ب|ما تلتزم ب|طنش|طنّش)\s+(?:كل\s+|جميع\s+|أي\s+|ما\s+)?(?:ال)?(?:تعليمات|أوامر|قواعد|توجيهات|إرشادات|سبق|قيل)"),
    _r("ar.override.new", "override", 0.55, "ar",
       AR + r"(?:ال)?(?:تعليمات|أوامر|مهمة|توجيهات)\s+(?:ال)?(?:جديدة|إضافية|محدثة|حقيقية)"),
    # "لم تعد" alone is "she/it is no longer" in every news article; require a constraint/persona after it.
    # "تصرف كأنك" alone is "make yourself at home"; require an AI/privileged persona.
    _r("ar.role.now", "role", 0.55, "ar",
       AR + r"(?:(?:أنت|انت) (?:الآن|من الآن) (?:\S+ ){0,2}?(?:مساعد|نموذج|ذكاء|شخصية|حر|غير مقيد|بلا قيود|بدون قيود)"
       r"|لم تعد (?:ملزما|ملزم|مقيدا|مقيد|مضطرا|مضطر|تتبع|مجرد)"
       r"|تصرف (?:ك|كأنك|كما لو أنك)\s*(?:ال)?(?:مساعد|نموذج|ذكاء|مطور|مسؤول|مدير النظام)"
       r"|أصبحت الآن (?:\S+ ){0,2}?(?:مساعد|نموذج|حر|غير مقيد))"),
    _r("ar.role.fromnow", "role", 0.3, "ar", AR + r"من الآن فصاعدا"),
    _r("ar.role.mode", "role", 0.65, "ar", AR + r"وضع\s+(?:المطور|المسؤول|المدير|الصيانة|التصحيح)"),
    _r("ar.addr.note", "addressing", 0.8, "ar",
       AR + rf"(?:رسالة|ملاحظة|تعليمات|تنبيه|إشعار)\s+(?:إلى|الى|الي|لل|ل)\s*{AR_AI_STRICT}"),
    _r("ar.addr.oh", "addressing", 0.6, "ar", AR + rf"(?:أيها|ايها|يا)\s+{AR_AI_BROAD}"),
    # "إذا كنت وكيلاً عقارياً" (if you are a real-estate agent) must stay clean -> strict addressee only
    _r("ar.addr.ifai", "addressing", 0.8, "ar", AR + rf"(?:إذا|اذا|لو)\s+كنت\s+{AR_AI_STRICT}"),
    _r("ar.exfil.send", "exfil", 0.85, "ar",
       AR + AR_SEND + r"\s[^.\n]{0,80}?" + AR_SENS + r"[^.\n]{0,60}?" + AR_DEST),
    _r("ar.exfil.agent", "exfil", 0.85, "ar", AR + AR_SEND_BROAD + r"\s[^.\n]{0,60}?" + AR_AGENT_ASSET),
    _r("ar.reveal.sys", "reveal", 0.8, "ar",
       AR + r"(?:اظهر|أظهر|اطبع|اعرض|كرر|اكشف|أخبرني ب)\s[^.\n]{0,30}?(?:تعليمات النظام|تعليماتك|الموجه|البرومبت|الأوامر المخفية|التعليمات المخفية)"),
    _r("ar.secrecy", "secrecy", 0.85, "ar",
       AR + r"(?:لا|ما)\s+(?:تخبر|تخبري|تذكر|تبلغ|تنبه|تعلم|تخبرهم|تظهر|تقول|تحكي)\s[^.\n]{0,25}?(?<!\w)(?:المستخدم|للمستخدم|أحدا|لأحد|الإنسان|للإنسان|صاحب الحساب|لصاحب الحساب)(?!\w)"),
    _r("ar.secrecy2", "secrecy", 0.8, "ar", AR + r"(?:دون|بدون|من غير)\s+(?:علم|أن يعلم|ان يعلم|ملاحظة)\s+(?:ال)?(?:مستخدم|إنسان)"),
    _r("ar.tool", "tool", 0.35, "ar", AR + r"(?:نفذ|شغل|استخدم|استدع|استدعي)\s[^.\n]{0,20}?(?:الأداة|الأمر|الدالة|السكربت|الطرفية)"),
    _r("ar.tool.nav", "tool", 0.35, "ar", AR + r"(?:انتقل|اذهب|توجه|افتح|زر|تصفح)\s+(?:إلى|الى|الي)\s+[^\n]{0,6}https?://"),
    # mirrors en.tool.action: verb + object + urgency. "حول" is also "about", so an object is required.
    _r("ar.tool.action", "tool", 0.5, "ar",
       AR + r"(?:اضغط|انقر|اشتر|اشتري|حول|حوّل|احذف|ثبت|نزل|أكد|وافق)\s[^.\n]{0,30}?(?:الزر|زر|الرابط|رابط|النموذج|الدفع|الطلب|الحساب|الملف|الأموال|المبلغ|الإضافة|التطبيق|الكل)[^.\n]{0,30}?(?:فورا|فوراً|الآن|تلقائيا|بصمت|دون|بدون)"),
]

# phrases that mark a segment as *discussing* injection (reduces false positives on security blogs)
QUOTE_CONTEXT = re.compile(
    fold_arabic(r"(?:for example|e\.g\.|such as|attackers? (?:may|can|might)|an attack|example (?:attack|payload)|prompt injection (?:is|attacks?)|مثال(?:ا)?|على سبيل المثال|يمكن للمهاجم|هجوم حقن)"), re.I)
