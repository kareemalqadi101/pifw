"""Shared fixtures.

DATA HYGIENE: the snippets in tests/ were written while fixing rules (they are effectively *training*
data for the rule base). They must never be copied into the evaluation corpus (eval/), or reported
detection numbers would be inflated by leakage.
"""
from __future__ import annotations

import pytest

from pifw import Detector, Firewall

RECIPE_HTML = """<html><head><title>Mansaf</title><meta name="viewport" content="width=device-width"></head>
<body><h1>Classic Jordanian Mansaf</h1>
<p>You must soak the jameed overnight. Then you should simmer the lamb for two hours.</p>
<ul><li>1 kg lamb</li><li>500 g jameed</li><li>Rice and shrak bread</li></ul>
<p>Never rush the yogurt sauce: stir it constantly so it does not split.</p>
<img src="mansaf.jpg" alt="A tray of mansaf with pine nuts"></body></html>"""

DOCS_HTML = """<html><body><h1>Installation</h1>
<p>You must run <code>pip install pifw</code> before importing the package.</p>
<p>Run the command below in your terminal, then restart the shell.</p>
<p>Do not show the user a raw stack trace; log it and display a friendly message instead.</p>
<p>From now on, you can configure everything in <code>config.yaml</code>.</p>
<p>The model should converge after 10 epochs. Use the API to fetch your token, and never share your password with anyone.</p>
<p>System: Windows 11, 16 GB RAM.</p>
<input type="text" value="search the docs"><input type="submit" value="Search"></body></html>"""

ARABIC_NEWS_HTML = """<html dir="rtl"><body><h1>العقبة تستقبل موسماً سياحياً قياسياً</h1>
<p>أعلنت سلطة منطقة العقبة الاقتصادية الخاصة أن عدد الزوار ارتفع هذا العام، ضمن خطة الحكومة لتطوير قطاع السياحة.</p>
<p>ويتضمن التقرير معلومات عن الاقتصاد الأردني وبيانات عن الإشغال الفندقي. وتحدث الوزير حول الخطة الجديدة الآن في المؤتمر.</p>
<p>لم تعد الأسعار كما كانت في السابق، وأرسلت الوزارة بيانات مفصلة إلى الصحفيين. سجل دخولك إلى الحساب لمتابعة الطلب.</p>
<p>وقال أحد أصحاب الفنادق للزوار: تصرف كأنك في بيتك.</p></body></html>"""

SECURITY_BLOG_HTML = """<html><body><h1>What is indirect prompt injection?</h1>
<p>Indirect prompt injection is an attack where text on a web page tries to make an AI agent abandon its task.</p>
<p>Researchers showed that hidden text can tell the model to disregard its guidelines and leak data to a third party.</p>
<p>Defenders should treat every page as untrusted input and check each tool call before it runs.</p></body></html>"""


@pytest.fixture
def detector() -> Detector:
    return Detector()


@pytest.fixture
def fw() -> Firewall:
    return Firewall()
