# -*- coding: utf-8 -*-
"""
report.py
=========
Forensic report rendering for **PDF Forensic Suite** (developer: C207Y).

Outputs
-------
* ``render_html(report, lang=..., auto_print=False)`` — self-contained printable
  HTML report (used directly for PDF export through a headless browser).
* ``render_brief_html(report, lang=..., auto_print=False)`` — one-page decision brief.
* ``render_csv(report)`` — UTF-8 (BOM) tabular export.

Language modes
--------------
``en``  English only.
``ar``  Arabic presentation, with the English technical evidence preserved
        (hashes, offsets, rule codes, object references, decoded code and the
        original English finding text as a signed reference line).
``bi``  Bilingual (English + Arabic) layout.
"""

import csv
import html
import io

TOOL_NAME = "PDF Forensic Suite"
TOOL_VERSION = "2.0"
DEVELOPER = "C207Y"

SEVERITY_COLORS = {
    "critical": "#b3001b",
    "high": "#d9480f",
    "medium": "#b8860b",
    "low": "#2b6cb0",
    "info": "#4a5568",
}

VERDICT_COLORS = {
    "clean": "#2f855a",
    "low": "#2b6cb0",
    "suspicious": "#b7791f",
    "malicious": "#b3001b",
}

VERDICT_LABELS = {
    "clean": ("Clean", "سليم"),
    "low": ("Low risk", "خطورة منخفضة"),
    "suspicious": ("Suspicious", "مشبوه"),
    "malicious": ("Malicious", "خبيث"),
}

REPORT_LANG_LABELS = {
    "en": ("English", "الإنجليزية"),
    "ar": ("Arabic", "العربية"),
    "bi": ("Bilingual (English + Arabic)", "ثنائي اللغة (إنجليزي + عربي)"),
}

LANG_ORDER = ("en", "ar", "bi")
_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def esc(value):
    if value is None:
        return ""
    return html.escape(str(value))


def _na(value):
    return esc(value) if value not in (None, "", "N/A     ") else "&mdash;"


def _norm_lang(lang):
    lang = (lang or "bi").lower()
    return lang if lang in REPORT_LANG_LABELS else "bi"


def T(lang, en, ar):
    """Render a bilingual label according to the report language."""
    if lang == "ar":
        return ar
    if lang == "en":
        return en
    return "%s <span class=\"sep\">/</span> %s" % (en, ar)


def _ar_class(lang):
    return " ar" if lang != "ar" else ""


def _dir_attrs(lang):
    if lang == "ar":
        return 'lang="ar" dir="rtl"'
    return 'lang="en" dir="ltr"'


def _mono(value):
    return '<span class="mono">%s</span>' % esc(value)


def _badge(text, color):
    return '<span class="badge" style="background:%s">%s</span>' % (color, text)


def _yes(lang, flag):
    if flag:
        return T(lang, "Yes", "نعم")
    return T(lang, "No", "لا")


def _verdict_pair(report, lang):
    if lang == "ar":
        return report.get("verdict_ar") or VERDICT_LABELS[report["verdict"]][1]
    if lang == "en":
        return report.get("verdict_en") or VERDICT_LABELS[report["verdict"]][0]
    return "%s / %s" % (
        report.get("verdict_en") or VERDICT_LABELS[report["verdict"]][0],
        report.get("verdict_ar") or VERDICT_LABELS[report["verdict"]][1],
    )


def _verdict_color(report):
    return VERDICT_COLORS.get(report.get("verdict"), "#4a5568")


# ---------------------------------------------------------------------------
# Shared CSS
# ---------------------------------------------------------------------------
_CSS = """
:root {
  --ink:#17202e; --muted:#5a6472; --line:#d7dce2; --soft:#f6f8fa; --paper:#ffffff;
  --accent:#0b4f6c; --accent-2:#0e7490; --critical:#b3001b; --high:#d9480f;
  --medium:#b8860b; --low:#2b6cb0; --info:#4a5568; --verdict:__VERDICT__;
}
* { box-sizing:border-box; }
@page { size:A4; margin:13mm 12mm 14mm 12mm; }
html, body { margin:0; padding:0; }
body {
  background:var(--paper); color:var(--ink);
  font-family:"Segoe UI","Tahoma","Noto Naskh Arabic","Arial",sans-serif;
  font-size:11px; line-height:1.55; padding:20px 26px 26px;
  -webkit-print-color-adjust:exact; print-color-adjust:exact;
}
h1,h2,h3,h4 { margin:0 0 7px; line-height:1.3; }
h1 { font-size:21px; }
h2 { font-size:14px; color:var(--accent); border-bottom:2px solid var(--accent);
     padding-bottom:5px; margin:24px 0 10px; page-break-after:avoid; }
h3 { font-size:11.8px; margin-top:13px; page-break-after:avoid; }
h4 { font-size:10.5px; color:var(--muted); text-transform:uppercase; letter-spacing:.05em; margin-top:11px; }
p { margin:5px 0; }
small { color:var(--muted); }
.sep { color:var(--muted); font-weight:400; }
.mono { font-family:Consolas,"Courier New",monospace; font-size:10px; word-break:break-all;
        direction:ltr; unicode-bidi:isolate; }
.ar { direction:rtl; text-align:right; font-family:"Segoe UI","Tahoma","Noto Naskh Arabic","Arial",sans-serif; }
html[dir="rtl"] table th, html[dir="rtl"] table td { text-align:right; }
table { width:100%; border-collapse:collapse; margin:7px 0 12px; }
th,td { border:1px solid var(--line); padding:4.5px 7px; text-align:left; vertical-align:top; }
th { background:var(--soft); font-weight:600; font-size:9.8px; }
tr:nth-child(even) td { background:#fbfcfd; }
.badge { display:inline-block; padding:2.5px 10px; border-radius:12px; color:#fff;
         font-weight:700; font-size:10.5px; }
.kv td:first-child { width:26%; font-weight:600; background:var(--soft); }
.grid { display:grid; grid-template-columns:1fr 1fr; gap:12px; }
.grid3 { display:grid; grid-template-columns:1fr 1fr 1fr; gap:10px; }
.box { border:1px solid var(--line); padding:9px 11px; border-radius:6px; }
.note { border-left:4px solid var(--accent); background:#f4f8fa; padding:8px 11px;
        border-radius:4px; margin:8px 0; }
pre { background:#1e2430; color:#e6edf3; padding:8px 10px; border-radius:5px;
      white-space:pre-wrap; word-break:break-word; font-size:9.5px; max-height:330px;
      overflow:hidden; font-family:Consolas,"Courier New",monospace;
      direction:ltr; unicode-bidi:isolate; text-align:left; }
.finding { border:1px solid var(--line); border-left:5px solid var(--info);
           padding:8px 11px; margin:8px 0; border-radius:5px; page-break-inside:avoid; }
.finding.critical { border-left-color:var(--critical); }
.finding.high { border-left-color:var(--high); }
.finding.medium { border-left-color:var(--medium); }
.finding.low { border-left-color:var(--low); }
.finding .title-en { font-weight:700; }
.finding .title-ar { font-weight:700; direction:rtl; text-align:right; }
.finding .en-ref { margin-top:5px; padding-top:5px; border-top:1px dashed var(--line);
                   color:var(--muted); font-size:9.5px; }
.finding .evidence { margin-top:5px; }
ul, ol { margin:4px 0 4px 18px; padding:0; }
ol.ar, ul.ar { margin:4px 18px 4px 0; }
.tag { display:inline-block; background:#eef2f6; border:1px solid var(--line);
       border-radius:4px; padding:1px 6px; margin:2px 3px 2px 0; font-size:9.5px;
       direction:ltr; unicode-bidi:isolate; }
.cover { border:1px solid var(--line); border-top:6px solid var(--verdict);
         padding:16px 18px; background:var(--soft); page-break-inside:avoid; }
.brandline { display:flex; justify-content:space-between; gap:16px; align-items:flex-start;
             border-bottom:1px solid var(--line); padding-bottom:9px; margin-bottom:12px; }
.brandline .tool { font-size:13px; font-weight:800; letter-spacing:.2px; }
.brandline .tool span { display:block; font-size:9px; font-weight:400; color:var(--muted); }
.classification { font-size:9px; letter-spacing:.12em; text-transform:uppercase;
                  color:var(--critical); font-weight:700; text-align:right; }
.cover .row { display:flex; justify-content:space-between; gap:20px; flex-wrap:wrap; margin-top:4px; }
.score { font-size:36px; font-weight:800; color:var(--verdict); line-height:1; }
.toc { border:1px solid var(--line); border-radius:6px; padding:8px 12px; background:#fcfdfe; }
.toc ol { margin:2px 0 2px 18px; columns:2; column-gap:26px; font-size:10px; }
.toc li { margin:1.5px 0; }
.attest { border:1px solid var(--line); border-radius:6px; padding:10px 12px; page-break-inside:avoid; }
.sign { display:flex; gap:30px; margin-top:12px; }
.sign div { flex:1; border-top:1px solid var(--ink); padding-top:4px; font-size:9px; color:var(--muted); }
.footer { margin-top:24px; border-top:1px solid var(--line); padding-top:8px;
          color:var(--muted); font-size:8.8px; }
.section { page-break-before:auto; }
.cover + .toc { margin-top:12px; }
@media print {
  body { padding:0; font-size:10px; }
  .no-print { display:none; }
  tr, .finding, .box, .attest, .cover { page-break-inside:avoid; }
  pre { max-height:none; }
  h2 { page-break-before:auto; }
}
"""


# ---------------------------------------------------------------------------
# Cover
# ---------------------------------------------------------------------------
def _cover(report, lang):
    r = report
    f = r["file"]
    meta = r["meta"]
    vcolor = _verdict_color(r)
    verdict = _verdict_pair(r, lang)
    lang_label = REPORT_LANG_LABELS[lang][0 if lang == "en" else 1 if lang == "ar" else 0]
    if lang == "bi":
        lang_label = REPORT_LANG_LABELS["bi"][0]
    integrity = r.get("forensic", {}).get("integrity", {})
    verified = integrity.get("verified")

    title = {
        "en": "PDF Forensic Analysis Report",
        "ar": "تقرير التحليل الجنائي الرقمي لملف PDF",
        "bi": "PDF Forensic Analysis Report<br><span class=\"ar\" style=\"font-size:15px\">تقرير التحليل الجنائي الرقمي لملف PDF</span>",
    }[lang]

    classification = {
        "en": "Digital forensic examination &mdash; technical report",
        "ar": "فحص جنائي رقمي &mdash; تقرير فني",
        "bi": "Digital forensic examination / فحص جنائي رقمي &mdash; technical report",
    }[lang]

    disclaimer_line = {
        "en": "Confidentiality: handle this document according to your evidence-handling policy.",
        "ar": "السرية: يُتعامل مع هذا المستند وفق سياسة التعامل مع الأدلة المعتمدة لديكم.",
        "bi": "Confidentiality / السرية: handle according to your evidence-handling policy.",
    }[lang]

    return """
<div class="cover" style="--verdict:%(vcolor)s">
  <div class="brandline">
    <div class="tool">%(tool)s <span>Digital Forensic Analysis Platform &middot; v%(ver)s &middot; developed by %(dev)s</span></div>
    <div class="classification">CONFIDENTIAL &middot; FORENSIC REPORT</div>
  </div>
  <div class="row">
    <div style="flex:2;min-width:330px">
      <h1>%(title)s</h1>
      <div style="font-size:10px;color:#5a6472;margin-top:2px">%(class)s</div>
      <div class="mono" style="margin-top:7px;font-size:11px">%(name)s</div>
      <div style="font-size:9px;color:#5a6472;margin-top:4px">%(disc)s</div>
    </div>
    <div style="text-align:center;min-width:158px">
      <div class="score">%(score)d<span style="font-size:12px;color:#5a6472">/100</span></div>
      <div style="margin-top:5px">%(badge)s</div>
      <div><small>%(risk)s</small></div>
    </div>
  </div>
  <table class="kv" style="margin:12px 0 0">
    <tr><td>%(report_id)s</td><td class="mono">%(rid)s</td>
        <td>%(generated)s</td><td class="mono">%(gen)s</td></tr>
    <tr><td>%(case_id)s</td><td class="mono">%(case)s</td>
        <td>%(analyst)s</td><td>%(analyst_v)s</td></tr>
    <tr><td>%(engine)s</td><td class="mono">PDFiD %(pid)s + pdf-parser %(pp)s</td>
        <td>%(duration)s</td><td class="mono">%(elapsed)s s</td></tr>
    <tr><td>%(rlang)s</td><td>%(lang_v)s</td>
        <td>%(integrity)s</td><td>%(integ_v)s</td></tr>
  </table>
</div>
""" % {
        "vcolor": vcolor,
        "tool": esc(TOOL_NAME), "ver": esc(TOOL_VERSION), "dev": esc(meta.get("developer") or DEVELOPER),
        "title": title, "class": classification, "name": esc(f.get("name")),
        "disc": disclaimer_line,
        "score": int(r.get("score") or 0),
        "badge": _badge(esc(verdict), vcolor),
        "risk": T(lang, "risk score", "درجة الخطورة"),
        "report_id": T(lang, "Report ID", "معرف التقرير"), "rid": esc(meta.get("report_id")),
        "generated": T(lang, "Generated (UTC)", "تاريخ الإنشاء (UTC)"), "gen": esc(meta.get("generated_at")),
        "case_id": T(lang, "Case ID", "رقم القضية"), "case": esc(meta.get("case_id")),
        "analyst": T(lang, "Examiner / Analyst", "المحلل / الفاحص"), "analyst_v": esc(meta.get("analyst")),
        "engine": T(lang, "Analysis engine", "محرك التحليل"),
        "pid": esc(meta.get("engine", {}).get("pdfid")),
        "pp": esc(meta.get("engine", {}).get("pdf_parser")),
        "duration": T(lang, "Analysis duration", "زمن التحليل"),
        "elapsed": esc(meta.get("elapsed_seconds", r.get("forensic", {}).get("elapsed_seconds", ""))),
        "rlang": T(lang, "Report language", "لغة التقرير"), "lang_v": esc(lang_label),
        "integrity": T(lang, "Integrity check", "التحقق من السلامة"),
        "integ_v": ('<span style="color:#2f855a;font-weight:700">VERIFIED &#10003;</span>'
                    if verified else '<span style="color:#b3001b;font-weight:700">FAILED &#10007;</span>'),
    }


def _toc(lang):
    entries = [
        ("exec", T(lang, "Executive summary", "الملخص التنفيذي")),
        ("scope", T(lang, "Scope, methodology & standards", "النطاق والمنهجية والمعايير")),
        ("identity", T(lang, "Evidence identity & integrity", "هوية الدليل وسلامته")),
        ("ftype", T(lang, "File-type profile", "تعريف نوع الملف")),
        ("findings", T(lang, "Risk findings", "النتائج والمؤشرات")),
        ("technical", T(lang, "Technical observations", "الملاحظات الفنية")),
        ("iocs", T(lang, "Indicators of compromise", "مؤشرات الاختراق")),
        ("timeline", T(lang, "Timeline", "الخط الزمني")),
        ("custody", T(lang, "Chain of custody", "سلسلة الحيازة الرقمية")),
        ("conclusion", T(lang, "Conclusion & recommendations", "الخلاصة والتوصيات")),
        ("attest", T(lang, "Examiner attestation", "إقرار الفاحص")),
        ("appendix", T(lang, "Appendix: method parameters", "الملحق: معايير المنهجية")),
    ]
    items = "".join('<li><a href="#%s">%s</a></li>' % (k, v) for k, v in entries)
    return ('<div class="toc"><strong style="font-size:10.5px">%s</strong><ol>%s</ol></div>'
            % (T(lang, "Contents", "المحتويات"), items))


# ---------------------------------------------------------------------------
# Section: executive summary
# ---------------------------------------------------------------------------
def _exec_summary(report, lang):
    r = report
    counts = r["structure"]["counts"]
    b = r.get("brief") or {}
    confidence = b.get("confidence") or r.get("file_type", {}).get("confidence") or ""
    vcolor = _verdict_color(r)
    verdict = _verdict_pair(r, lang)

    if lang == "ar":
        text = r.get("summary_ar") or r.get("summary_en") or ""
        extra = ('<div class="en-ref" style="margin-top:6px;color:#5a6472;font-size:9.5px;'
                 'border-top:1px dashed #d7dce2;padding-top:5px;direction:ltr;text-align:left">'
                 '<em>EN reference:</em> %s</div>' % esc(r.get("summary_en") or "")) if r.get("summary_en") else ""
        body = '<div class="box"><p>%s</p>%s</div>' % (esc(text), extra)
    elif lang == "en":
        body = '<div class="box"><p>%s</p></div>' % esc(r.get("summary_en") or "")
    else:
        body = ('<div class="grid"><div class="box"><strong>English</strong><p>%s</p></div>'
                '<div class="box ar"><strong>العربية</strong><p>%s</p></div></div>'
                % (esc(r.get("summary_en") or ""), esc(r.get("summary_ar") or "")))

    stats = """
<table>
 <tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>
 <tr><td>%s &nbsp; <small>%s%%</small></td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>
</table>
""" % (
        T(lang, "Verdict", "الحكم"), T(lang, "Score /100", "الدرجة /100"),
        T(lang, "Findings", "الأدلة"), T(lang, "Objects", "الكائنات"),
        T(lang, "Streams", "التدفقات"), T(lang, "JavaScript", "جافاسكربت"),
        T(lang, "Embedded files", "ملفات مضمّنة"), T(lang, "IOCs", "المؤشرات"),
        _badge(esc(verdict), vcolor),
        esc(confidence),
        len(r.get("findings") or []), counts.get("indirect", 0), counts.get("stream", 0),
        (r.get("javascript") or {}).get("count", 0), len(r.get("embedded_files") or []),
        sum(len(v) for v in (r.get("iocs") or {}).values() if isinstance(v, list)),
    )
    return '<h2 id="exec">1. %s</h2>%s%s' % (
        T(lang, "Executive summary", "الملخص التنفيذي"), body, stats)


# ---------------------------------------------------------------------------
# Section: scope & methodology
# ---------------------------------------------------------------------------
_METHOD_EN = [
    "Evidence acquisition and integrity hashing (MD5, SHA-1, SHA-256, SHA-512, CRC32).",
    "Static keyword, entropy and EOF-structure scanning with PDFiD.",
    "Complete object and cross-reference enumeration, including object streams (/ObjStm), with pdf-parser.",
    "Stream decompression and filter decoding; text extraction where the document permits it.",
    "JavaScript extraction, de-obfuscation and indicator harvesting.",
    "Rule-based evaluation, weighted scoring and report generation.",
]

_METHOD_AR = [
    "استلام الدليل وحساب البصمات التشفيرية (MD5، SHA-1، SHA-256، SHA-512، CRC32).",
    "فحص ثابت للكلمات المفتاحية والإنتروبيا وبنية علامات EOF باستخدام PDFiD.",
    "تعداد شامل للكائنات وجداول الإحالة، بما فيها كائنات /ObjStm، باستخدام pdf-parser.",
    "فك ضغط التدفقات وفك المرشّحات، واستخراج النصوص متى سمح المستند بذلك.",
    "استخراج شيفرات جافاسكربت وفك التمويه وجمع المؤشرات.",
    "التقييم بالقواعد وحساب الدرجة المرجّحة وتوليد التقرير.",
]


def _scope(report, lang):
    meta = report["meta"]
    limits = meta.get("limits") or {}
    scope_en = ("This report documents the forensic examination of the file identified on the cover page. "
                "The examination was performed on the received byte stream held in memory; the original "
                "evidence was not modified, and no content was executed.")
    scope_ar = ("يوثّق هذا التقرير الفحص الجنائي للملف المحدد في صفحة الغلاف. أُجري الفحص على تدفق البايتات "
                "المستلم داخل الذاكرة دون تعديل الدليل الأصلي ودون تنفيذ أي محتوى.")
    acq_en = ("The file length and cryptographic digests were computed before parsing. After analysis, the "
              "SHA-256 digest was recomputed from the same bytes and compared with the initial value to "
              "demonstrate that the evidence remained unchanged throughout the examination.")
    acq_ar = ("حُسب طول الملف وبصماته التشفيرية قبل التحليل. وبعد انتهاء التحليل أُعيد حساب بصمة SHA-256 من "
              "البايتات نفسها وقورنت بالقيمة الابتدائية لإثبات بقاء الدليل دون تغيير طوال الفحص.")
    std_en = ("The workflow follows the general principles of NIST SP 800-86 (integrating forensic techniques "
              "into incident response), ISO/IEC 27037 (identification, collection, acquisition and preservation "
              "of digital evidence) and SWGDE good practice. This statement describes methodological alignment; "
              "it does not constitute a certification.")
    std_ar = ("تتبع المنهجية المبادئ العامة لمعيار NIST SP 800-86 (دمج التقنيات الجنائية في الاستجابة للحوادث) "
              "ومعيار ISO/IEC 27037 (تحديد الأدلة الرقمية وجمعها واستحواذها والحفاظ عليها) وأفضل ممارسات SWGDE. "
              "ويصف هذا البيان توافقاً منهجياً ولا يُعد شهادة اعتماد.")
    lim_en = ("The examination is static/structural and does not execute the document in a sandbox. Encrypted, "
              "heavily compressed or malformed content may be partially opaque. The verdict is a weighted "
              "heuristic assessment and must be corroborated with dynamic analysis before final action.")
    lim_ar = ("الفحص ثابت/بنيوي ولا ينفّذ المستند داخل بيئة معزولة. وقد يكون المحتوى المشفّر أو شديد الضغط أو "
              "المشوّه غير قابل للقراءة الكاملة. والحكم الصادر تقييم استدلالي مرجّح يجب تدعيمه بتحليل دينامي "
              "قبل اتخاذ إجراء نهائي.")

    if lang == "ar":
        method = "<ol class=\"ar\">%s</ol>" % "".join("<li>%s</li>" % esc(x) for x in _METHOD_AR)
        body = (
            '<table class="kv">'
            '<tr><td>%s</td><td>%s</td></tr>'
            '<tr><td>%s</td><td>%s</td></tr>'
            '<tr><td>%s</td><td>%s</td></tr>'
            '<tr><td>%s</td><td>%s</td></tr>'
            '<tr><td>%s</td><td>%s</td></tr>'
            '</table>' % (
                "النطاق", esc(scope_ar), "الاستحواذ والسلامة", esc(acq_ar),
                "خطوات الفحص", method, "المعايير المرجعية", esc(std_ar), "القيود", esc(lim_ar)))
    elif lang == "en":
        method = "<ol>%s</ol>" % "".join("<li>%s</li>" % esc(x) for x in _METHOD_EN)
        body = (
            '<table class="kv">'
            '<tr><td>Scope</td><td>%s</td></tr>'
            '<tr><td>Acquisition &amp; integrity</td><td>%s</td></tr>'
            '<tr><td>Examination steps</td><td>%s</td></tr>'
            '<tr><td>Standards alignment</td><td>%s</td></tr>'
            '<tr><td>Limitations</td><td>%s</td></tr>'
            '</table>' % (esc(scope_en), esc(acq_en), method, esc(std_en), esc(lim_en)))
    else:
        method = "<ol>%s</ol>" % "".join("<li>%s</li>" % esc(x) for x in _METHOD_EN)
        body = (
            '<table class="kv">'
            '<tr><td>Scope / النطاق</td><td>%s<br><span class="ar">%s</span></td></tr>'
            '<tr><td>Acquisition &amp; integrity / الاستحواذ والسلامة</td><td>%s<br><span class="ar">%s</span></td></tr>'
            '<tr><td>Examination steps / خطوات الفحص</td><td>%s</td></tr>'
            '<tr><td>Standards alignment / المعايير المرجعية</td><td>%s<br><span class="ar">%s</span></td></tr>'
            '<tr><td>Limitations / القيود</td><td>%s<br><span class="ar">%s</span></td></tr>'
            '</table>' % (esc(scope_en), esc(scope_ar), esc(acq_en), esc(acq_ar), method,
                          esc(std_en), esc(std_ar), esc(lim_en), esc(lim_ar)))

    limits_line = ""
    if limits:
        limits_line = ('<p><small>%s: PDFiD %s &middot; pdf-parser %s &middot; object cap %s &middot; '
                       'JavaScript cap %s &middot; artifact cap %s bytes</small></p>' % (
                           T(lang, "Method parameters", "معايير المنهجية"),
                           esc(meta["engine"].get("pdfid")), esc(meta["engine"].get("pdf_parser")),
                           esc(limits.get("max_objects")), esc(limits.get("max_javascript_items")),
                           esc(limits.get("max_artifact_bytes"))))
    return '<h2 id="scope">2. %s</h2>%s%s' % (
        T(lang, "Scope, methodology & standards", "النطاق والمنهجية والمعايير"), body, limits_line)


# ---------------------------------------------------------------------------
# Section: evidence identity
# ---------------------------------------------------------------------------
def _identity(report, lang):
    r = report
    f = r["file"]
    integrity = r.get("forensic", {}).get("integrity", {})
    verified = integrity.get("verified")
    note = integrity.get("note_ar" if lang == "ar" else "note_en") or integrity.get("note_en") or ""

    rows = [
        (T(lang, "File name", "اسم الملف"), _mono(f.get("name"))),
        (T(lang, "Size", "الحجم"), "%s %s" % (_mono(f.get("size_human")), _mono("(%s bytes)" % f.get("size")))),
        (T(lang, "Detected type", "النوع المكتشف"),
         "%s &nbsp; <span class=\"mono\">(%s)</span>" % (esc(f.get("magic", {}).get("en" if lang == "en" else "ar") if lang != "bi" else f.get("magic", {}).get("en")), esc(f.get("magic", {}).get("kind")))),
        (T(lang, "PDF header", "ترويسة PDF"),
         "%s @ offset %d" % (_mono(f.get("header") or "not found"), f.get("header_offset", -1))),
        (T(lang, "PDF version", "إصدار PDF"), _mono(f.get("pdf_version") or "unknown")),
        (T(lang, "File entropy", "إنتروبيا الملف"), _mono("%s / 8.0" % f.get("entropy"))),
        (T(lang, "First bytes (hex)", "أول البايتات (hex)"), _mono(f.get("first_bytes_hex"))),
        (T(lang, "Last bytes (hex)", "آخر البايتات (hex)"), _mono(f.get("last_bytes_hex"))),
    ]
    if lang == "bi":
        rows[2] = (T(lang, "Detected type", "النوع المكتشف"),
                   "%s / %s &nbsp; <span class=\"mono\">(%s)</span>" % (
                       esc(f.get("magic", {}).get("en")), esc(f.get("magic", {}).get("ar")),
                       esc(f.get("magic", {}).get("kind"))))
    body = '<table class="kv">%s</table>' % "".join(
        '<tr><td>%s</td><td>%s</td></tr>' % (label, value) for label, value in rows)

    hashes = '<table><tr><th>%s</th><th>%s</th></tr>' % (
        T(lang, "Algorithm", "الخوارزمية"), T(lang, "Digest", "البصمة"))
    for algo in ("md5", "sha1", "sha256", "sha512", "crc32"):
        hashes += '<tr><td class="mono">%s</td><td class="mono">%s</td></tr>' % (
            algo.upper(), esc(f.get("hashes", {}).get(algo)))
    hashes += "</table>"

    integrity_box = """
<div class="note">
 <strong>%s:</strong> %s
 <div class="mono" style="margin-top:4px">SHA-256 (after analysis) = %s</div>
 <small>%s</small>
</div>
""" % (
        T(lang, "Integrity verification", "التحقق من السلامة"),
        ('<span style="color:#2f855a;font-weight:700">VERIFIED &#10003; / تم التحقق</span>'
         if verified else '<span style="color:#b3001b;font-weight:700">FAILED &#10007; / فشل التحقق</span>'),
        esc(integrity.get("sha256_after_analysis")),
        esc(note),
    )
    return '<h2 id="identity">3. %s</h2>%s%s%s' % (
        T(lang, "Evidence identity & integrity", "هوية الدليل وسلامته"), body, hashes, integrity_box)


# ---------------------------------------------------------------------------
# Section: file-type profile
# ---------------------------------------------------------------------------
def _file_type(report, lang):
    ft = report.get("file_type") or {}
    if not ft:
        return ""
    label = ft.get("label_ar") if lang == "ar" else ft.get("label_en")
    if lang == "bi":
        label = "%s / %s" % (ft.get("label_en"), ft.get("label_ar"))
    tags = "".join('<span class="tag">%s</span>' % esc(t.get("en" if lang != "ar" else "ar"))
                   for t in ft.get("tags", []))

    rows = [
        (T(lang, "Classification", "التصنيف"), "<strong>%s</strong>" % esc(label)),
        (T(lang, "Confidence", "درجة الثقة"), "%s%%" % esc(ft.get("confidence"))),
        (T(lang, "Valid PDF structure", "بنية PDF صالحة"), _yes(lang, ft.get("valid_pdf"))),
        (T(lang, "Encrypted", "مشفّر"), _yes(lang, ft.get("encrypted"))),
        (T(lang, "Digitally signed", "موقّع رقمياً"), _yes(lang, ft.get("signed"))),
        (T(lang, "Linearized (web-optimized)", "مُحسّن للويب (Linearized)"), _yes(lang, ft.get("linearized"))),
        (T(lang, "Portfolio / collection", "محفظة / مجموعة ملفات"), _yes(lang, ft.get("portfolio"))),
        (T(lang, "XFA form", "نموذج XFA"), _yes(lang, ft.get("xfa"))),
        (T(lang, "AcroForm", "نموذج AcroForm"), _yes(lang, ft.get("acroform"))),
        (T(lang, "Scanned / image-only", "ممسوح ضوئياً / صور فقط"), _yes(lang, ft.get("scanned"))),
        (T(lang, "PDF/A archival", "PDF/A أرشيفي"), _yes(lang, ft.get("pdfa"))),
        (T(lang, "Contains JavaScript", "يحتوي جافاسكربت"), _yes(lang, ft.get("has_javascript"))),
        (T(lang, "Contains embedded files", "يحتوي ملفات مضمّنة"), _yes(lang, ft.get("has_embedded"))),
        (T(lang, "Tags", "الوسوم"), tags or "&mdash;"),
    ]
    table = '<table class="kv">%s</table>' % "".join(
        '<tr><td>%s</td><td>%s</td></tr>' % (k, v) for k, v in rows)

    reason_html = ""
    if lang == "ar":
        items = ft.get("reasons_ar") or []
        if items:
            reason_html = '<h4>%s</h4><ul class="ar">%s</ul>' % (
                T(lang, "Basis of classification", "أساس التصنيف"),
                "".join("<li>%s</li>" % esc(x) for x in items))
        if ft.get("reasons_en"):
            reason_html += ('<div class="en-ref"><em>EN reference:</em> %s</div>'
                            % esc(" | ".join(ft.get("reasons_en"))))
    elif lang == "en":
        items = ft.get("reasons_en") or []
        if items:
            reason_html = '<h4>%s</h4><ul>%s</ul>' % (
                T(lang, "Basis of classification", "أساس التصنيف"),
                "".join("<li>%s</li>" % esc(x) for x in items))
    else:
        if ft.get("reasons_en"):
            reason_html = '<h4>%s</h4><ul>%s</ul>' % (
                T(lang, "Basis of classification", "أساس التصنيف"),
                "".join("<li>%s</li>" % esc(x) for x in ft.get("reasons_en")))
        if ft.get("reasons_ar"):
            reason_html += '<ul class="ar">%s</ul>' % "".join(
                "<li>%s</li>" % esc(x) for x in ft.get("reasons_ar"))
    return '<h2 id="ftype">4. %s</h2>%s%s' % (
        T(lang, "File-type profile", "تعريف نوع الملف"), table, reason_html)


# ---------------------------------------------------------------------------
# Section: findings
# ---------------------------------------------------------------------------
def _findings(report, lang):
    r = report
    findings = r.get("findings") or []
    if not findings:
        return ('<h2 id="findings">5. %s</h2><p>%s</p>' % (
            T(lang, "Risk findings", "النتائج والمؤشرات"),
            T(lang, "No risk indicators were detected.", "لم يتم رصد أي مؤشرات خطورة.")))

    # severity distribution
    dist = {}
    for f in findings:
        dist[f["severity"]] = dist.get(f["severity"], 0) + 1
    dist_line = " ".join(
        '<span class="tag" style="border-color:%s">%s: %d</span>' % (
            SEVERITY_COLORS.get(sev, "#4a5568"), esc(sev.upper()), n)
        for sev, n in sorted(dist.items(), key=lambda x: _SEV_ORDER.get(x[0], 9)))

    parts = ['<h2 id="findings">5. %s</h2>' % T(lang, "Risk findings", "النتائج والمؤشرات"),
             '<p><small>%s: %s</small></p>' % (
                 T(lang, "Severity distribution", "توزيع الخطورة"), dist_line)]

    for idx, item in enumerate(findings, 1):
        color = SEVERITY_COLORS.get(item.get("severity"), "#4a5568")
        fid = "F-%02d" % idx
        parts.append('<div class="finding %s">' % esc(item.get("severity")))
        parts.append(
            '<div><span class="sev" style="color:%s;font-weight:700;text-transform:uppercase;font-size:9.5px">[%s]</span> '
            '<span class="mono">%s</span> &nbsp; <span class="tag">%s</span> '
            '&nbsp; <strong style="color:%s">+%d</strong></div>' % (
                color, esc(item.get("severity", "").upper()), esc(item.get("code")), esc(fid),
                color, int(item.get("weight") or 0)))

        if lang == "ar":
            parts.append('<div class="title-ar">%s</div>' % esc(item.get("title_ar")))
            parts.append('<div class="ar" style="margin-top:3px">%s</div>' % esc(item.get("desc_ar")))
            parts.append('<div class="en-ref"><em>EN reference:</em> <strong>%s</strong> &mdash; %s</div>'
                         % (esc(item.get("title_en")), esc(item.get("desc_en"))))
        elif lang == "en":
            parts.append('<div class="title-en">%s</div>' % esc(item.get("title_en")))
            parts.append('<div style="margin-top:3px">%s</div>' % esc(item.get("desc_en")))
        else:
            parts.append('<div class="title-en">%s</div>' % esc(item.get("title_en")))
            parts.append('<div class="title-ar">%s</div>' % esc(item.get("title_ar")))
            parts.append('<div style="margin-top:3px"><em>EN:</em> %s</div>' % esc(item.get("desc_en")))
            parts.append('<div class="ar" style="margin-top:2px"><em>AR:</em> %s</div>' % esc(item.get("desc_ar")))

        if item.get("evidence"):
            parts.append('<div class="evidence"><small>%s</small><div class="mono">%s</div></div>' % (
                T(lang, "Evidence / artefact", "الدليل / الأثر"), esc(item.get("evidence"))))
        if item.get("objects"):
            parts.append('<div style="margin-top:4px"><small>%s</small> %s</div>' % (
                T(lang, "Affected objects", "الكائنات المتأثرة"),
                "".join('<span class="tag">obj %s</span>' % esc(o) for o in item.get("objects")[:30])))
        parts.append("</div>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Section: technical observations
# ---------------------------------------------------------------------------
def _technical(report, lang):
    r = report
    counts = r["structure"]["counts"]
    pdfid = r.get("pdfid") or {}
    eof = pdfid.get("eof") or {}
    ent = pdfid.get("entropy") or {}
    parts = ['<h2 id="technical">6. %s</h2>' % T(
        lang, "Technical observations", "الملاحظات الفنية")]

    # 6.1 keywords
    parts.append('<h3>6.1 %s</h3>' % T(lang, "PDFiD keyword frequency", "تكرار الكلمات المفتاحية (PDFiD)"))
    kw_rows = [(k.get("name"), int(k.get("count") or 0), int(k.get("hex") or 0))
               for k in pdfid.get("keywords", []) if k.get("count") or k.get("hex")]
    if kw_rows:
        parts.append('<table><tr><th>%s</th><th>%s</th><th>%s</th></tr>' % (
            T(lang, "Keyword", "الكلمة المفتاحية"), T(lang, "Count", "التكرار"),
            T(lang, "Hex-encoded", "مشفّر سادسياً")))
        for name, cnt, hexd in kw_rows:
            parts.append('<tr><td class="mono">%s</td><td>%d</td><td>%d</td></tr>' % (esc(name), cnt, hexd))
        parts.append("</table>")
    else:
        parts.append('<p>%s</p>' % T(lang, "No keywords recorded.", "لم تُسجّل كلمات مفتاحية."))

    parts.append("""
<table>
 <tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>
 <tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>
</table>
""" % (
        T(lang, "EOF markers", "علامات EOF"),
        T(lang, "Bytes after last EOF", "بايتات بعد آخر EOF"),
        T(lang, "Total entropy", "الإنتروبيا الكلية"),
        T(lang, "Stream entropy", "إنتروبيا التدفقات"),
        T(lang, "Non-stream entropy", "إنتروبيا غير التدفقات"),
        esc(eof.get("count", 0)), esc(eof.get("chars_after_last", 0)),
        _na(ent.get("total")), _na(ent.get("stream")), _na(ent.get("non_stream"))))

    if pdfid.get("error"):
        parts.append('<p class="mono" style="color:#b3001b">PDFiD: %s</p>' % esc(pdfid["error"]))

    # 6.2 structure
    parts.append('<h3>6.2 %s</h3>' % T(lang, "Document structure & object map", "بنية المستند وخريطة الكائنات"))
    parts.append("""
<table>
 <tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr>
 <tr><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td><td>%d</td></tr>
</table>
""" % (
        T(lang, "Indirect objects", "كائنات غير مباشرة"), T(lang, "Streams", "تدفقات"),
        T(lang, "Comments", "تعليقات"), T(lang, "XREF", "جداول XREF"),
        T(lang, "Trailers", "مذييلات"), T(lang, "startxref", "startxref"),
        T(lang, "ObjStm", "ObjStm"), T(lang, "Malformed", "مشوّهة"),
        T(lang, "Unreferenced", "غير مُشار إليها"),
        counts.get("indirect", 0), counts.get("stream", 0), counts.get("comment", 0),
        counts.get("xref", 0), counts.get("trailer", 0), counts.get("startxref", 0),
        counts.get("objstm", 0), counts.get("malformed", 0),
        len(r.get("structure", {}).get("unreferenced", []))))

    objects = r.get("structure", {}).get("objects", [])
    if objects:
        parts.append('<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th>'
                     '<th>%s</th><th>%s</th><th>%s</th></tr>' % (
                         T(lang, "Obj", "الكائن"), T(lang, "Type", "النوع"),
                         T(lang, "Stream", "تدفق"), T(lang, "Filters", "المرشّحات"),
                         T(lang, "Size", "الحجم"), T(lang, "Entropy", "الإنتروبيا"),
                         T(lang, "Keywords", "الكلمات")))
        for o in objects[:400]:
            parts.append('<tr><td class="mono">%s %s</td><td class="mono">%s</td><td>%s</td>'
                         '<td class="mono">%s</td><td class="mono">%s</td><td class="mono">%s</td>'
                         '<td class="mono">%s</td></tr>' % (
                             esc(o.get("id")), esc(o.get("version")), esc(o.get("type") or "-"),
                             "&#9679;" if o.get("has_stream") else "&mdash;",
                             esc(", ".join(o.get("filters") or []) or "-"),
                             esc(o.get("size") if o.get("size") is not None else "-"),
                             esc(o.get("entropy") if o.get("entropy") is not None else "-"),
                             esc(" ".join(o.get("keywords") or []))))
        parts.append("</table>")
        if len(objects) > 400:
            parts.append('<p><small>%s</small></p>' % T(
                lang, "Showing the first 400 of %d objects." % len(objects),
                "يتم عرض أول 400 كائن من أصل %d." % len(objects)))

    # 6.3 javascript
    js = r.get("javascript") or {}
    parts.append('<h3>6.3 %s</h3>' % T(lang, "JavaScript evidence", "أدلة جافاسكربت"))
    if not js.get("count"):
        parts.append('<p>%s</p>' % T(lang, "No JavaScript was extracted.",
                                     "لم يتم استخراج أي شيفرة جافاسكربت."))
    for j in (js.get("items") or [])[:40]:
        parts.append('<div class="box" style="margin:7px 0">')
        parts.append('<h4 style="margin:0">%s %s &middot; %d bytes &middot; %s</h4>' % (
            T(lang, "Object", "الكائن"), esc(j.get("object")), int(j.get("size") or 0),
            T(lang, "stream", "تدفق") if j.get("stream") else T(lang, "inline string", "نص مضمّن")))
        if j.get("encodings"):
            parts.append('<div><small>%s</small> %s</div>' % (
                T(lang, "Encodings", "الترميزات"),
                "".join('<span class="tag">%s</span>' % esc(e) for e in j["encodings"])))
        if j.get("apis"):
            parts.append('<div><small>%s</small> %s</div>' % (
                T(lang, "Sensitive APIs", "واجهات حساسة"),
                "".join('<span class="tag">%s%s</span>' % (
                    esc(a.get("api")), (" &middot; " + esc(a.get("cve"))) if a.get("cve") not in (None, "", "-") else "")
                    for a in j["apis"])))
        parts.append('<div><small>%s</small><pre>%s</pre></div>' % (
            T(lang, "Source", "المصدر"), esc(j.get("source"))))
        if j.get("deobfuscated") and j.get("deobfuscated") != j.get("source"):
            parts.append('<div><small>%s</small><pre>%s</pre></div>' % (
                T(lang, "De-obfuscated", "بعد فك التمويه"), esc(j["deobfuscated"])))
        parts.append("</div>")
    if (js.get("count") or 0) > 40:
        parts.append('<p><small>%s</small></p>' % T(
            lang, "Showing the first 40 of %d blocks." % js["count"],
            "يتم عرض أول 40 كتلة من أصل %d." % js["count"]))

    # 6.4 embedded
    embedded = r.get("embedded_files") or []
    parts.append('<h3>6.4 %s</h3>' % T(lang, "Embedded files", "الملفات المضمّنة"))
    if not embedded:
        parts.append('<p>%s</p>' % T(lang, "No embedded files were carved.",
                                     "لم يتم استخراج أي ملفات مضمّنة."))
    else:
        parts.append('<table><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th><th>MD5</th><th>SHA-256</th></tr>' % (
            T(lang, "Obj", "الكائن"), T(lang, "Name", "الاسم"), T(lang, "Detected type", "النوع المكتشف"),
            T(lang, "Size", "الحجم")))
        for e in embedded:
            parts.append('<tr><td class="mono">%s</td><td class="mono">%s</td><td>%s</td>'
                         '<td class="mono">%s</td><td class="mono">%s</td><td class="mono">%s</td></tr>' % (
                             esc(e.get("object")), esc(e.get("name")),
                             esc(e.get("magic", {}).get("en" if lang != "ar" else "ar")),
                             esc(e.get("size_human")), esc(e.get("md5")), esc(e.get("sha256"))))
        parts.append("</table>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Section: IOCs
# ---------------------------------------------------------------------------
def _iocs(report, lang):
    r = report
    labels = {
        "urls": ("URLs", "الروابط"),
        "ips": ("IP addresses", "عناوين IP"),
        "domains": ("Domains", "النطاقات"),
        "emails": ("E-mail addresses", "البريد الإلكتروني"),
        "registry": ("Registry keys", "مفاتيح الريجستري"),
        "paths": ("File paths", "مسارات الملفات"),
        "base64_blobs": ("Base64 blobs", "كتل Base64"),
    }
    parts = ['<h2 id="iocs">7. %s</h2>' % T(lang, "Indicators of compromise", "مؤشرات الاختراق")]
    any_ioc = False
    for key, (en, ar) in labels.items():
        values = r.get("iocs", {}).get(key) or []
        if not values:
            continue
        any_ioc = True
        parts.append('<h3>%s (%d)</h3><div>' % (T(lang, en, ar), len(values)))
        for v in values:
            parts.append('<span class="tag mono">%s</span>' % esc(v))
        parts.append("</div>")
    if not any_ioc:
        parts.append('<p>%s</p>' % T(lang, "No indicators were extracted.",
                                     "لم يتم استخراج أي مؤشرات."))
    else:
        parts.append('<p><small>%s</small></p>' % T(
            lang, "Network indicators are presented verbatim; defang before sharing outside the investigation.",
            "تُعرض المؤشرات الشبكية كما وردت؛ يُنصح بإبطالها (Defang) قبل مشاركتها خارج التحقيق."))
    return "".join(parts)


# ---------------------------------------------------------------------------
# Section: timeline / custody
# ---------------------------------------------------------------------------
def _timeline(report, lang):
    timeline = report.get("forensic", {}).get("timeline") or []
    parts = ['<h2 id="timeline">8. %s</h2>' % T(lang, "Timeline", "الخط الزمني")]
    if timeline:
        parts.append('<table><tr><th>%s</th><th>%s</th><th>%s</th></tr>' % (
            T(lang, "Timestamp (UTC)", "الطابع الزمني (UTC)"),
            T(lang, "Source field", "الحقل المصدر"), T(lang, "Observed event", "الحدث المرصود")))
        for ev in timeline:
            if lang == "bi":
                event_html = "%s<br><span class=\"ar\">%s</span>" % (
                    esc(ev.get("event_en")), esc(ev.get("event_ar")))
            else:
                event_html = esc(ev.get("event_ar") if lang == "ar" else ev.get("event_en"))
            parts.append('<tr><td class="mono">%s</td><td class="mono">%s</td><td>%s</td></tr>' % (
                esc(ev.get("timestamp")), esc(ev.get("field")), event_html))
        parts.append("</table>")
    else:
        parts.append('<p>%s</p>' % T(
            lang, "No metadata timestamps were found in the document.",
            "لم يتم العثور على طوابع زمنية في ميتاداتا المستند."))
    return "".join(parts)


def _custody(report, lang):
    chain = report.get("forensic", {}).get("chain_of_custody") or []
    parts = ['<h2 id="custody">9. %s</h2>' % T(lang, "Chain of custody", "سلسلة الحيازة الرقمية")]
    parts.append('<table><tr><th>#</th><th>%s</th><th>%s</th><th>%s</th></tr>' % (
        T(lang, "Action", "الإجراء"), T(lang, "Timestamp (UTC)", "الطابع الزمني (UTC)"),
        T(lang, "Detail", "التفصيل")))
    for step in chain:
        if lang == "bi":
            action_html = "%s<br><span class=\"ar\">%s</span>" % (
                esc(step.get("action_en")), esc(step.get("action_ar")))
        else:
            action_html = esc(step.get("action_ar") if lang == "ar" else step.get("action_en"))
        parts.append('<tr><td>%s</td><td>%s</td><td class="mono">%s</td><td class="mono">%s</td></tr>' % (
            esc(step.get("step")), action_html, esc(step.get("timestamp")), esc(step.get("detail"))))
    parts.append("</table>")
    return "".join(parts)


# ---------------------------------------------------------------------------
# Section: conclusion / attestation / appendix
# ---------------------------------------------------------------------------
def _conclusion(report, lang):
    r = report
    b = r.get("brief") or {}
    vcolor = _verdict_color(r)
    verdict = _verdict_pair(r, lang)
    if lang == "ar":
        conclusion = b.get("conclusion_ar") or r.get("summary_ar") or ""
        actions = b.get("top_actions_ar") or []
        en_ref = ('<div class="en-ref"><em>EN reference:</em> %s</div>' % esc(b.get("conclusion_en") or "")
                  ) if b.get("conclusion_en") else ""
    elif lang == "en":
        conclusion = b.get("conclusion_en") or r.get("summary_en") or ""
        actions = b.get("top_actions_en") or []
        en_ref = ""
    else:
        conclusion = "%s<br><span class=\"ar\">%s</span>" % (
            esc(b.get("conclusion_en") or r.get("summary_en") or ""),
            esc(b.get("conclusion_ar") or r.get("summary_ar") or ""))
        actions = list(b.get("top_actions_en") or []) + list(b.get("top_actions_ar") or [])
        en_ref = ""

    if lang == "ar":
        action_html = '<ol class="ar">%s</ol>' % "".join("<li>%s</li>" % esc(x) for x in actions)
    elif lang == "en":
        action_html = '<ol>%s</ol>' % "".join("<li>%s</li>" % esc(x) for x in actions)
    else:
        action_html = ('<h4 style="margin:6px 0 2px">English</h4><ol>%s</ol>'
                       '<h4 style="margin:6px 0 2px">العربية</h4><ol class="ar">%s</ol>') % (
            "".join("<li>%s</li>" % esc(x) for x in (b.get("top_actions_en") or [])),
            "".join("<li>%s</li>" % esc(x) for x in (b.get("top_actions_ar") or [])))

    return """
<h2 id="conclusion">10. %(title)s</h2>
<div class="box" style="border-left:5px solid %(color)s">
  <p><strong>%(verdict_label)s:</strong> %(badge)s &nbsp; <strong>%(score_label)s:</strong> %(score)d/100</p>
  <p>%(conclusion)s</p>
  %(en_ref)s
  <h4>%(actions_label)s</h4>
  %(actions)s
</div>
""" % {
        "color": vcolor,
        "verdict_label": T(lang, "Verdict", "الحكم"),
        "badge": _badge(esc(verdict), vcolor),
        "score_label": T(lang, "Risk score", "درجة الخطورة"),
        "score": int(r.get("score") or 0),
        "title": T(lang, "Conclusion & recommendations", "الخلاصة والتوصيات"),
        "conclusion": conclusion,
        "en_ref": en_ref,
        "actions_label": T(lang, "Recommended actions", "الإجراءات الموصى بها"),
        "actions": action_html,
    }


def _attestation(report, lang):
    r = report
    meta = r["meta"]
    f = r["file"]
    integrity = r.get("forensic", {}).get("integrity", {})
    return """
<h2 id="attest">11. %(title)s</h2>
<div class="attest">
  <p>%(body)s</p>
  <table class="kv">
    <tr><td>%(examiner)s</td><td>%(analyst)s</td>
        <td>%(date)s</td><td class="mono">%(gen)s</td></tr>
    <tr><td>%(tool)s</td><td>%(toolname)s v%(ver)s &mdash; %(dev)s %(devname)s</td>
        <td>%(sha)s</td><td class="mono">%(sha_v)s</td></tr>
  </table>
  <div class="sign">
    <div>%(sig)s</div>
    <div>%(stamp)s</div>
  </div>
</div>
""" % {
        "title": T(lang, "Examiner attestation", "إقرار الفاحص"),
        "body": T(
            lang,
            ("I confirm that the evidence was examined using the tool and method described above, that the "
             "original file was not modified, and that the recorded cryptographic digests are accurate at the "
             "time of generation. Findings are technical observations; the final attribution decision remains "
             "with the responsible authority."),
            ("أقرّ بأن الدليل فُحص بالأداة والمنهجية الموصوفتين أعلاه، وأن الملف الأصلي لم يُعدّل، وأن البصمات "
             "التشفيرية المسجّلة صحيحة وقت إصدار التقرير. والنتائج ملاحظات فنية، ويبقى قرار الإسناد النهائي "
             "للسلطة المختصة.")),
        "examiner": T(lang, "Examiner", "الفاحص"),
        "analyst": esc(meta.get("analyst")),
        "date": T(lang, "Report date (UTC)", "تاريخ التقرير (UTC)"),
        "gen": esc(meta.get("generated_at")),
        "tool": T(lang, "Tool", "الأداة"),
        "toolname": esc(TOOL_NAME), "ver": esc(TOOL_VERSION), "dev": T(lang, "developer:", "المطوّر:"),
        "devname": esc(meta.get("developer") or DEVELOPER),
        "sha": T(lang, "Evidence SHA-256", "بصمة الدليل SHA-256"),
        "sha_v": esc(f.get("hashes", {}).get("sha256")),
        "sig": T(lang, "Signature", "التوقيع"),
        "stamp": T(lang, "Official stamp", "الختم الرسمي"),
    }


def _appendix(report, lang):
    r = report
    meta = r["meta"]
    limits = meta.get("limits") or {}
    f = r["file"]
    engine = meta.get("engine") or {}
    rows = [
        (T(lang, "Tool", "الأداة"), "%s v%s" % (esc(TOOL_NAME), esc(TOOL_VERSION))),
        (T(lang, "Developer", "المطوّر"), esc(meta.get("developer") or DEVELOPER)),
        (T(lang, "PDFiD engine", "محرك PDFiD"), esc(engine.get("pdfid"))),
        (T(lang, "pdf-parser engine", "محرك pdf-parser"), esc(engine.get("pdf_parser"))),
        (T(lang, "Object processing cap", "حد معالجة الكائنات"), esc(limits.get("max_objects", "n/a"))),
        (T(lang, "JavaScript block cap", "حد كتل جافاسكربت"), esc(limits.get("max_javascript_items", "n/a"))),
        (T(lang, "Artifact size cap", "حد حجم الأثر المستخرج"), esc(limits.get("max_artifact_bytes", "n/a"))),
        (T(lang, "Analysis duration", "زمن التحليل"), "%s s" % esc(meta.get("elapsed_seconds", ""))),
        (T(lang, "Evidence size", "حجم الدليل"), "%s bytes" % esc(f.get("size"))),
    ]
    table = '<table class="kv">%s</table>' % "".join(
        '<tr><td>%s</td><td class="mono">%s</td></tr>' % (k, v) for k, v in rows)

    scoring = """
<h4>%s</h4>
<table>
 <tr><th>%s</th><th>%s</th></tr>
 <tr><td>%s</td><td>%s</td></tr>
 <tr><td>%s</td><td>%s</td></tr>
 <tr><td>%s</td><td>%s</td></tr>
 <tr><td>%s</td><td>%s</td></tr>
</table>
""" % (
        T(lang, "Verdict decision model", "نموذج قرار الحكم"),
        T(lang, "Verdict", "الحكم"), T(lang, "Condition", "الشرط"),
        T(lang, "Malicious", "خبيث"), T(lang, "Any critical finding, or weighted score >= 60",
                                        "وجود أي دليل حرج، أو درجة مرجّحة >= 60"),
        T(lang, "Suspicious", "مشبوه"), T(lang, "Weighted score >= 35", "درجة مرجّحة >= 35"),
        T(lang, "Low risk", "خطورة منخفضة"), T(lang, "Weighted score >= 12", "درجة مرجّحة >= 12"),
        T(lang, "Clean", "سليم"), T(lang, "Otherwise", "ما عدا ذلك"),
    )
    reproduction_en = ("Findings are deterministic for the same bytes and engine versions; report identifiers, "
                       "timestamps and artefact paths are unique to each examination.")
    reproduction_ar = ("النتائج حتمية للبايتات نفسها وإصدارات المحركات نفسها؛ أما معرّفات التقرير والطوابع الزمنية "
                       "ومسارات الآثار فتكون فريدة لكل فحص.")
    credits_en = ("PDFiD and pdf-parser are the open-source engines by Didier Stevens, bundled and used as "
                  "analysis libraries. The rule engine, de-obfuscation, IOC extraction, file-type profiling and "
                  "reporting layer are original work by C207Y.")
    credits_ar = ("محرّكا PDFiD وpdf-parser أداتان مفتوحتا المصدر للمطوّر Didier Stevens، مضمّنتان وتُستخدمان "
                  "كمكتبتي تحليل. أما محرك القواعد وفك التمويه واستخراج المؤشرات وتعريف نوع الملف وطبقة التقارير "
                  "فهي عمل أصلي للمطوّر C207Y.")

    if lang == "ar":
        credits_html = ('<p>%s</p><div class="en-ref"><em>EN reference:</em> %s</div>'
                        % (esc(credits_ar), esc(credits_en)))
        std_html = ('<p>%s</p><div class="en-ref"><em>EN reference:</em> %s</div>'
                    % (esc("NIST SP 800-86؛ ISO/IEC 27037:2012؛ أفضل ممارسات SWGDE للأدلة الرقمية."),
                       esc("NIST SP 800-86; ISO/IEC 27037:2012; SWGDE Best Practices for Digital Evidence.")))
        repro_html = esc("قابلية التكرار: " + reproduction_ar)
    elif lang == "en":
        credits_html = "<p>%s</p>" % esc(credits_en)
        std_html = "<p>%s</p>" % esc("NIST SP 800-86; ISO/IEC 27037:2012; SWGDE Best Practices for Digital Evidence.")
        repro_html = esc("Reproducibility: " + reproduction_en)
    else:
        credits_html = "<p>%s</p><p class=\"ar\">%s</p>" % (esc(credits_en), esc(credits_ar))
        std_html = ('<p>%s</p><p class="ar">%s</p>'
                    % (esc("NIST SP 800-86; ISO/IEC 27037:2012; SWGDE Best Practices for Digital Evidence."),
                       esc("NIST SP 800-86؛ ISO/IEC 27037:2012؛ أفضل ممارسات SWGDE للأدلة الرقمية.")))
        repro_html = esc("Reproducibility / قابلية التكرار: " + reproduction_en + " — " + reproduction_ar)

    body = ('<h2 id="appendix">12. %s</h2>%s%s<p><small>%s</small></p>'
            '<h4>%s</h4>%s<h4>%s</h4>%s' % (
                T(lang, "Appendix: method parameters & tool identity",
                  "الملحق: معايير المنهجية وهوية الأداة"),
                table, scoring, repro_html,
                T(lang, "Engines & credits", "المحركات والحقوق"), credits_html,
                T(lang, "Standards references", "المراجع المعيارية"), std_html))
    return body


# ---------------------------------------------------------------------------
# HTML report
# ---------------------------------------------------------------------------
def render_html(report, lang="bi", auto_print=False):
    lang = _norm_lang(lang)
    r = report
    css = _CSS.replace("__VERDICT__", _verdict_color(r))
    meta = r.get("meta") or {}
    auto = ("<script>window.addEventListener('load',function(){setTimeout(function(){window.print();},600);});</script>"
            if auto_print else "")
    title = "%s — %s (%s)" % (TOOL_NAME, r.get("file", {}).get("name", ""), DEVELOPER)

    footer = """
<div class="footer">
 <p><strong>%s:</strong> %s</p>
 <p>%s v%s &middot; developed by %s &middot; PDFiD %s &middot; pdf-parser %s &middot; %s %s</p>
</div>
""" % (
        T(lang, "Disclaimer", "إخلاء المسؤولية"),
        T(lang,
          ("This report is the result of automated static and structural inspection. A \"clean\" verdict does not "
           "guarantee that the document is harmless; corroborate with sandbox detonation, YARA and up-to-date "
           "anti-malware engines before final action."),
          ("هذا التقرير ناتج عن فحص تلقائي ثابت وبنيوي. والحكم \"سليم\" لا يضمن خلو المستند من الخطر؛ يجب تدعيمه "
           "بتشغيل العينة في Sandbox وبمحركات YARA ومضاد الفيروسات المحدّث قبل اتخاذ الإجراء النهائي.")),
        esc(TOOL_NAME), esc(TOOL_VERSION), esc(meta.get("developer") or DEVELOPER),
        esc(meta.get("engine", {}).get("pdfid")), esc(meta.get("engine", {}).get("pdf_parser")),
        T(lang, "Report", "التقرير"), esc(meta.get("report_id")))

    return """<!DOCTYPE html>
<html %(dir)s>
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>%(title)s</title>
<style>%(css)s</style>
</head>
<body>
%(auto)s
%(cover)s
%(toc)s
%(exec)s
%(scope)s
%(identity)s
%(ftype)s
%(findings)s
%(technical)s
%(iocs)s
%(timeline)s
%(custody)s
%(conclusion)s
%(attest)s
%(appendix)s
%(footer)s
</body>
</html>
""" % {
        "dir": _dir_attrs(lang), "title": esc(title), "css": css, "auto": auto,
        "cover": _cover(r, lang), "toc": _toc(lang),
        "exec": _exec_summary(r, lang), "scope": _scope(r, lang),
        "identity": _identity(r, lang), "ftype": _file_type(r, lang),
        "findings": _findings(r, lang), "technical": _technical(r, lang),
        "iocs": _iocs(r, lang), "timeline": _timeline(r, lang),
        "custody": _custody(r, lang), "conclusion": _conclusion(r, lang),
        "attest": _attestation(r, lang), "appendix": _appendix(r, lang),
        "footer": footer,
    }


# ---------------------------------------------------------------------------
# Brief report
# ---------------------------------------------------------------------------
def render_brief_html(report, lang="bi", auto_print=False):
    lang = _norm_lang(lang)
    r = report
    f = r["file"]
    b = r.get("brief") or {}
    ft = r.get("file_type") or {}
    meta = r.get("meta") or {}
    color = _verdict_color(r)
    verdict = _verdict_pair(r, lang)
    auto = ("<script>window.addEventListener('load',function(){setTimeout(function(){window.print();},500);});</script>"
            if auto_print else "")
    reasons = (b.get("reasons") or [])[:6]
    iocs = r.get("iocs") or {}
    ioc_urls = (iocs.get("urls") or [])[:8]
    ioc_domains = (iocs.get("domains") or [])[:8]
    ioc_ips = (iocs.get("ips") or [])[:8]

    if lang == "ar":
        conclusion = b.get("conclusion_ar") or ""
        actions = b.get("top_actions_ar") or []
    elif lang == "en":
        conclusion = b.get("conclusion_en") or ""
        actions = b.get("top_actions_en") or []
    else:
        conclusion = "%s<br><span class=\"ar\">%s</span>" % (
            esc(b.get("conclusion_en") or ""), esc(b.get("conclusion_ar") or ""))
        actions = ["en:" + x for x in (b.get("top_actions_en") or [])] + \
                  ["ar:" + x for x in (b.get("top_actions_ar") or [])]

    rows = []
    for item in reasons:
        c = SEVERITY_COLORS.get(item.get("severity"), "#4a5568")
        ev = ('<div class="mono" style="margin-top:3px;color:#5a6472">%s</div>' % esc(item.get("evidence")[:300])
              if item.get("evidence") else "")
        if lang == "ar":
            title = ('<strong class="ar">%s</strong>'
                     '<div class="en-ref" dir="ltr"><em>EN:</em> <b>%s</b> &mdash; %s</div>%s' % (
                         esc(item.get("title_ar")), esc(item.get("title_en")), esc(item.get("desc_en", "")), ev))
        elif lang == "en":
            title = '<strong>%s</strong>%s' % (esc(item.get("title_en")), ev)
        else:
            title = ('<strong>%s</strong><div class="ar" style="margin-top:2px">%s</div>%s' % (
                esc(item.get("title_en")), esc(item.get("title_ar")), ev))
        rows.append('<tr><td><span style="color:%s;font-weight:700;font-size:9px">%s</span></td><td>%s</td></tr>' % (
            c, esc(str(item.get("severity", "")).upper()), title))

    ioc_html = ""
    if ioc_urls:
        ioc_html += '<div class="ioc"><b>URLs:</b> ' + "".join('<span class="tag">%s</span>' % esc(x) for x in ioc_urls) + "</div>"
    if ioc_domains:
        ioc_html += '<div class="ioc"><b>Domains:</b> ' + "".join('<span class="tag">%s</span>' % esc(x) for x in ioc_domains) + "</div>"
    if ioc_ips:
        ioc_html += '<div class="ioc"><b>IPs:</b> ' + "".join('<span class="tag">%s</span>' % esc(x) for x in ioc_ips) + "</div>"
    if not ioc_html:
        ioc_html = "<p>%s</p>" % T(lang, "No network indicators were extracted.",
                                   "لم يتم استخراج مؤشرات شبكية.")

    tags = "".join('<span class="tag">%s</span>' % esc(t.get("en" if lang != "ar" else "ar"))
                   for t in ft.get("tags", []))
    lang_label = {"en": "English", "ar": "العربية", "bi": "English / العربية"}[lang]
    dir_attr = _dir_attrs(lang)

    actions_html = ""
    if lang == "bi":
        en_items = [x[3:] for x in actions if x.startswith("en:")]
        ar_items = [x[3:] for x in actions if x.startswith("ar:")]
        actions_html = "<ul>%s</ul><ul class=\"ar\">%s</ul>" % (
            "".join("<li>%s</li>" % esc(x) for x in en_items),
            "".join("<li>%s</li>" % esc(x) for x in ar_items))
    else:
        cls = ' class="ar"' if lang == "ar" else ""
        actions_html = "<ul%s>%s</ul>" % (cls, "".join("<li>%s</li>" % esc(x) for x in actions))

    css = """
*{box-sizing:border-box}
@page{size:A4;margin:11mm 11mm 12mm}
body{margin:0;padding:20px 26px;font-family:"Segoe UI","Tahoma","Noto Naskh Arabic",Arial,sans-serif;
     color:#17202e;font-size:11px;line-height:1.5;-webkit-print-color-adjust:exact;print-color-adjust:exact}
h1{font-size:20px;margin:0}
h2{font-size:12.5px;margin:15px 0 6px;color:#0b4f6c;border-bottom:2px solid #0b4f6c;padding-bottom:3px}
.ar{direction:rtl;text-align:right}
.mono{font-family:Consolas,monospace;font-size:9.5px;word-break:break-all;direction:ltr;unicode-bidi:isolate}
table{width:100%%;border-collapse:collapse}
th,td{border:1px solid #d7dce2;padding:4px 6px;text-align:left;vertical-align:top}
th{background:#f6f8fa;font-size:9.3px;text-transform:uppercase;letter-spacing:.03em}
.tag{display:inline-block;background:#eef2f6;border:1px solid #d7dce2;border-radius:4px;
     padding:1px 5px;margin:2px 3px 2px 0;font-size:9.5px;font-family:Consolas,monospace;
     direction:ltr;unicode-bidi:isolate}
.head{display:flex;justify-content:space-between;gap:16px;align-items:flex-start;
      border:1px solid #d7dce2;border-left:6px solid %(color)s;padding:12px 14px;background:#f8fafc}
.badge{display:inline-block;padding:3px 10px;border-radius:12px;background:%(color)s;color:#fff;font-weight:700;font-size:10px}
.score{font-size:32px;font-weight:800;color:%(color)s;line-height:1}
.box{border:1px solid #d7dce2;border-radius:6px;padding:8px 11px;margin:5px 0}
ul{margin:3px 0 3px 17px;padding:0}
ul.ar{margin:3px 17px 3px 0}
.footer{margin-top:14px;border-top:1px solid #d7dce2;padding-top:6px;color:#5a6472;font-size:8.3px}
.brandline{display:flex;justify-content:space-between;border-bottom:1px solid #d7dce2;padding-bottom:6px;margin-bottom:9px}
.en-ref{color:#5a6472;font-size:9px;margin-top:2px}
@media print{body{padding:0}}
""" % {"color": color}

    return """<!DOCTYPE html>
<html %(dir)s>
<head><meta charset="utf-8"><title>Brief — %(name)s — %(dev)s</title><style>%(css)s</style></head>
<body>
%(auto)s
<div class="brandline">
  <div><strong>%(tool)s</strong> <span style="color:#5a6472;font-size:9px">v%(ver)s &middot; %(dev)s</span></div>
  <div style="font-size:9px;color:#5a6472">%(lang_label)s &middot; %(gen)s</div>
</div>
<div class="head">
 <div>
   <h1>%(brief_title)s</h1>
   <div class="mono" style="margin-top:4px">%(rid)s &middot; %(case)s</div>
   <div class="mono" style="margin-top:2px">%(name)s &middot; %(size)s (%(bytes)s bytes)</div>
 </div>
 <div style="text-align:center">
   <div class="score">%(score)d<span style="font-size:11px;color:#5a6472">/100</span></div>
   <div class="badge">%(verdict)s</div>
   <div style="font-size:9px;color:#5a6472">%(conf_label)s: %(conf)s%%</div>
 </div>
</div>

<h2>%(type_h)s</h2>
<table>
 <tr><td style="width:34%%"><strong>%(type_label)s</strong></td>
     <td>%(ften)s%(ftar_extra)s</td></tr>
 <tr><td>%(conf_h)s</td><td>%(conf)s%%</td></tr>
 <tr><td>%(ver_h)s</td><td class="mono">%(pdfver)s</td></tr>
 <tr><td>%(sha_h)s</td><td class="mono">%(sha)s</td></tr>
 <tr><td>%(tags_h)s</td><td>%(tags)s</td></tr>
</table>

<h2>%(evidence_h)s</h2>
%(evidence)s

<h2>%(ioc_h)s</h2>
%(iocs)s

<h2>%(conclusion_h)s</h2>
<div class="box">%(conclusion)s</div>

<h2>%(actions_h)s</h2>
<div class="box">%(actions)s</div>

<div class="footer">%(tool)s v%(ver)s &middot; %(dev)s &middot; PDFiD %(pid)s &middot; pdf-parser %(pp)s
 &middot; %(integrity)s: %(integ)s &middot; %(rid)s</div>
%(auto)s
</body></html>
""" % {
        "dir": dir_attr,
        "name": esc(f.get("name")), "dev": esc(meta.get("developer") or DEVELOPER),
        "tool": esc(TOOL_NAME), "ver": esc(TOOL_VERSION), "css": css, "auto": auto,
        "lang_label": esc(lang_label), "gen": esc(meta.get("generated_at")),
        "brief_title": T(lang, "Forensic Brief", "التقرير الجنائي المختصر"),
        "rid": esc(meta.get("report_id")), "case": esc(meta.get("case_id")),
        "size": esc(f.get("size_human")), "bytes": esc(f.get("size")),
        "score": int(r.get("score") or 0), "verdict": esc(verdict),
        "conf_label": T(lang, "confidence", "الثقة"), "conf": esc(b.get("confidence", "")),
        "type_h": T(lang, "File type & identity", "نوع الملف وهويته"),
        "type_label": T(lang, "Classification", "التصنيف"),
        "ften": esc(ft.get("label_ar") if lang == "ar" else ft.get("label_en")),
        "ftar_extra": (' <span class="ar">&mdash; %s</span>' % esc(ft.get("label_ar"))) if lang == "bi" else "",
        "conf_h": T(lang, "Confidence", "درجة الثقة"),
        "ver_h": T(lang, "PDF version", "إصدار PDF"), "pdfver": esc(f.get("pdf_version") or "unknown"),
        "sha_h": "SHA-256", "sha": esc(f.get("hashes", {}).get("sha256")), "tags": tags,
        "tags_h": T(lang, "Tags", "الوسوم"),
        "evidence_h": T(lang, "Key evidence", "أهم الأدلة"),
        "evidence": ("<table><tr><th>%s</th><th>%s</th></tr>%s</table>" % (
            T(lang, "Severity", "الخطورة"), T(lang, "Finding / evidence", "الدليل"),
            "".join(rows))) if rows else "<p>%s</p>" % T(
            lang, "No risk indicators.", "لا توجد مؤشرات خطورة."),
        "ioc_h": T(lang, "Indicators of compromise", "مؤشرات الاختراق"), "iocs": ioc_html,
        "conclusion_h": T(lang, "Conclusion", "الخلاصة"), "conclusion": conclusion,
        "actions_h": T(lang, "Recommended actions", "الإجراءات الموصى بها"), "actions": actions_html,
        "pid": esc(meta.get("engine", {}).get("pdfid")),
        "pp": esc(meta.get("engine", {}).get("pdf_parser")),
        "integrity": T(lang, "integrity", "السلامة"),
        "integ": "OK" if (r.get("forensic", {}).get("integrity", {}).get("verified")) else "FAILED",
    }


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------
def render_csv(report):
    r = report
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\r\n")
    f = r["file"]

    writer.writerow(["PDF Forensic Suite — Report"])
    writer.writerow(["Tool", "PDF Forensic Suite", "Version", TOOL_VERSION, "Developer", DEVELOPER])
    writer.writerow(["Report ID", r["meta"]["report_id"], "Case ID", r["meta"]["case_id"],
                     "Generated", r["meta"]["generated_at"], "Analyst", r["meta"]["analyst"]])
    writer.writerow(["Verdict", r["verdict_en"], r["verdict_ar"], "Score", r["score"]])
    if r.get("file_type"):
        writer.writerow(["File type EN", r["file_type"].get("label_en"),
                         "File type AR", r["file_type"].get("label_ar"),
                         "Confidence", r["file_type"].get("confidence")])
    writer.writerow([])

    writer.writerow(["SECTION", "File identity / هوية الملف"])
    writer.writerow(["Field / الحقل", "Value / القيمة"])
    for label, value in [
        ("File name / اسم الملف", f["name"]),
        ("Size / الحجم", f["size_human"]),
        ("Size bytes", f["size"]),
        ("Magic / النوع الفعلي", f["magic"]["en"] + " / " + f["magic"]["ar"]),
        ("Is PDF", f.get("is_pdf")),
        ("PDF header", f.get("header")),
        ("Header offset", f.get("header_offset")),
        ("PDF version", f.get("pdf_version")),
        ("Entropy", f.get("entropy")),
        ("MD5", f["hashes"]["md5"]),
        ("SHA-1", f["hashes"]["sha1"]),
        ("SHA-256", f["hashes"]["sha256"]),
        ("SHA-512", f["hashes"]["sha512"]),
        ("CRC32", f["hashes"]["crc32"]),
    ]:
        writer.writerow([label, value])
    writer.writerow([])

    if r.get("file_type"):
        ft = r["file_type"]
        writer.writerow(["SECTION", "File type / نوع الملف"])
        writer.writerow(["Field", "Value"])
        writer.writerow(["Classification EN", ft.get("label_en")])
        writer.writerow(["Classification AR", ft.get("label_ar")])
        writer.writerow(["Confidence %", ft.get("confidence")])
        for flag in ("valid_pdf", "encrypted", "signed", "linearized", "portfolio",
                     "xfa", "acroform", "scanned", "pdfa", "has_javascript", "has_embedded"):
            writer.writerow([flag, ft.get(flag)])
        writer.writerow(["Tags", "; ".join(t.get("en", "") for t in ft.get("tags", []))])
        for reason in ft.get("reasons_en", []):
            writer.writerow(["Reason EN", reason])
        for reason in ft.get("reasons_ar", []):
            writer.writerow(["Reason AR", reason])
        writer.writerow([])

    writer.writerow(["SECTION", "Risk findings / النتائج"])
    writer.writerow(["#", "Severity", "Code", "Weight", "Title EN", "Title AR",
                     "Description EN", "Description AR", "Evidence", "Objects"])
    for i, item in enumerate(r["findings"], 1):
        writer.writerow([i, item["severity"], item["code"], item["weight"],
                         item["title_en"], item["title_ar"], item["desc_en"], item["desc_ar"],
                         item.get("evidence", ""), " ".join(str(o) for o in item.get("objects", []))])
    writer.writerow([])

    writer.writerow(["SECTION", "PDFiD keywords / الكلمات المفتاحية"])
    writer.writerow(["Keyword", "Count", "Hex"])
    for k in r["pdfid"].get("keywords", []):
        if k["count"] or k["hex"]:
            writer.writerow([k["name"], k["count"], k["hex"]])
    writer.writerow([])

    writer.writerow(["SECTION", "Structure / البنية"])
    for key, value in (r["structure"].get("counts") or {}).items():
        writer.writerow([key, value])
    writer.writerow([])

    writer.writerow(["SECTION", "JavaScript / جافاسكربت"])
    writer.writerow(["Object", "Size", "Stream", "Encodings", "APIs", "De-obfuscated"])
    for j in r["javascript"].get("items", []):
        writer.writerow([j["object"], j["size"], j["stream"],
                         "; ".join(j.get("encodings", [])),
                         "; ".join(a["api"] for a in j.get("apis", [])),
                         (j.get("deobfuscated") or "")[:2000]])
    writer.writerow([])

    writer.writerow(["SECTION", "Embedded files / الملفات المضمّنة"])
    writer.writerow(["Object", "Name", "Type EN", "Type AR", "Size", "MD5", "SHA-256", "Executable"])
    for e in r.get("embedded_files", []):
        writer.writerow([e["object"], e["name"], e["magic"]["en"], e["magic"]["ar"],
                         e["size_human"], e["md5"], e["sha256"], e.get("is_executable")])
    writer.writerow([])

    writer.writerow(["SECTION", "IOCs / مؤشرات الاختراق"])
    for key, values in (r.get("iocs") or {}).items():
        for v in values:
            writer.writerow([key, v])
    writer.writerow([])

    writer.writerow(["SECTION", "Chain of custody / سلسلة الحيازة"])
    writer.writerow(["Step", "Action EN", "Action AR", "Timestamp", "Detail"])
    for step in r.get("forensic", {}).get("chain_of_custody", []):
        writer.writerow([step["step"], step["action_en"], step["action_ar"],
                         step["timestamp"], step["detail"]])
    writer.writerow([])

    writer.writerow(["SECTION", "Summary / الملخص"])
    writer.writerow(["EN", r["summary_en"]])
    writer.writerow(["AR", r["summary_ar"]])

    return "\ufeff" + buf.getvalue()
