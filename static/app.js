/* ==========================================================================
   PDF Forensic Suite — front-end controller
   ========================================================================== */
"use strict";

/* ------------------------------ i18n ------------------------------------ */
const I18N = {
  ar: {
    brandSub: "محرك تحليل جنائي رقمي لملفات PDF — مبني على PDFiD + pdf-parser",
    connecting: "جارٍ الاتصال بالمحرك…",
    dzTitle: "اسحب ملفات PDF هنا أو اضغط للاختيار",
    dzSub: "تحليل ديناميكي كامل يعمل محلياً — لا تُرسل الملفات إلى أي خادم خارجي",
    dzBtn: "اختيار ملفات PDF",
    feat1: "كلمات مفتاحية + إنتروبيا",
    feat2: "كائنات + فك تدفقات",
    feat3: "مؤشرات الاختراق",
    feat4: "تقرير ثنائي اللغة",
    caseInfo: "بيانات القضية",
    caseId: "رقم القضية (اختياري)",
    analyst: "اسم المحلل (اختياري)",
    engineStatus: "حالة المحرك",
    maxUpload: "الحد الأقصى للحجم",
    sampleTitle: "ملفات تجريبية",
    sampleClean: "سليم",
    sampleBad: "مشبوه",
    analyzing: "جارٍ تحليل الملف…",
    step1: "بصمة الملف",
    step2: "فحص PDFiD",
    step3: "تحليل الكائنات",
    step4: "استخراج المؤشرات",
    step5: "توليد التقرير",
    analyzedFiles: "الملفات المحللة",
    addMore: "+ إضافة ملفات",
    emptyTitle: "لا يوجد تقرير بعد",
    emptySub: "ارفع ملف PDF لبدء التحقيق الجنائي الرقمي",
    verdict: "الحكم",
    score: "الدرجة",
    confidence: "درجة الثقة",
    reportId: "معرف التقرير",
    caseIdLabel: "رقم القضية",
    generated: "تاريخ الإنشاء",
    analystLabel: "المحلل",
    engine: "المحرك",
    elapsed: "زمن التحليل",
    tabSummary: "الملخص",
    tabFindings: "الأدلة",
    tabType: "نوع الملف",
    tabObjects: "الكائنات",
    tabJs: "جافاسكربت",
    tabEmbedded: "المضمّن",
    tabIocs: "المؤشرات",
    tabForensics: "جنائي",
    fileType: "نوع الملف",
    classification: "التصنيف",
    detectedAs: "تم تحديده كـ",
    typeTags: "الوسوم",
    typeReasons: "أساس التصنيف",
    validPdf: "PDF صالح",
    encrypted: "مشفّر",
    signed: "موقّع",
    linearized: "مُحسّن للويب",
    portfolio: "محفظة",
    xfa: "نموذج XFA",
    acroform: "نموذج AcroForm",
    scanned: "ممسوح ضوئياً",
    pdfa: "PDF/A",
    yes: "نعم",
    no: "لا",
    summaryTitle: "ملخص القرار",
    conclusion: "الخلاصة",
    actions: "الإجراءات الموصى بها",
    topEvidence: "أهم الأدلة",
    quickStats: "إحصاءات سريعة",
    objects: "الكائنات",
    streams: "التدفقات",
    jsBlocks: "كتل JS",
    embeddedFiles: "ملفات مضمّنة",
    iocCount: "مؤشرات",
    findingsCount: "الأدلة",
    noFindings: "لم يتم رصد أي مؤشرات خطورة.",
    all: "الكل",
    critical: "حرج",
    high: "عالي",
    medium: "متوسط",
    low: "منخفض",
    info: "معلوماتي",
    evidence: "الدليل",
    relatedObjects: "الكائنات",
    searchObj: "ابحث في الكائنات…",
    obj: "الكائن",
    objType: "النوع",
    stream: "تدفق",
    filters: "المرشّحات",
    size: "الحجم",
    entropy: "الإنتروبيا",
    keywords: "الكلمات",
    preview: "معاينة",
    noObjects: "لا توجد كائنات.",
    noJs: "لم يتم استخراج أي شيفرة جافاسكربت.",
    source: "المصدر",
    deob: "بعد فك التمويه",
    encodings: "ترميز",
    exploitApis: "واجهات استغلال",
    noEmbedded: "لا توجد ملفات مضمّنة.",
    download: "تنزيل",
    magic: "النوع الفعلي",
    noIocs: "لم يتم استخراج مؤشرات.",
    urls: "الروابط",
    ips: "عناوين IP",
    domains: "النطاقات",
    emails: "البريد",
    registry: "الريجستري",
    paths: "المسارات",
    base64_blobs: "كتل Base64",
    timeline: "الخط الزمني",
    chain: "سلسلة الحيازة",
    acquisition: "الاستحواذ والسلامة",
    objectMap: "خريطة الكائنات",
    noTimeline: "لا توجد طوابع زمنية.",
    hashes: "البصمات التشفيرية",
    identity: "هوية الدليل",
    file: "الملف",
    exportFull: "تقرير PDF كامل",
    exportBrief: "تقرير PDF مختصر",
    exportHtml: "HTML",
    exportHtmlBrief: "HTML مختصر",
    exportCsv: "CSV",
    exportJson: "JSON",
    pdfHint: "يفتح التقرير في تبويب جديد مع نافذة الطباعة — اختر «حفظ كملف PDF».",
    copied: "تم النسخ",
    copy: "نسخ",
    error: "خطأ",
    clean: "سليم",
    lowRisk: "خطورة منخفضة",
    suspicious: "مشبوه",
    malicious: "خبيث",
    light: "نهاري",
    dark: "ليلي",
    untitledCase: "بدون رقم قضية",
    unref: "غير مُشار إليها",
    malformed: "مشوّهة",
    keywordTitle: "الكلمات المفتاحية (PDFiD)",
    keyword: "الكلمة",
    count: "التكرار",
    hex: "سادسي",
    structure: "البنية",
    eof: "علامات EOF",
    afterEof: "بايتات بعد EOF",
    legal: "تم التحليل داخل الذاكرة دون تعديل الملف الأصلي.",
    navAnalyze: "التحليل",
    navFeatures: "الميزات",
    navAbout: "عن الأداة",
    heroEyebrow: "منصة جنائية رقمية · إصدار 2.0 · تطوير C207Y",
    heroTitle: "افحص أي ملف PDF قبل أن يفتحه أحد.",
    heroSub: "تحليل ثابت وبنيوي كامل، فك تمويه جافاسكربت، استخراج الملفات المضمّنة ومؤشرات الاختراق، وتقرير جنائي قابل للنشر بالعربية أو الإنجليزية — دون مغادرة جهازك.",
    badgeLocal: "معالجة محلية 100%",
    badgeStandards: "متوافق منهجياً مع NIST / ISO 27037",
    badgeReport: "تقرير PDF / HTML / CSV / JSON",
    featuresTitle: "لماذا PDF Forensic Suite؟",
    f1t: "كشف التهديدات المتقدمة",
    f1d: "أكثر من 40 قاعدة كشف مرجّحة: جافاسكربت مموّه، Launch Actions، ملفات مضمّنة، ماسحات ضوئية، توقيعات تالفة، وتسلسلات استغلال معروفة.",
    f2t: "أدلة جنائية قابلة للتحقق",
    f2d: "بصمات MD5/SHA-1/SHA-256/SHA-512 وCRC32، إعادة حساب البصمة بعد التحليل، خريطة كائنات، وسلسلة حيازة موثّقة بالزمن.",
    f3t: "تقارير احترافية بلغتين",
    f3d: "أخرِج التقرير بالعربية أو الإنجليزية أو ثنائياً، مع الإبقاء على الأدلة الفنية الإنجليزية كما هي لإمكانية الاعتماد عليها.",
    f4t: "سريع وآمن بلا إنترنت",
    f4d: "لا رفع للملفات، لا تخزين سحابي، ولا تنفيذ لأي محتوى. التحليل كله داخل جهازك وبواجهة تعمل دون اتصال.",
    shortcutTip: "اختصار: Ctrl+O لفتح ملف",
    developedBy: "تطوير",
    footerNote: "أداة فحص ثابت — لا تنفّذ محتوى الملفات. النتائج استدلالية ويجب تدعيمها ببيئة معزولة.",
    aboutVersion: "الإصدار",
    aboutDev: "المطوّر",
    aboutEngines: "المحركات",
    aboutPrivacy: "الخصوصية",
    aboutPrivacyVal: "محلي بالكامل",
    aboutCapabilities: "القدرات",
    aboutStandards: "المنهجية والمعايير",
    aboutUse: "كيف تستخدمها؟",
    aboutUseText: "اسحب ملف PDF، راجع الأدلة، ثم أخرِج تقريراً كاملاً أو مختصراً بصيغة PDF أو HTML أو CSV أو JSON. كل التقارير تحمل بصمة الملف وسلسلة الحيازة.",
    aboutCredit: "محرّكا PDFiD وpdf-parser مفتوحا المصدر لـ Didier Stevens — طبقة التحليل والتقارير من تطوير C207Y.",
    repLang: "لغة التقرير",
    repLangAr: "عربي",
    repLangEn: "إنجليزي",
    repLangBi: "ثنائي",
    reportLangNote: "تُحفظ الأدلة الفنية بالإنجليزية كما هي داخل التقرير العربي.",
    printReport: "طباعة / PDF (نافذة المتصفح)",
    print: "طباعة",
    findingsSearch: "ابحث في الأدلة…",
    noMatches: "لا توجد نتائج مطابقة.",
    copySha: "نسخ البصمة",
    aboutCap1: "تحليل بنيوي كامل باستخدام PDFiD وpdf-parser: كائنات، تدفقات، /ObjStm، جداول XREF ومذييلات.",
    aboutCap2: "كشف جافاسكربت المموّه وفك ترميزه وتحديد واجهات الاستغلال الحساسة.",
    aboutCap3: "استخراج الملفات المضمّنة (Carving) مع بصماتها وتصنيفها.",
    aboutCap4: "محرك قواعد مرجّح (40+ قاعدة) وحساب درجة خطورة من 100.",
    aboutCap5: "تعريف موثوق لنوع الملف ونسبة الثقة وأسباب التصنيف.",
    aboutCap6: "تقرير جنائي كامل + تقرير مختصر، ثنائي اللغة وقابل للطباعة.",
  },
  en: {
    brandSub: "Digital-forensic PDF analysis engine — powered by PDFiD + pdf-parser",
    connecting: "Connecting to engine…",
    dzTitle: "Drop PDF files here or click to choose",
    dzSub: "Full dynamic analysis runs locally — files never leave this machine",
    dzBtn: "Choose PDF files",
    feat1: "Keywords + entropy",
    feat2: "Objects + stream decoding",
    feat3: "Indicators of compromise",
    feat4: "Bilingual report",
    caseInfo: "Case information",
    caseId: "Case ID (optional)",
    analyst: "Analyst name (optional)",
    engineStatus: "Engine status",
    maxUpload: "Max upload size",
    sampleTitle: "Demo samples",
    sampleClean: "Clean",
    sampleBad: "Suspicious",
    analyzing: "Analyzing file…",
    step1: "File fingerprint",
    step2: "PDFiD scan",
    step3: "Object analysis",
    step4: "IOC extraction",
    step5: "Report generation",
    analyzedFiles: "Analyzed files",
    addMore: "+ Add files",
    emptyTitle: "No report yet",
    emptySub: "Upload a PDF to start the digital forensic analysis",
    verdict: "Verdict",
    score: "Score",
    confidence: "Confidence",
    reportId: "Report ID",
    caseIdLabel: "Case ID",
    generated: "Generated",
    analystLabel: "Analyst",
    engine: "Engine",
    elapsed: "Analysis time",
    tabSummary: "Summary",
    tabFindings: "Findings",
    tabType: "File type",
    tabObjects: "Objects",
    tabJs: "JavaScript",
    tabEmbedded: "Embedded",
    tabIocs: "IOCs",
    tabForensics: "Forensics",
    fileType: "File type",
    classification: "Classification",
    detectedAs: "Detected as",
    typeTags: "Tags",
    typeReasons: "Basis of classification",
    validPdf: "Valid PDF",
    encrypted: "Encrypted",
    signed: "Signed",
    linearized: "Linearized",
    portfolio: "Portfolio",
    xfa: "XFA form",
    acroform: "AcroForm",
    scanned: "Scanned image",
    pdfa: "PDF/A",
    yes: "Yes",
    no: "No",
    summaryTitle: "Decision brief",
    conclusion: "Conclusion",
    actions: "Recommended actions",
    topEvidence: "Key evidence",
    quickStats: "Quick statistics",
    objects: "Objects",
    streams: "Streams",
    jsBlocks: "JS blocks",
    embeddedFiles: "Embedded files",
    iocCount: "IOCs",
    findingsCount: "Findings",
    noFindings: "No risk indicators were detected.",
    all: "All",
    critical: "Critical",
    high: "High",
    medium: "Medium",
    low: "Low",
    info: "Info",
    evidence: "Evidence",
    relatedObjects: "Objects",
    searchObj: "Search objects…",
    obj: "Object",
    objType: "Type",
    stream: "Stream",
    filters: "Filters",
    size: "Size",
    entropy: "Entropy",
    keywords: "Keywords",
    preview: "Preview",
    noObjects: "No objects found.",
    noJs: "No JavaScript was extracted.",
    source: "Source",
    deob: "De-obfuscated",
    encodings: "Encodings",
    exploitApis: "Exploit APIs",
    noEmbedded: "No embedded files.",
    download: "Download",
    magic: "Detected type",
    noIocs: "No indicators were extracted.",
    urls: "URLs",
    ips: "IP addresses",
    domains: "Domains",
    emails: "E-mail",
    registry: "Registry",
    paths: "File paths",
    base64_blobs: "Base64 blobs",
    timeline: "Timeline",
    chain: "Chain of custody",
    acquisition: "Acquisition & integrity",
    objectMap: "Object map",
    noTimeline: "No metadata timestamps found.",
    hashes: "Cryptographic hashes",
    identity: "Evidence identity",
    file: "File",
    exportFull: "Full PDF",
    exportBrief: "Brief PDF",
    exportHtml: "HTML",
    exportHtmlBrief: "Brief HTML",
    exportCsv: "CSV",
    exportJson: "JSON",
    pdfHint: "Opens the report in a new tab with the print dialog — choose “Save as PDF”.",
    copied: "Copied",
    copy: "Copy",
    error: "Error",
    clean: "Clean",
    lowRisk: "Low risk",
    suspicious: "Suspicious",
    malicious: "Malicious",
    light: "Light",
    dark: "Dark",
    untitledCase: "No case ID",
    unref: "Unreferenced",
    malformed: "Malformed",
    keywordTitle: "Keywords (PDFiD)",
    keyword: "Keyword",
    count: "Count",
    hex: "Hex",
    structure: "Structure",
    eof: "EOF markers",
    afterEof: "Bytes after EOF",
    legal: "Analysis was performed in memory; the original file was not modified.",
    navAnalyze: "Analyze",
    navFeatures: "Features",
    navAbout: "About",
    heroEyebrow: "Digital-forensic platform · v2.0 · by C207Y",
    heroTitle: "Inspect any PDF before someone opens it.",
    heroSub: "Full static and structural analysis, JavaScript de-obfuscation, embedded-file carving and IOC extraction, with a publication-ready forensic report in Arabic or English — without leaving your machine.",
    badgeLocal: "100% local processing",
    badgeStandards: "Aligned with NIST / ISO 27037",
    badgeReport: "PDF / HTML / CSV / JSON reports",
    featuresTitle: "Why PDF Forensic Suite?",
    f1t: "Advanced threat detection",
    f1d: "40+ weighted detection rules: obfuscated JavaScript, launch actions, embedded files, scanners, broken signatures and known exploit chains.",
    f2t: "Verifiable forensic evidence",
    f2d: "MD5/SHA-1/SHA-256/SHA-512 and CRC32 digests, post-analysis re-hashing, an object map and a timestamped chain of custody.",
    f3t: "Professional bilingual reports",
    f3d: "Export the report in Arabic, English or both, while keeping the original English technical evidence intact for attribution.",
    f4t: "Fast, offline and safe",
    f4d: "No uploads, no cloud storage and no content execution. Everything runs on your machine in a fully offline-capable interface.",
    shortcutTip: "Shortcut: Ctrl+O to open a file",
    developedBy: "developed by",
    footerNote: "A static inspection tool — it never executes file content. Findings are heuristic and should be corroborated in a sandbox.",
    aboutVersion: "Version",
    aboutDev: "Developer",
    aboutEngines: "Engines",
    aboutPrivacy: "Privacy",
    aboutPrivacyVal: "Fully local",
    aboutCapabilities: "Capabilities",
    aboutStandards: "Methodology & standards",
    aboutUse: "How to use it",
    aboutUseText: "Drop a PDF, review the evidence, then export a full or brief report as PDF, HTML, CSV or JSON. Every report carries the file digest and chain of custody.",
    aboutCredit: "PDFiD and pdf-parser are open-source engines by Didier Stevens — the analysis and reporting layer is developed by C207Y.",
    repLang: "Report language",
    repLangAr: "Arabic",
    repLangEn: "English",
    repLangBi: "Bilingual",
    reportLangNote: "English technical evidence is preserved verbatim inside Arabic reports.",
    printReport: "Print / PDF (browser dialog)",
    print: "Print",
    findingsSearch: "Search findings…",
    noMatches: "No matching results.",
    copySha: "Copy digest",
    aboutCap1: "Complete structural analysis with PDFiD and pdf-parser: objects, streams, /ObjStm, XREF tables and trailers.",
    aboutCap2: "Obfuscated-JavaScript detection, de-obfuscation and sensitive exploit-API identification.",
    aboutCap3: "Embedded-file carving with cryptographic digests and type classification.",
    aboutCap4: "A weighted rule engine (40+ rules) producing a 0–100 risk score.",
    aboutCap5: "Reliable file-type identification with a confidence level and explicit reasons.",
    aboutCap6: "A full forensic report plus a one-page brief, bilingual and print-ready.",
  },
};

let LANG = document.documentElement.lang === "en" ? "en" : "ar";
let REPORT_LANG = "bi";
try { REPORT_LANG = localStorage.getItem("pdfx_replang") || "bi"; } catch (e) {}
if (!["en", "ar", "bi"].includes(REPORT_LANG)) REPORT_LANG = "bi";
const t = (k) => (I18N[LANG] && I18N[LANG][k]) || I18N.en[k] || k;
const pick = (obj, base) => (LANG === "ar" ? obj[base + "_ar"] : obj[base + "_en"]);
const pickOther = (obj, base) => (LANG === "ar" ? obj[base + "_en"] : obj[base + "_ar"]);

/* ------------------------------ state ----------------------------------- */
const STATE = {
  reports: [],
  currentId: null,
  tab: "summary",
  sevFilter: "all",
  objQuery: "",
  findQuery: "",
};

const SEV_COLORS = { critical: "#ef4444", high: "#f97316", medium: "#eab308", low: "#3b82f6", info: "#64748b" };
const VERDICT_COLORS = { clean: "#22c55e", low: "#3b82f6", suspicious: "#eab308", malicious: "#ef4444" };

/* ------------------------------ helpers --------------------------------- */
function esc(v) {
  if (v === null || v === undefined) return "";
  return String(v).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}
const fmt = (n) => (n === null || n === undefined ? "—" : Number(n).toLocaleString("en-US"));
const pct = (n) => Math.max(0, Math.min(100, Number(n) || 0));
const sevLabel = (s) => t(s) || s;
function verdictLabel(v) {
  if (v === "malicious") return t("malicious");
  if (v === "suspicious") return t("suspicious");
  if (v === "low") return t("lowRisk");
  return t("clean");
}
function currentReport() { return STATE.reports.find((r) => r.id === STATE.currentId) || null; }
function toast(msg) {
  const el = document.getElementById("toast");
  el.textContent = msg;
  el.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => el.classList.remove("show"), 2300);
}
function copyText(text) {
  const done = () => toast(t("copied"));
  if (navigator.clipboard && navigator.clipboard.writeText) {
    navigator.clipboard.writeText(text).then(done, () => {});
  } else {
    const ta = document.createElement("textarea");
    ta.value = text; document.body.appendChild(ta); ta.select();
    try { document.execCommand("copy"); done(); } catch (e) {}
    ta.remove();
  }
}
function totalIocs(rep) {
  return Object.values(rep.iocs || {}).reduce((s, a) => s + (Array.isArray(a) ? a.length : 0), 0);
}

/* ------------------------------ boot ------------------------------------ */
document.addEventListener("DOMContentLoaded", init);

function init() {
  applyTheme(document.documentElement.getAttribute("data-theme") || "dark", false);
  setLang(LANG, false);
  bindEvents();
  fetch("/api/health").then((r) => r.json()).then((h) => {
    document.getElementById("verPdfid").textContent = h.engine.pdfid;
    document.getElementById("verParser").textContent = h.engine.pdf_parser;
    document.getElementById("verMax").textContent = h.max_upload_mb + " MB";
    document.getElementById("engineChip").innerHTML =
      '<span class="dot"></span>PDFiD ' + esc(h.engine.pdfid) + " · pdf-parser " + esc(h.engine.pdf_parser);
  }).catch(() => {
    document.getElementById("engineChip").innerHTML =
      '<span class="dot" style="background:#ef4444"></span>' + t("error");
  });
  fetch("/api/about").then((r) => r.json()).then((a) => {
    STATE.about = a;
    const chip = document.getElementById("verPdfExport");
    if (chip) chip.textContent = a.pdf_export ? "PDF ✓" : "—";
    if (a.tool) {
      const tag = document.getElementById("aboutTagline");
      if (tag) tag.textContent = LANG === "ar" ? a.tool.tagline_ar : a.tool.tagline_en;
      const eng = document.getElementById("aboutEngines");
      if (eng) eng.textContent = "PDFiD " + a.engine.pdfid + " · pdf-parser " + a.engine.pdf_parser;
      const std = document.getElementById("aboutStandards");
      if (std) std.textContent = (a.tool.standards || []).join(" · ");
    }
    renderAboutCaps();
  }).catch(() => {});
  renderWorkspace();
}

function renderAboutCaps() {
  const el = document.getElementById("aboutCaps");
  if (!el) return;
  el.innerHTML = ["aboutCap1", "aboutCap2", "aboutCap3", "aboutCap4", "aboutCap5", "aboutCap6"]
    .map((k) => "<li>" + esc(t(k)) + "</li>").join("");
}

/* ------------------------------ theme / lang ---------------------------- */
function applyTheme(theme, persist) {
  document.documentElement.setAttribute("data-theme", theme);
  document.getElementById("themeIcon").textContent = theme === "dark" ? "☾" : "☀";
  document.getElementById("themeLabel").textContent = theme === "dark" ? t("dark") : t("light");
  if (persist !== false) { try { localStorage.setItem("pdfx_theme", theme); } catch (e) {} }
}

function setLang(lang, persist) {
  LANG = lang;
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
  document.getElementById("langAr").classList.toggle("active", lang === "ar");
  document.getElementById("langEn").classList.toggle("active", lang === "en");
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    const key = el.getAttribute("data-i18n");
    if (I18N[lang][key]) el.textContent = I18N[lang][key];
  });
  document.getElementById("themeLabel").textContent =
    document.documentElement.getAttribute("data-theme") === "dark" ? I18N[lang].dark : I18N[lang].light;
  renderAboutCaps();
  if (STATE.about && STATE.about.tool) {
    const tag = document.getElementById("aboutTagline");
    if (tag) tag.textContent = lang === "ar" ? STATE.about.tool.tagline_ar : STATE.about.tool.tagline_en;
  }
  if (persist !== false) { try { localStorage.setItem("pdfx_lang", lang); } catch (e) {} }
  renderWorkspace();
}

function bindEvents() {
  const dz = document.getElementById("dropzone");
  const input = document.getElementById("fileInput");
  const pick = () => input.click();
  document.getElementById("pickBtn").addEventListener("click", (e) => { e.stopPropagation(); pick(); });
  dz.addEventListener("click", pick);
  dz.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); pick(); } });
  input.addEventListener("change", () => { if (input.files.length) handleFiles(input.files); input.value = ""; });
  ["dragenter", "dragover"].forEach((ev) => dz.addEventListener(ev, (e) => {
    e.preventDefault(); dz.classList.add("drag");
  }));
  ["dragleave", "drop"].forEach((ev) => dz.addEventListener(ev, (e) => {
    e.preventDefault(); dz.classList.remove("drag");
  }));
  dz.addEventListener("drop", (e) => { if (e.dataTransfer.files.length) handleFiles(e.dataTransfer.files); });
  document.getElementById("langAr").addEventListener("click", () => setLang("ar"));
  document.getElementById("langEn").addEventListener("click", () => setLang("en"));
  document.getElementById("themeBtn").addEventListener("click", () => {
    const next = document.documentElement.getAttribute("data-theme") === "dark" ? "light" : "dark";
    applyTheme(next);
  });
  document.getElementById("addMoreBtn").addEventListener("click", pick);
  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const name = btn.getAttribute("data-sample");
      btn.disabled = true;
      try {
        const res = await fetch("/samples/" + encodeURIComponent(name));
        if (!res.ok) throw new Error("HTTP " + res.status);
        const blob = await res.blob();
        await handleFiles([new File([blob], name, { type: "application/pdf" })]);
      } catch (err) {
        toast(t("error") + ": " + err.message);
      } finally {
        btn.disabled = false;
      }
    });
  });

  // About dialog
  const modal = document.getElementById("aboutModal");
  const openAbout = () => { modal.classList.remove("hidden"); document.body.classList.add("modal-open"); };
  const closeAbout = () => { modal.classList.add("hidden"); document.body.classList.remove("modal-open"); };
  const aboutBtn = document.getElementById("aboutBtn");
  if (aboutBtn) aboutBtn.addEventListener("click", openAbout);
  document.getElementById("aboutClose").addEventListener("click", closeAbout);
  modal.addEventListener("click", (e) => { if (e.target === modal) closeAbout(); });

  // Real keyboard interactions
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "o") {
      e.preventDefault();
      input.click();
    }
    if (e.key === "Escape" && !modal.classList.contains("hidden")) closeAbout();
    if (e.key === "/" && !/input|textarea|select/i.test((document.activeElement || {}).tagName || "")) {
      const search = document.querySelector(".findings-search input");
      if (search) { e.preventDefault(); search.focus(); }
    }
  });
}

/* ------------------------------ upload ---------------------------------- */
let progressTimer = null;

function startProgress(files) {
  document.getElementById("progress").classList.remove("hidden");
  document.getElementById("progressFile").textContent = files.map((f) => f.name).join(" · ");
  document.getElementById("progressTitle").textContent = t("analyzing");
  const bar = document.getElementById("progressBar");
  const steps = Array.from(document.querySelectorAll("#progressSteps .pstep"));
  steps.forEach((s) => s.classList.remove("on", "done"));
  let value = 4, step = 0;
  bar.style.width = value + "%";
  steps[0].classList.add("on");
  clearInterval(progressTimer);
  progressTimer = setInterval(() => {
    value = Math.min(93, value + Math.random() * 7);
    bar.style.width = value + "%";
    const target = Math.min(steps.length - 1, Math.floor(value / 20));
    if (target !== step) {
      steps[step].classList.remove("on"); steps[step].classList.add("done");
      step = target; steps[step].classList.add("on");
    }
  }, 400);
}
function stopProgress() {
  clearInterval(progressTimer);
  const bar = document.getElementById("progressBar");
  if (bar) bar.style.width = "100%";
  document.querySelectorAll("#progressSteps .pstep").forEach((s) => {
    s.classList.remove("on"); s.classList.add("done");
  });
  setTimeout(() => document.getElementById("progress").classList.add("hidden"), 550);
}

async function handleFiles(fileList) {
  const files = Array.from(fileList);
  if (!files.length) return;
  const form = new FormData();
  files.forEach((f) => form.append("files", f, f.name));
  const caseId = document.getElementById("caseId").value.trim();
  const analyst = document.getElementById("analyst").value.trim();
  if (caseId) form.append("case_id", caseId);
  if (analyst) form.append("analyst", analyst);

  startProgress(files);
  try {
    const res = await fetch("/api/analyze", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || "HTTP " + res.status);
    let lastOk = null;
    data.results.forEach((r) => {
      if (!r.ok) { toast(r.name + ": " + (LANG === "ar" ? r.error_ar : r.error)); return; }
      const idx = STATE.reports.findIndex((x) => x.id === r.id);
      if (idx >= 0) STATE.reports[idx] = r; else STATE.reports.push(r);
      lastOk = r;
    });
    if (lastOk) STATE.currentId = lastOk.id;
    renderWorkspace();
    if (STATE.currentId) document.getElementById("workspace").scrollIntoView({ behavior: "smooth", block: "start" });
  } catch (err) {
    toast(t("error") + ": " + err.message);
  } finally {
    stopProgress();
  }
}

/* ------------------------------ workspace ------------------------------- */
function renderWorkspace() {
  const ws = document.getElementById("workspace");
  if (!STATE.reports.length) { ws.classList.add("hidden"); return; }
  ws.classList.remove("hidden");
  renderFileList();
  renderViewer();
}

function renderFileList() {
  const box = document.getElementById("fileList");
  box.innerHTML = STATE.reports.map((r) => {
    const rep = r.report;
    const active = r.id === STATE.currentId ? " active" : "";
    return '<div class="file-item' + active + '" data-id="' + esc(r.id) + '" role="button" tabindex="0">' +
      '<div class="fi-icon"><svg viewBox="0 0 24 24"><path d="M14 2H6.5A2.5 2.5 0 0 0 4 4.5v15A2.5 2.5 0 0 0 6.5 22h11a2.5 2.5 0 0 0 2.5-2.5V8l-6-6z"/><path d="M14 2v6h6"/></svg></div>' +
      '<div class="fi-meta"><div class="fi-name">' + esc(r.name) + "</div>" +
      '<div class="fi-sub">' + esc(r.size_human) + " · " + esc(verdictLabel(rep.verdict)) + "</div></div>" +
      '<span class="score-pill ' + rep.verdict + '">' + rep.score + "</span></div>";
  }).join("");
  box.querySelectorAll(".file-item").forEach((el) => {
    const go = () => {
      STATE.currentId = el.getAttribute("data-id");
      STATE.tab = "summary"; STATE.sevFilter = "all"; STATE.objQuery = "";
      renderFileList(); renderViewer();
      document.getElementById("workspace").scrollIntoView({ behavior: "smooth", block: "start" });
    };
    el.addEventListener("click", go);
    el.addEventListener("keydown", (e) => { if (e.key === "Enter") go(); });
  });
}

function renderViewer() {
  const viewer = document.getElementById("viewer");
  const r = currentReport();
  if (!r) { viewer.innerHTML = emptyState(); return; }
  const rep = r.report;
  const color = VERDICT_COLORS[rep.verdict] || "#64748b";
  const ft = rep.file_type || {};
  const b = rep.brief || {};
  const conf = b.confidence || ft.confidence || "";
  const tags = (ft.tags || []).map((x) => '<span class="tag plain">' + esc(LANG === "ar" ? x.ar : x.en) + "</span>").join("");

  const tabs = [
    ["summary", t("tabSummary"), 0],
    ["findings", t("tabFindings"), rep.findings.length],
    ["type", t("tabType"), 0],
    ["objects", t("tabObjects"), rep.structure.objects.length],
    ["js", t("tabJs"), rep.javascript.count],
    ["embedded", t("tabEmbedded"), rep.embedded_files.length],
    ["iocs", t("tabIocs"), totalIocs(rep)],
    ["forensics", t("tabForensics"), 0],
  ];

  viewer.innerHTML =
    '<div class="rep-head" style="--verdict-color:' + color + '">' +
      '<div class="rep-title"><h2>' + esc(rep.file.name) + "</h2>" +
        '<div class="sub sha-line">SHA-256 <span class="mono">' + esc(rep.file.hashes.sha256) + "</span>" +
          '<button class="mini-btn" id="btnCopySha" title="' + t("copySha") + '">⧉ ' + t("copy") + "</button></div>" +
        '<div class="case">' + esc(rep.meta.case_id || t("untitledCase")) + " · " + esc(rep.meta.generated_at) + "</div>" +
        '<div class="badges-row"><span class="sev-tag sev-info">' + esc(LANG === "ar" ? (ft.label_ar || "") : (ft.label_en || "")) + "</span>" + tags + "</div>" +
      "</div>" +
      '<div class="verdict-box">' +
        '<div class="ring" style="--val:' + pct(rep.score) + ";--col:" + color + '">' +
          '<div class="ring-inner"><b>' + rep.score + "</b><small>/100</small></div></div>" +
        '<div><div class="verdict-label">' + esc(verdictLabel(rep.verdict)) +
          "<small>" + esc(LANG === "ar" ? rep.verdict_en : rep.verdict_ar) + "</small></div>" +
          '<div class="conf">' + t("confidence") + ": " + esc(conf) + "%</div>" +
        "</div>" +
      "</div>" +
    "</div>" +
    '<div class="toolbar toolbar-report">' +
      '<div class="rep-lang" role="group" aria-label="' + t("repLang") + '">' +
        '<span class="rep-lang-label">' + t("repLang") + "</span>" +
        '<div class="seg mini">' +
          ["ar", "en", "bi"].map((l) => '<button class="seg-btn' + (REPORT_LANG === l ? " active" : "") +
            '" data-replang="' + l + '">' + t(l === "ar" ? "repLangAr" : l === "en" ? "repLangEn" : "repLangBi") + "</button>").join("") +
        "</div>" +
      '</div><span class="toolbar-sep"></span>' +
      '<button class="btn primary" id="btnPdf">' + t("exportFull") + "</button>" +
      '<button class="btn" id="btnBriefPdf">' + t("exportBrief") + "</button>" +
      '<button class="btn" id="btnBriefHtml">' + t("exportHtmlBrief") + "</button>" +
      '<button class="btn" id="btnHtml">' + t("exportHtml") + "</button>" +
      '<button class="btn" id="btnCsv">' + t("exportCsv") + "</button>" +
      '<button class="btn" id="btnJson">' + t("exportJson") + "</button>" +
      '<button class="btn ghost" id="btnPrint" title="' + t("printReport") + '">' + t("print") + "</button>" +
    "</div>" +
    '<div class="report-lang-note">' + t("reportLangNote") + "</div>" +
    '<div class="tabs">' + tabs.map(([key, label, count]) =>
      '<button class="tab' + (STATE.tab === key ? " active" : "") + '" data-tab="' + key + '">' +
      esc(label) + (count ? '<span class="count">' + count + "</span>" : "") + "</button>").join("") +
    "</div><div id=" + '"tabContent"' + "></div>";

  document.getElementById("btnCopySha").addEventListener("click", () => copyText(rep.file.hashes.sha256));
  viewer.querySelectorAll("[data-replang]").forEach((el) => el.addEventListener("click", () => {
    REPORT_LANG = el.getAttribute("data-replang");
    try { localStorage.setItem("pdfx_replang", REPORT_LANG); } catch (e) {}
    toast(t("repLang") + ": " + t(REPORT_LANG === "ar" ? "repLangAr" : REPORT_LANG === "en" ? "repLangEn" : "repLangBi"));
    renderViewer();
  }));
  document.getElementById("btnPdf").addEventListener("click", () => {
    window.location.href = "/report/" + r.id + ".pdf?lang=" + REPORT_LANG;
  });
  document.getElementById("btnBriefPdf").addEventListener("click", () => {
    window.location.href = "/report/" + r.id + ".pdf?lang=" + REPORT_LANG + "&brief=1";
  });
  document.getElementById("btnPrint").addEventListener("click", () => {
    window.open("/report/" + r.id + "/print?lang=" + REPORT_LANG, "_blank"); toast(t("pdfHint"));
  });
  document.getElementById("btnBriefHtml").addEventListener("click", () => {
    window.open("/report/" + r.id + "/brief?lang=" + REPORT_LANG, "_blank");
  });
  document.getElementById("btnHtml").addEventListener("click", () => { window.location.href = "/report/" + r.id + ".html?download=1&lang=" + REPORT_LANG; });
  document.getElementById("btnCsv").addEventListener("click", () => { window.location.href = "/report/" + r.id + ".csv"; });
  document.getElementById("btnJson").addEventListener("click", () => { window.location.href = "/report/" + r.id + ".json"; });
  viewer.querySelectorAll(".tab").forEach((el) => el.addEventListener("click", () => {
    STATE.tab = el.getAttribute("data-tab");
    renderViewer();
  }));

  const renderers = {
    summary: renderSummary, findings: renderFindings, type: renderFileType,
    objects: renderObjects, js: renderJs, embedded: renderEmbedded,
    iocs: renderIocs, forensics: renderForensics,
  };
  document.getElementById("tabContent").innerHTML = (renderers[STATE.tab] || renderSummary)(rep, r.id);
  bindTabEvents(rep, r.id);
}

function emptyState() {
  return '<div class="empty-state"><svg viewBox="0 0 24 24"><path d="M14 2H6.5A2.5 2.5 0 0 0 4 4.5v15A2.5 2.5 0 0 0 6.5 22h11a2.5 2.5 0 0 0 2.5-2.5V8l-6-6z"/><path d="M14 2v6h6"/><path d="M8 13h8M8 17h5"/></svg><h3>' +
    t("emptyTitle") + "</h3><p>" + t("emptySub") + "</p></div>";
}

/* ------------------------------ summary --------------------------------- */
function renderSummary(rep) {
  const b = rep.brief || {};
  const ft = rep.file_type || {};
  const c = rep.structure.counts;
  const reasons = (b.reasons || rep.findings.slice(0, 6));
  const topReasons = reasons.slice(0, 5).map((x) =>
    '<div class="finding" style="--sev-color:' + (SEV_COLORS[x.severity] || "#64748b") + '">' +
      '<div class="f-head"><span class="sev-tag sev-' + esc(x.severity) + '">' + esc(sevLabel(x.severity)) + "</span>" +
      '<span class="mono" style="color:var(--muted)">' + esc(x.code || "") + "</span></div>" +
      '<div class="f-title">' + esc(x.title_en) + "</div>" +
      '<div class="f-ar">' + esc(x.title_ar) + "</div>" +
      (x.evidence ? '<div class="f-evidence" style="margin-top:5px">' + esc(x.evidence) + "</div>" : "") +
    "</div>").join("");

  // In RTL the first grid child sits on the right, so lead with the UI language.
  const conclPri = '<div class="brief-col"><h5>' + t("conclusion") + " · " + (LANG === "ar" ? "العربية" : "English") + "</h5>" +
    "<p>" + esc(pick(b, "conclusion")) + "</p></div>";
  const conclSec = '<div class="brief-col"><h5>' + t("conclusion") + " · " + (LANG === "ar" ? "English" : "العربية") + "</h5>" +
    "<p>" + esc(pickOther(b, "conclusion")) + "</p></div>";

  return (
    '<div class="brief-banner" style="--verdict-color:' + (VERDICT_COLORS[rep.verdict] || "#64748b") + '">' +
      '<div class="bb-head"><span class="bb-title">' + t("summaryTitle") + "</span>" +
        '<span class="sev-tag sev-' + (rep.verdict === "clean" ? "low" : rep.verdict === "low" ? "low" : rep.verdict) + '">' +
        esc(verdictLabel(rep.verdict)) + "</span>" +
        '<span class="muted" style="font-size:11.5px">' + t("score") + " " + rep.score + "/100 · " + t("confidence") + " " + esc(b.confidence || ft.confidence || "—") + "%</span></div>" +
      '<div class="brief-cols">' + conclPri + conclSec + "</div></div>" +

    '<div class="grid2">' +
      '<div class="panel"><h3>' + t("fileType") + "</h3>" +
        '<div class="ftype-label">' + esc(pick(ft, "label")) + "</div>" +
        '<div class="ftype-sub">' + esc(pickOther(ft, "label")) + "</div>" +
        '<div style="font-size:11px;color:var(--muted)">' + t("confidence") + " " + esc(ft.confidence) + "%</div>" +
        '<div class="conf-bar"><i style="width:' + pct(ft.confidence) + '%"></i></div>' +
        '<div class="tag-list" style="margin-top:9px">' +
          (ft.tags || []).map((x) => '<span class="tag plain">' + esc(LANG === "ar" ? x.ar : x.en) + "</span>").join("") +
        "</div>" +
        '<h4>' + t("typeReasons") + "</h4>" +
        "<ul class=\"reason-list\">" +
          (LANG === "ar" ? ft.reasons_ar : ft.reasons_en || []).map((x) => "<li>" + esc(x) + "</li>").join("") +
        "</ul>" +
      "</div>" +
      '<div class="panel"><h3>' + t("quickStats") + "</h3>" +
        '<div class="grid3">' +
          stat(rep.findings.length, t("findingsCount"), rep.findings.length ? "warn" : "good") +
          stat(c.indirect, t("objects"), "acc") +
          stat(c.stream, t("streams"), "acc") +
          stat(rep.javascript.count, t("jsBlocks"), rep.javascript.count ? "warn" : "") +
          stat(rep.embedded_files.length, t("embeddedFiles"), rep.embedded_files.length ? "warn" : "") +
          stat(totalIocs(rep), t("iocCount"), totalIocs(rep) ? "warn" : "") +
        "</div>" +
      "</div>" +
    "</div>" +

    '<div class="panel"><h3>' + t("topEvidence") + " (" + reasons.length + ")</h3>" +
      (topReasons || '<p class="muted">' + t("noFindings") + "</p>") +
    "</div>" +

    '<div class="panel"><h3>' + t("actions") + "</h3>" +
      '<div class="brief-cols">' +
        '<div class="brief-col"><h5>' + (LANG === "ar" ? "العربية" : "English") + "</h5><ul>" +
          (((LANG === "ar" ? b.top_actions_ar : b.top_actions_en) || []).map((x) => "<li>" + esc(x) + "</li>").join("")) + "</ul></div>" +
        '<div class="brief-col"><h5>' + (LANG === "ar" ? "English" : "العربية") + "</h5><ul>" +
          (((LANG === "ar" ? b.top_actions_en : b.top_actions_ar) || []).map((x) => "<li>" + esc(x) + "</li>").join("")) + "</ul></div>" +
      "</div></div>"
  );
}

function stat(num, label, cls) {
  return '<div class="stat ' + (cls || "") + '"><div class="num">' + esc(num) + '</div><div class="lbl">' + esc(label) + "</div></div>";
}
function row(label, valueHtml) { return "<tr><td>" + esc(label) + "</td><td>" + valueHtml + "</td></tr>"; }
function hashRow(label, value) {
  return "<tr><td>" + esc(label) + "</td><td><span class='mono'>" + esc(value) + "</span> " +
    '<button class="copy-btn" data-copy="' + esc(value) + '">' + esc(t("copy")) + "</button></td></tr>";
}

/* ------------------------------ file type ------------------------------- */
function renderFileType(rep) {
  const ft = rep.file_type || {};
  const f = rep.file;
  const flag = (v) => '<span style="color:' + (v ? "var(--good)" : "var(--muted)") + '">' + (v ? t("yes") : t("no")) + "</span>";
  return (
    '<div class="panel"><h3>' + t("classification") + "</h3>" +
      '<div class="ftype-card">' +
        "<div>" +
          '<div class="ftype-label">' + esc(pick(ft, "label")) + "</div>" +
          '<div class="ftype-sub">' + esc(pickOther(ft, "label")) + "</div>" +
          '<div style="font-size:11px;color:var(--muted)">' + t("confidence") + " " + esc(ft.confidence) + "%</div>" +
          '<div class="conf-bar"><i style="width:' + pct(ft.confidence) + '%"></i></div>' +
          '<div class="tag-list" style="margin-top:10px">' +
            (ft.tags || []).map((x) => '<span class="tag plain">' + esc(LANG === "ar" ? x.ar : x.en) + "</span>").join("") +
          "</div>" +
        "</div>" +
        '<div><table class="kv">' +
          row(t("validPdf"), flag(ft.valid_pdf)) +
          row(t("encrypted"), flag(ft.encrypted)) +
          row(t("signed"), flag(ft.signed)) +
          row(t("linearized"), flag(ft.linearized)) +
          row(t("portfolio"), flag(ft.portfolio)) +
          row(t("xfa"), flag(ft.xfa)) +
          row(t("acroform"), flag(ft.acroform)) +
          row(t("scanned"), flag(ft.scanned)) +
          row(t("pdfa"), flag(ft.pdfa)) +
        "</table></div>" +
      "</div>" +
      '<h4>' + t("typeReasons") + "</h4><ul class=\"reason-list\">" +
        (LANG === "ar" ? ft.reasons_ar : ft.reasons_en || []).map((x) => "<li>" + esc(x) + "</li>").join("") +
      "</ul>" +
    "</div>" +

    '<div class="grid2">' +
      '<div class="panel"><h3>' + t("identity") + "</h3><table class=\"kv\">" +
        row(t("file"), '<span class="mono">' + esc(f.name) + "</span>") +
        row(t("size"), '<span class="mono">' + esc(f.size_human) + " (" + fmt(f.size) + " B)</span>") +
        row(t("magic"), esc(f.magic[LANG === "ar" ? "ar" : "en"])) +
        row("PDF", '<span class="mono">' + esc(f.header || "—") + " @ " + f.header_offset + "</span>") +
        row(t("entropy"), '<span class="mono">' + esc(f.entropy) + " / 8.0</span>") +
        row(t("eof"), '<span class="mono">' + (rep.pdfid.eof.count || 0) + " · " + t("afterEof") + " " + (rep.pdfid.eof.chars_after_last || 0) + "</span>") +
      "</table></div>" +
      '<div class="panel"><h3>' + t("hashes") + "</h3><table class=\"kv\">" +
        hashRow("MD5", f.hashes.md5) + hashRow("SHA-1", f.hashes.sha1) +
        hashRow("SHA-256", f.hashes.sha256) + hashRow("SHA-512", f.hashes.sha512) +
        hashRow("CRC32", f.hashes.crc32) +
      "</table><p class=\"muted\" style=\"font-size:11px;margin-bottom:0\">" + t("legal") + "</p></div>" +
    "</div>"
  );
}

/* ------------------------------ findings -------------------------------- */
function renderFindings(rep) {
  const counts = { all: rep.findings.length, critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  rep.findings.forEach((f) => (counts[f.severity] = (counts[f.severity] || 0) + 1));
  const filters = ["all", "critical", "high", "medium", "low", "info"].filter((k) => k === "all" || counts[k]);
  const q = (STATE.findQuery || "").toLowerCase();
  const list = rep.findings.filter((f) => {
    if (STATE.sevFilter !== "all" && f.severity !== STATE.sevFilter) return false;
    if (!q) return true;
    return [f.code, f.title_en, f.title_ar, f.desc_en, f.desc_ar, f.evidence, (f.objects || []).join(" ")]
      .join(" ").toLowerCase().includes(q);
  });
  return (
    '<div class="panel">' +
      '<div class="search-row findings-search"><input id="findSearch" class="search-input" placeholder="' + esc(t("findingsSearch")) +
        '" value="' + esc(STATE.findQuery) + '"><span class="muted" style="font-size:11.5px">' +
        list.length + " / " + rep.findings.length + "</span></div>" +
      '<div class="filters">' + filters.map((k) =>
        '<button class="btn small' + (STATE.sevFilter === k ? " primary" : "") + '" data-sev="' + k + '">' +
        esc(sevLabel(k)) + (counts[k] ? " (" + counts[k] + ")" : "") + "</button>").join("") + "</div>" +
      (list.length ? list.map(findingCard).join("")
        : '<p class="muted">' + (rep.findings.length ? t("noMatches") : t("noFindings")) + "</p>") +
    "</div>"
  );
}

function findingCard(f) {
  const color = SEV_COLORS[f.severity] || "#64748b";
  return (
    '<div class="finding" style="--sev-color:' + color + '">' +
      '<div class="f-head"><span class="sev-tag sev-' + esc(f.severity) + '">' + esc(sevLabel(f.severity)) + "</span>" +
        '<span class="mono" style="color:var(--muted)">' + esc(f.code) + "</span>" +
        '<span style="color:' + color + ';font-weight:700;margin-inline-start:auto">+' + f.weight + "</span></div>" +
      '<div class="f-title">' + esc(f.title_en) + "</div>" +
      '<div class="f-ar">' + esc(f.title_ar) + "</div>" +
      '<div class="f-desc">' + esc(f.desc_en) + "</div>" +
      '<div class="f-desc ar">' + esc(f.desc_ar) + "</div>" +
      (f.evidence ? '<div style="margin-top:6px"><div style="font-size:10.5px;color:var(--muted);margin-bottom:3px">' + t("evidence") +
        '</div><div class="f-evidence">' + esc(f.evidence) + "</div></div>" : "") +
      (f.objects && f.objects.length ? '<div style="margin-top:7px"><span style="font-size:10.5px;color:var(--muted)">' + t("relatedObjects") +
        ":</span> " + f.objects.slice(0, 40).map((o) => '<span class="tag">obj ' + esc(o) + "</span>").join("") + "</div>" : "") +
    "</div>"
  );
}

/* ------------------------------ objects --------------------------------- */
function renderObjects(rep) {
  const q = STATE.objQuery.toLowerCase();
  const objects = rep.structure.objects.filter((o) => {
    if (!q) return true;
    return String(o.id).includes(q) || (o.type || "").toLowerCase().includes(q) ||
      o.keywords.join(" ").toLowerCase().includes(q) || o.filters.join(" ").toLowerCase().includes(q);
  });
  return (
    '<div class="panel">' +
      '<div class="search-row"><input id="objSearch" class="search-input" placeholder="' + esc(t("searchObj")) +
        '" value="' + esc(STATE.objQuery) + '"><span class="muted" style="font-size:11.5px">' +
        objects.length + " / " + rep.structure.objects.length + "</span></div>" +
      '<div class="table-wrap"><table class="data"><thead><tr>' +
        "<th>" + t("obj") + "</th><th>" + t("objType") + "</th><th>" + t("stream") + "</th><th>" + t("filters") +
        "</th><th>" + t("size") + "</th><th>" + t("entropy") + "</th><th>" + t("keywords") + "</th><th>" + t("preview") + "</th>" +
      "</tr></thead><tbody>" +
      (objects.length ? objects.map((o) =>
        "<tr><td class='mono'>" + o.id + " " + o.version + "</td><td class='mono'>" + esc(o.type || "—") + "</td>" +
        "<td>" + (o.has_stream ? "●" : "—") + "</td><td class='mono'>" + esc(o.filters.join(", ") || "—") + "</td>" +
        "<td class='mono'>" + (o.size === null ? "—" : fmt(o.size)) + "</td><td class='mono'>" + (o.entropy === null ? "—" : o.entropy) + "</td>" +
        "<td class='mono'>" + esc(o.keywords.join(" ") || "—") + "</td>" +
        "<td class='mono' style='max-width:400px;white-space:normal'>" + esc((o.preview || "").slice(0, 240)) + "</td></tr>"
      ).join("") : '<tr><td colspan="8" class="muted">' + t("noObjects") + "</td></tr>") +
      "</tbody></table></div></div>"
  );
}

/* ------------------------------ javascript ------------------------------ */
function renderJs(rep) {
  const items = rep.javascript.items || [];
  if (!items.length) return '<div class="panel"><p class="muted">' + t("noJs") + "</p></div>";
  return (
    '<div class="panel"><p class="muted" style="font-size:11.5px;margin-top:0">' +
      items.length + " · " + t("deob") + "</p>" +
      items.map((j, i) => {
        const apis = (j.apis || []).map((a) => '<span class="tag plain">' + esc(a.api) + (a.cve && a.cve !== "-" ? " · " + esc(a.cve) : "") + "</span>").join("");
        const encs = (j.encodings || []).map((e) => '<span class="tag plain">' + esc(e) + "</span>").join("");
        return '<details class="jsbox"' + (i === 0 ? " open" : "") + "><summary>" +
          '<span class="sev-tag sev-' + (apis ? "high" : "info") + '">obj ' + esc(j.object) + "</span>" +
          "<span>" + fmt(j.size) + " bytes</span>" +
          '<span class="muted">' + (j.stream ? "stream" : "literal") + "</span>" +
          (apis || encs ? '<span style="flex:1"></span>' + apis + encs : "") + "</summary>" +
          '<div class="jsbody"><div class="js-label">' + t("source") + '</div><pre class="code">' + esc(j.source) + "</pre>" +
          (j.deobfuscated && j.deobfuscated !== j.source
            ? '<div class="js-label">' + t("deob") + '</div><pre class="code">' + esc(j.deobfuscated) + "</pre>" : "") +
          "</div></details>";
      }).join("") + "</div>"
  );
}

/* ------------------------------ embedded -------------------------------- */
function renderEmbedded(rep) {
  const items = rep.embedded_files || [];
  return (
    '<div class="panel"><h3>' + t("embeddedFiles") + "</h3>" +
      (items.length
        ? '<div class="table-wrap"><table class="data"><thead><tr><th>' + t("obj") + "</th><th>" + t("file") + "</th><th>" +
          t("magic") + "</th><th>" + t("size") + "</th><th>MD5</th><th>SHA-256</th><th></th></tr></thead><tbody>" +
          items.map((e) => "<tr><td class='mono'>" + e.object + "</td><td class='mono'>" + esc(e.name) + "</td><td>" +
            esc(e.magic[LANG === "ar" ? "ar" : "en"]) + (e.is_executable ? ' <span class="sev-tag sev-critical">!</span>' : "") +
            "</td><td class='mono'>" + esc(e.size_human) + "</td><td class='mono'>" + esc(e.md5) +
            "</td><td class='mono'>" + esc(e.sha256) + "</td><td>" +
            (e.artifact ? '<a class="btn small" href="/artifact/' + rep.meta.report_id + "/" + encodeURIComponent(e.artifact) + '">' + t("download") + "</a>" : "—") +
            "</td></tr>").join("") + "</tbody></table></div>"
        : '<p class="muted">' + t("noEmbedded") + "</p>") + "</div>"
  );
}

/* ------------------------------ iocs ------------------------------------ */
function renderIocs(rep) {
  const map = { urls: t("urls"), ips: t("ips"), domains: t("domains"), emails: t("emails"),
    registry: t("registry"), paths: t("paths"), base64_blobs: t("base64_blobs") };
  const groups = Object.keys(map).filter((k) => (rep.iocs[k] || []).length).map((k) => {
    const values = rep.iocs[k];
    return '<div class="ioc-group"><h5>' + esc(map[k]) + " (" + values.length + ')</h5><div class="ioc-list">' +
      values.map((v) => '<span class="tag">' + esc(v.length > 120 ? v.slice(0, 117) + "…" : v) + "</span>").join("") +
      "</div></div>";
  });
  return '<div class="panel"><h3>' + t("tabIocs") + "</h3>" +
    (groups.length ? groups.join("") : '<p class="muted">' + t("noIocs") + "</p>") + "</div>";
}

/* ------------------------------ forensics ------------------------------- */
function renderForensics(rep) {
  const fo = rep.forensic;
  const timeline = fo.timeline || [];
  return (
    '<div class="panel"><h3>' + t("acquisition") + "</h3><table class=\"kv\">" +
      row(t("generated"), '<span class="mono">' + esc(fo.acquisition.timestamp_utc) + "</span>") +
      row(t("reportId"), '<span class="mono">' + esc(rep.meta.report_id) + "</span>") +
      row(t("caseIdLabel"), '<span class="mono">' + esc(rep.meta.case_id) + "</span>") +
      row(t("analystLabel"), esc(rep.meta.analyst)) +
      row(t("engine"), '<span class="mono">PDFiD ' + esc(rep.meta.engine.pdfid) + " + pdf-parser " + esc(rep.meta.engine.pdf_parser) + "</span>") +
      row(t("elapsed"), '<span class="mono">' + esc(fo.elapsed_seconds) + " s</span>") +
      row("SHA-256", '<span class="mono">' + esc(fo.integrity.sha256_after_analysis) + "</span> " +
        (fo.integrity.verified ? '<span style="color:var(--good)">✓</span>' : '<span style="color:var(--bad)">✗</span>')) +
    "</table><p class=\"muted\" style=\"font-size:11px;margin-bottom:0\">" +
      esc(LANG === "ar" ? fo.integrity.note_ar : fo.integrity.note_en) + "</p></div>" +

    '<div class="grid2">' +
      '<div class="panel"><h3>' + t("timeline") + "</h3>" +
        (timeline.length ? '<div class="timeline">' + timeline.map((ev) =>
          '<div class="tl-item"><div class="tl-time">' + esc(ev.timestamp) + '</div><div class="tl-text">' +
          esc(LANG === "ar" ? ev.event_ar : ev.event_en) + "</div></div>").join("") + "</div>"
          : '<p class="muted">' + t("noTimeline") + "</p>") + "</div>" +
      '<div class="panel"><h3>' + t("chain") + "</h3><div class=\"timeline\">" +
        fo.chain_of_custody.map((s) => '<div class="tl-item"><div class="tl-time">' + esc(s.timestamp) +
          '</div><div class="tl-text">' + esc(LANG === "ar" ? s.action_ar : s.action_en) +
          '</div><div class="tl-sub mono">' + esc(s.detail) + "</div></div>").join("") +
        "</div></div>" +
    "</div>" +

    '<div class="panel"><h3>' + t("objectMap") + "</h3><div class=\"table-wrap\"><table class=\"data\"><thead><tr>" +
      "<th>" + t("obj") + "</th><th>" + t("objType") + "</th><th>" + t("stream") + "</th><th>" + t("filters") +
      "</th><th>" + t("size") + "</th><th>" + t("entropy") + "</th><th>" + t("keywords") + "</th></tr></thead><tbody>" +
      rep.structure.object_map.slice(0, 600).map((o) =>
        "<tr><td class='mono'>" + o.id + " " + o.version + "</td><td class='mono'>" + esc(o.type || "—") + "</td><td>" +
        (o.stream ? "●" : "—") + "</td><td class='mono'>" + esc((o.filters || []).join(", ") || "—") + "</td><td class='mono'>" +
        (o.size === null ? "—" : fmt(o.size)) + "</td><td class='mono'>" + (o.entropy === null ? "—" : o.entropy) +
        "</td><td class='mono'>" + esc((o.keywords || []).join(" ") || "—") + "</td></tr>").join("") +
      "</tbody></table></div>" +
      (rep.structure.unreferenced.length ? "<h4>" + t("unref") + " (" + rep.structure.unreferenced.length + ')</h4><div class="ioc-list">' +
        rep.structure.unreferenced.slice(0, 80).map((id) => '<span class="tag">obj ' + id + "</span>").join("") + "</div>" : "") +
    "</div>"
  );
}

/* ------------------------------ events ---------------------------------- */
function bindTabEvents(rep, rid) {
  document.querySelectorAll("[data-sev]").forEach((el) => el.addEventListener("click", () => {
    STATE.sevFilter = el.getAttribute("data-sev");
    renderViewer();
  }));
  const search = document.getElementById("objSearch");
  if (search) search.addEventListener("input", () => {
    STATE.objQuery = search.value;
    const pos = search.selectionStart;
    renderViewer();
    const again = document.getElementById("objSearch");
    if (again) { again.focus(); try { again.setSelectionRange(pos, pos); } catch (e) {} }
  });
  const fsearch = document.getElementById("findSearch");
  if (fsearch) fsearch.addEventListener("input", () => {
    STATE.findQuery = fsearch.value;
    const pos = fsearch.selectionStart;
    renderViewer();
    const again = document.getElementById("findSearch");
    if (again) { again.focus(); try { again.setSelectionRange(pos, pos); } catch (e) {} }
  });
  document.querySelectorAll("[data-copy]").forEach((el) =>
    el.addEventListener("click", () => copyText(el.getAttribute("data-copy"))));
}
