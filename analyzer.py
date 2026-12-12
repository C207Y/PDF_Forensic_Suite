# -*- coding: utf-8 -*-
"""
analyzer.py
===========
Unified forensic analysis engine that uses the *original* Didier Stevens
``pdfid.py`` and ``pdf-parser.py`` as libraries (not as subprocesses), so every
feature of both tools is available to the web application:

  * PDFiD : keyword frequency, hex-encoded names, dates, entropy (total /
            stream / non-stream), %%EOF count & trailing bytes, CVE-2009-3459.
  * pdf-parser : full indirect-object walk, stream decoding (Flate/ASCIIHex/
            ASCII85/LZW/RunLength), /ObjStm expansion, dictionaries, filters,
            references, embedded files, JavaScript extraction, hashes.

On top of that the engine adds:
  * forensic file identity (hashes, magic, header offset, entropy)
  * rule engine with severities and bilingual (AR/EN) explanations
  * JavaScript de-obfuscation + exploit-API detection
  * IOC extraction (URLs, IPs, domains, e-mails, registry keys, paths, hashes)
  * embedded-file carving / artifact export
  * chain-of-custody + timeline
  * final score & verdict

The module has no third-party dependency (only the Python standard library and
the two bundled scripts).
"""

import base64
import binascii
import hashlib
import importlib.util
import io
import math
import os
import re
import sys
import tempfile
import time
import zlib
from datetime import datetime, timezone

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------------------------------------------------------------------------
# Load the two original tools as modules (filenames contain a dash, so we
# cannot use a simple import statement).
# ---------------------------------------------------------------------------
def _load_module(name, filename):
    path = os.path.join(BASE_DIR, filename)
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


PDFID = _load_module("pdfid_313_engine", "pdfid.py")
PP = _load_module("pdfparser_313_engine", "pdf-parser.py")

ENGINE_VERSIONS = {
    "pdfid": PDFID.__version__,
    "pdf_parser": PP.__version__,
}

MAX_OBJECTS = 20000
MAX_JS_ITEMS = 400
MAX_ARTIFACT_BYTES = 25 * 1024 * 1024

# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def _to_text(data):
    if data is None:
        return ""
    if isinstance(data, bytes):
        return data.decode("latin-1", errors="replace")
    return data


def _to_bytes(data):
    if isinstance(data, bytes):
        return data
    return _to_text(data).encode("latin-1", errors="replace")


def shannon_entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = float(len(data))
    ent = 0.0
    for c in counts:
        if c:
            p = c / total
            ent -= p * math.log(p, 2)
    return round(ent, 4)


def _hash(data, algo):
    h = hashlib.new(algo)
    h.update(data)
    return h.hexdigest()


def _normalize_preview(text, limit=1600):
    text = re.sub(r"[ \t\r\n]+", " ", text or "")
    return text[:limit]


def _safe_filename(name, fallback="artifact.bin"):
    name = os.path.basename(name or "").strip()
    name = re.sub(r"[^A-Za-z0-9._-]+", "_", name)
    return name[:120] or fallback


def _snippet(text, pos, radius=90):
    start = max(0, pos - radius)
    end = min(len(text), pos + radius)
    return _normalize_preview(text[start:end], radius * 2)


# ---------------------------------------------------------------------------
# PDF date parsing : D:YYYYMMDDHHmmSSOHH'mm'
# ---------------------------------------------------------------------------
def parse_pdf_date(value):
    if not value:
        return None
    m = re.match(r"D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?", value)
    if not m:
        return None
    parts = [int(x) if x else default for x, default in
             zip(m.groups(), [0, 1, 1, 0, 0, 0])]
    try:
        dt = datetime(parts[0], parts[1], parts[2], parts[3], parts[4], parts[5])
    except ValueError:
        return None
    tz = ""
    rest = value[m.end():]
    if rest:
        tz = rest
    return {"iso": dt.strftime("%Y-%m-%d %H:%M:%S") + (" " + tz if tz else ""), "raw": value}


def _iso_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


# ---------------------------------------------------------------------------
# Magic detection for embedded artifacts
# ---------------------------------------------------------------------------
def detect_magic(data):
    if not data:
        return {"en": "Empty", "ar": "فارغ", "kind": "empty"}
    head = data[:16]
    if head.startswith(b"MZ"):
        return {"en": "Windows PE executable", "ar": "ملف تنفيذي ويندوز (PE)", "kind": "pe"}
    if head.startswith(b"\x7fELF"):
        return {"en": "Linux ELF executable", "ar": "ملف تنفيذي لينكس (ELF)", "kind": "elf"}
    if head.startswith(b"PK\x03\x04"):
        return {"en": "ZIP archive (JAR/APK/DOCX)", "ar": "أرشيف ZIP (JAR/APK/DOCX)", "kind": "zip"}
    if head.startswith(b"%PDF"):
        return {"en": "PDF document", "ar": "مستند PDF", "kind": "pdf"}
    if head.startswith(b"{\\rtf"):
        return {"en": "RTF document", "ar": "مستند RTF", "kind": "rtf"}
    if head.startswith(b"\xd0\xcf\x11\xe0"):
        return {"en": "OLE compound file (DOC/XLS/PPT)", "ar": "ملف OLE (DOC/XLS/PPT)", "kind": "ole"}
    if head.startswith(b"Rar!"):
        return {"en": "RAR archive", "ar": "أرشيف RAR", "kind": "rar"}
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return {"en": "7-Zip archive", "ar": "أرشيف 7-Zip", "kind": "7z"}
    if head.startswith(b"\x1f\x8b"):
        return {"en": "GZIP compressed data", "ar": "بيانات مضغوطة GZIP", "kind": "gzip"}
    if head.startswith(b"#!"):
        return {"en": "Script (shebang)", "ar": "سكربت (shebang)", "kind": "script"}
    low = data[:4096].lower()
    if b"function" in low and (b"var " in low or b"eval(" in low):
        return {"en": "JavaScript source", "ar": "شيفرة جافاسكربت", "kind": "js"}
    if b"http://" in low or b"https://" in low:
        return {"en": "Text / URL data", "ar": "نص / بيانات URL", "kind": "text"}
    printable = sum(1 for b in data[:256] if 32 <= b < 127 or b in (9, 10, 13))
    if len(data[:256]) and printable / len(data[:256]) > 0.9:
        return {"en": "Plain text", "ar": "نص عادي", "kind": "text"}
    return {"en": "Binary data", "ar": "بيانات ثنائية", "kind": "binary"}


# ---------------------------------------------------------------------------
# Object walking (mirrors `pdf-parser.py -a --objstm`)
# ---------------------------------------------------------------------------
def iter_pdf_objects(data):
    """Yield every PDF element produced by pdf-parser, expanding /ObjStm."""
    parser = PP.cPDFParser(io.BytesIO(data), False, None)
    objstm_parser = None
    produced = 0
    while produced < MAX_OBJECTS:
        try:
            if objstm_parser is None:
                obj = parser.GetObject()
            else:
                obj = objstm_parser.GetObject()
                if obj is None:
                    objstm_parser = None
                    obj = parser.GetObject()
        except Exception:
            break
        if obj is None:
            break
        produced += 1
        try:
            if (hasattr(obj, "GetType") and obj.ContainsStream()
                    and PP.EqualCanonical(obj.GetType(), "/ObjStm")):
                objstm_parser = _build_objstm_parser(obj)
        except Exception:
            pass
        yield obj


def _build_objstm_parser(obj):
    try:
        d = PP.cPDFParseDictionary(obj.ContainsStream(), False)
        number = int(d.Get("/N")[0])
        first = int(d.Get("/First")[0])
        stream_text = PP.C2SIP3(obj.Stream())
        indexes = list(map(int, stream_text[:first].strip().replace("\n", " ").split(" ")))
        if len(indexes) % 2 != 0 or len(indexes) // 2 != number:
            return None
        body = stream_text[first:]
        synthesized = ""
        i = 0
        while i < len(indexes):
            object_number = indexes[i]
            offset = indexes[i + 1]
            next_offset = indexes[i + 3] if i + 3 < len(indexes) else len(body)
            synthesized += "%d 0 obj\n%s\nendobj\n" % (object_number, body[offset:next_offset])
            i += 2
        return PP.cPDFParser(io.StringIO(synthesized), False, None, (obj.id, obj.version))
    except Exception:
        return None


def _object_preview(obj, limit=2000):
    try:
        raw = "".join(t[1] for t in obj.content)
        return _normalize_preview(raw, limit)
    except Exception:
        return ""


def _object_filters(obj):
    try:
        dictionary = obj.ContainsStream()
        if not dictionary:
            return []
        parsed = PP.cPDFParseDictionary(dictionary, False)
        if parsed.parsed is None:
            return []
        value = parsed.Get("/Filter")
        if value is None:
            return []
        return [v for v in value if isinstance(v, str) and v.startswith("/")]
    except Exception:
        return []


def _extract_pdf_strings(content):
    """Extract literal and hex strings from a token list (no streams)."""
    out = []
    tokens = content
    i = 0
    while i < len(tokens):
        t = tokens[i]
        if t[0] == PP.CHAR_DELIMITER and t[1] == "(":
            buf = []
            i += 1
            depth = 1
            while i < len(tokens) and depth > 0:
                val = tokens[i][1]
                if val == "(":
                    depth += 1
                elif val == ")":
                    depth -= 1
                    if depth == 0:
                        break
                buf.append(val)
                i += 1
            out.append("".join(buf))
        elif t[0] == PP.CHAR_DELIMITER and t[1] == "<" and i + 1 < len(tokens):
            hexbuf = []
            j = i + 1
            while j < len(tokens) and tokens[j][1] != ">":
                hexbuf.append(tokens[j][1])
                j += 1
            raw = re.sub(r"[^0-9A-Fa-f]", "", "".join(hexbuf))
            if len(raw) % 2 == 0 and raw:
                try:
                    out.append(binascii.unhexlify(raw).decode("latin-1", errors="replace"))
                except Exception:
                    pass
            i = j
        i += 1
    return out


def _refs_after_name(obj, name):
    """Return object ids referenced by ``/name N 0 R`` inside obj.content."""
    refs = []
    tokens = PP.CopyWithoutWhiteSpace(obj.content)
    for i, tok in enumerate(tokens):
        if tok[0] == PP.CHAR_DELIMITER and PP.EqualCanonical(tok[1], name):
            if (i + 3 < len(tokens)
                    and tokens[i + 1][0] == PP.CHAR_REGULAR
                    and PP.IsNumeric(tokens[i + 1][1])
                    and tokens[i + 2][0] == PP.CHAR_REGULAR
                    and PP.IsNumeric(tokens[i + 2][1])
                    and tokens[i + 3][1] == "R"):
                refs.append(int(tokens[i + 1][1]))
    return refs


# ---------------------------------------------------------------------------
# JavaScript de-obfuscation
# ---------------------------------------------------------------------------
def deobfuscate_js(source, depth=4):
    s = source or ""
    for _ in range(depth):
        before = s
        s = re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
        s = re.sub(r"\\u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), s)
        s = re.sub(r"\\x([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
        s = re.sub(r"\\([0-7]{1,3})", lambda m: chr(int(m.group(1), 8) & 0xFF), s)
        s = re.sub(r"%([0-9a-fA-F]{2})", lambda m: chr(int(m.group(1), 16)), s)
        if s == before:
            break

    def _charcodes(match):
        numbers = re.findall(r"\d+", match.group(1))
        try:
            return '"' + "".join(chr(int(n) & 0xFFFF) for n in numbers) + '"'
        except Exception:
            return match.group(0)

    s = re.sub(r"String\.fromCharCode\s*\(([^)]*)\)", _charcodes, s)
    return s


EXPLOIT_APIS = [
    ("util.printf", "CVE-2008-2992", "Adobe Reader util.printf stack overflow",
     "استغلال ثغرة util.printf في أدوبي ريدر"),
    ("Collab.collectEmailInfo", "CVE-2007-5659", "Collab.collectEmailInfo buffer overflow",
     "استغلال ثغرة Collab.collectEmailInfo"),
    ("Collab.getIcon", "CVE-2009-0927", "Collab.getIcon buffer overflow",
     "استغلال ثغرة Collab.getIcon"),
    ("spell.customDictionaryOpen", "CVE-2009-1492", "customDictionaryOpen RCE",
     "استغلال ثغرة customDictionaryOpen"),
    ("media.newPlayer", "CVE-2009-4324", "media.newPlayer use-after-free",
     "استغلال ثغرة media.newPlayer"),
    ("exportDataObject", "CVE-2010-0188", "exportDataObject arbitrary file write",
     "استغلال ثغرة exportDataObject للكتابة على القرص"),
    ("app.launchURL", "-", "Launches an external URL",
     "تشغيل رابط خارجي من داخل المستند"),
    ("ActiveXObject", "-", "Creates a Windows COM/ActiveX object",
     "إنشاء كائن ActiveX/COM"),
    ("WScript.Shell", "-", "Spawns a shell through Windows Script Host",
     "تشغيل موجه أوامر عبر Windows Script Host"),
    ("powershell", "-", "Invokes PowerShell",
     "استدعاء PowerShell"),
    ("cmd.exe", "-", "Invokes the Windows command interpreter",
     "استدعاء موجه الأوامر"),
    ("document.write", "-", "Writes arbitrary markup / script into the page",
     "كتابة HTML/سكربت داخل الصفحة"),
]

SUSPICIOUS_JS_TOKENS = [
    ("eval", "Dynamic code evaluation"),
    ("unescape", "String unescaping (common obfuscation)"),
    ("fromCharCode", "Character-code obfuscation"),
    ("atob", "Base64 decoding"),
    ("decodeURIComponent", "URI decoding"),
    ("String.raw", "Raw string construction"),
    ("\x90\x90", "NOP sled / heap-spray indicator"),
    ("%u9090", "Heap-spray indicator"),
]


# ---------------------------------------------------------------------------
# IOC extraction
# ---------------------------------------------------------------------------
URL_RE = re.compile(r"(?:https?|ftp)://[^\s\"'<>\)\]\},;]+", re.I)
IP_RE = re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,24}\b")
DOMAIN_RE = re.compile(
    r"\b(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|ru|cn|tk|top|xyz|online|site|website|space|club|"
    r"onion|io|co|me|su|de|uk|br|ir|sa|eg|ae|fr|it|nl|pl|jp|kr|in|au|ca|us|"
    r"cc|ws|pw|icu|monster|quest|cyou|rest)\b", re.I)
REGISTRY_RE = re.compile(r"(?:HKEY_[A-Z_]+|HKLM|HKCU|HKCR|HKU|HKCC)\\[^\s\"'<>]{3,200}", re.I)
PATH_RE = re.compile(r"\b[A-Za-z]:\\(?:[^\\/:*?\"<>|\r\n]{1,64}\\){1,10}[^\\/:*?\"<>|\r\n]{1,64}")
B64_RE = re.compile(r"\b[A-Za-z0-9+/]{40,}={0,2}\b")

TLD_FALSE_POSITIVES = {"1.2", "2.0", "3.0", "4.0", "5.0", "6.0", "7.0"}


def extract_iocs(texts):
    urls, ips, emails, domains, registry, paths, b64 = set(), set(), set(), set(), set(), set(), set()
    for raw in texts:
        if not raw:
            continue
        text = _to_text(raw)
        for m in URL_RE.findall(text):
            urls.add(m.rstrip(".,;:)]}"))
        for m in IP_RE.findall(text):
            parts = m.split(".")
            if all(0 <= int(p) <= 255 for p in parts) and m not in ("0.0.0.0", "127.0.0.1"):
                ips.add(m)
        for m in EMAIL_RE.findall(text):
            emails.add(m)
        for m in DOMAIN_RE.findall(text):
            if m.lower() not in TLD_FALSE_POSITIVES:
                domains.add(m.lower())
        for m in REGISTRY_RE.findall(text):
            registry.add(m)
        for m in PATH_RE.findall(text):
            paths.add(m)
        for m in B64_RE.findall(text):
            b64.add(m)
    # Hostnames inside URLs are already domains
    for u in urls:
        host = re.sub(r"^[a-z]+://", "", u, flags=re.I).split("/")[0].split(":")[0]
        if host and not IP_RE.fullmatch(host):
            domains.add(host.lower())
    return {
        "urls": sorted(urls)[:200],
        "ips": sorted(ips)[:200],
        "domains": sorted(domains)[:200],
        "emails": sorted(emails)[:100],
        "registry": sorted(registry)[:100],
        "paths": sorted(paths)[:100],
        "base64_blobs": sorted(b64, key=len, reverse=True)[:20],
    }


# ---------------------------------------------------------------------------
# Main analysis
# ---------------------------------------------------------------------------
def analyze(file_name, data, artifact_dir=None, analyst="Automated Analyst", case_id=None):
    started_utc = _iso_now()
    t0 = time.time()
    report_id = hashlib.sha256(data + str(time.time()).encode()).hexdigest()[:16]

    result = {
        "meta": {
            "tool": "PDF Forensic Suite",
            "version": "2.0",
            "developer": "C207Y",
            "vendor": "C207Y",
            "report_id": report_id,
            "case_id": case_id or ("CASE-" + started_utc[:10].replace("-", "") + "-" + report_id[:6].upper()),
            "analyst": analyst,
            "generated_at": started_utc,
            "engine": ENGINE_VERSIONS,
            "limits": {
                "max_objects": MAX_OBJECTS,
                "max_javascript_items": MAX_JS_ITEMS,
                "max_artifact_bytes": MAX_ARTIFACT_BYTES,
            },
        },
        "file": {},
        "pdfid": {},
        "structure": {},
        "javascript": {"count": 0, "items": []},
        "embedded_files": [],
        "iocs": {},
        "findings": [],
        "keywords": {},
        "score": 0,
        "verdict": "clean",
        "verdict_ar": "سليم",
        "verdict_en": "Clean",
        "summary_ar": "",
        "summary_en": "",
        "forensic": {},
        "errors": [],
    }

    # ---------------- file identity -------------------------------------
    hashes = {
        "md5": _hash(data, "md5"),
        "sha1": _hash(data, "sha1"),
        "sha256": _hash(data, "sha256"),
        "sha512": _hash(data, "sha512"),
        "crc32": "%08x" % (binascii.crc32(data) & 0xFFFFFFFF),
    }
    header_offset = data.find(b"%PDF-")
    header_value = ""
    pdf_version = ""
    if header_offset >= 0:
        m = re.match(rb"%PDF-(\d+\.\d+)", data[header_offset:header_offset + 16])
        if m:
            pdf_version = m.group(1).decode("ascii", "replace")
            header_value = "%PDF-" + pdf_version
    magic = detect_magic(data)
    result["file"] = {
        "name": file_name,
        "size": len(data),
        "size_human": _human_size(len(data)),
        "hashes": hashes,
        "entropy": shannon_entropy(data),
        "magic": magic,
        "is_pdf": header_offset >= 0,
        "header": header_value,
        "pdf_version": pdf_version,
        "header_offset": header_offset,
        "first_bytes_hex": data[:32].hex(),
        "last_bytes_hex": data[-32:].hex() if len(data) > 32 else data.hex(),
        "mime": "application/pdf" if header_offset >= 0 else "application/octet-stream",
        "uploaded_at": started_utc,
    }

    # ---------------- PDFiD ---------------------------------------------
    pdfid_data = _run_pdfid(file_name, data, result)
    result["pdfid"] = pdfid_data
    keyword_counts = {k["name"]: k for k in pdfid_data.get("keywords", [])}
    result["keywords"] = keyword_counts

    # ---------------- pdf-parser deep walk ------------------------------
    structure, js_items, embedded, texts, objmap = _run_pdfparser(data, artifact_dir, report_id, result)
    result["structure"] = structure
    result["javascript"] = {"count": len(js_items), "items": js_items}
    result["embedded_files"] = embedded

    # ---------------- IOC extraction ------------------------------------
    all_texts = list(texts)
    for item in js_items:
        all_texts.append(item.get("source", ""))
        all_texts.append(item.get("deobfuscated", ""))
    # also a bounded raw scan of the file for readable URLs
    all_texts.append(data[: min(len(data), 4 * 1024 * 1024)].decode("latin-1", "replace"))
    iocs = extract_iocs(all_texts)
    result["iocs"] = iocs

    # ---------------- Rule engine ---------------------------------------
    findings = _run_rules(result, pdfid_data, structure, js_items, embedded, data)
    result["findings"] = findings

    score, verdict_key = _score(findings)
    result["score"] = score
    result["verdict"] = verdict_key
    result["verdict_en"], result["verdict_ar"] = VERDICTS[verdict_key]
    result["summary_en"], result["summary_ar"] = _build_summary(result)

    # ---------------- Reliable file-type profile & brief report ---------
    result["file_type"] = _profile_file(data, result)
    result["brief"] = _build_brief(result)

    # ---------------- Forensic / chain of custody -----------------------
    sha_after = _hash(data, "sha256")
    elapsed = round(time.time() - t0, 3)
    result["forensic"] = {
        "acquisition": {
            "timestamp_utc": started_utc,
            "source": "browser upload",
            "size": len(data),
            "sha256_at_intake": hashes["sha256"],
        },
        "integrity": {
            "sha256_after_analysis": sha_after,
            "verified": sha_after == hashes["sha256"],
            "note_en": "Analysis performed entirely in memory; the original bytes were not modified.",
            "note_ar": "تم التحليل داخل الذاكرة بالكامل ولم يتم تعديل بايتات الملف الأصلية.",
        },
        "timeline": _build_timeline(pdfid_data),
        "chain_of_custody": [
            {
                "step": 1,
                "action_en": "File received by the analysis platform",
                "action_ar": "استلام الملف عبر منصة التحليل",
                "timestamp": started_utc,
                "detail": "%s (%s)" % (file_name, _human_size(len(data))),
            },
            {
                "step": 2,
                "action_en": "Cryptographic fingerprint calculated (MD5/SHA-1/SHA-256/SHA-512/CRC32)",
                "action_ar": "حساب البصمة التشفيرية (MD5/SHA-1/SHA-256/SHA-512/CRC32)",
                "timestamp": started_utc,
                "detail": "SHA-256 = " + hashes["sha256"],
            },
            {
                "step": 3,
                "action_en": "Structural scan with PDFiD (keywords, entropy, EOF map)",
                "action_ar": "فحص بنيوي بواسطة PDFiD (الكلمات المفتاحية، الإنتروبيا، خريطة EOF)",
                "timestamp": started_utc,
                "detail": "PDFiD %s" % ENGINE_VERSIONS["pdfid"],
            },
            {
                "step": 4,
                "action_en": "Deep object parsing & stream decoding with pdf-parser",
                "action_ar": "تحليل الكائنات وفك تدفقات الضغط بواسطة pdf-parser",
                "timestamp": started_utc,
                "detail": "pdf-parser %s" % ENGINE_VERSIONS["pdf_parser"],
            },
            {
                "step": 5,
                "action_en": "Rule evaluation, IOC extraction and report generation",
                "action_ar": "تطبيق القواعد واستخراج المؤشرات وتوليد التقرير",
                "timestamp": _iso_now(),
                "detail": "score=%d, verdict=%s, elapsed=%ss" % (score, verdict_key, elapsed),
            },
        ],
        "elapsed_seconds": elapsed,
        "object_map": objmap[:800],
    }

    result["meta"]["elapsed_seconds"] = elapsed
    return result


def _human_size(size):
    units = ["B", "KB", "MB", "GB", "TB"]
    value = float(size)
    idx = 0
    while value >= 1024 and idx < len(units) - 1:
        value /= 1024.0
        idx += 1
    return ("%.2f %s" % (value, units[idx])) if idx else ("%d B" % size)


# ---------------------------------------------------------------------------
# PDFiD wrapper
# ---------------------------------------------------------------------------
def _run_pdfid(file_name, data, result):
    try:
        xmlDoc = PDFID.PDFiD(file_name, True, True, False, False, data)
        root = xmlDoc.documentElement

        def attr(name):
            return root.getAttribute(name)

        out = {
            "is_pdf": attr("IsPDF") == "True",
            "header": attr("Header"),
            "error": attr("ErrorMessage") if attr("ErrorOccured") == "True" else None,
            "version": attr("Version"),
            "entropy": {
                "total": attr("TotalEntropy"),
                "total_count": attr("TotalCount"),
                "stream": attr("StreamEntropy"),
                "stream_count": attr("StreamCount"),
                "non_stream": attr("NonStreamEntropy"),
                "non_stream_count": attr("NonStreamCount"),
            },
            "eof": {
                "count": int(attr("CountEOF")) if attr("CountEOF") else 0,
                "chars_after_last": int(attr("CountCharsAfterLastEOF")) if attr("CountCharsAfterLastEOF") else 0,
            },
            "keywords": [],
            "dates": [],
        }
        kw_nodes = root.getElementsByTagName("Keywords")
        if kw_nodes:
            for node in kw_nodes[0].childNodes:
                out["keywords"].append({
                    "name": node.getAttribute("Name"),
                    "count": int(node.getAttribute("Count") or 0),
                    "hex": int(node.getAttribute("HexcodeCount") or 0),
                })
        date_nodes = root.getElementsByTagName("Dates")
        if date_nodes:
            for node in date_nodes[0].childNodes:
                out["dates"].append({
                    "value": node.getAttribute("Value"),
                    "name": node.getAttribute("Name"),
                    "parsed": parse_pdf_date(node.getAttribute("Value")),
                })
        # keep the most relevant names first, then cap the long tail
        priority = ["obj", "endobj", "stream", "endstream", "xref", "trailer", "startxref",
                    "/Page", "/Encrypt", "/ObjStm", "/JS", "/JavaScript", "/AA",
                    "/OpenAction", "/AcroForm", "/JBIG2Decode", "/RichMedia", "/Launch",
                    "/EmbeddedFile", "/XFA", "/URI", "/Colors > 2^24", "/Names"]
        def sort_key(k):
            try:
                return (priority.index(k["name"]), -k["count"])
            except ValueError:
                return (len(priority), -k["count"])
        out["keywords"].sort(key=sort_key)
        if len(out["keywords"]) > 260:
            out["keywords"] = out["keywords"][:260]
        return out
    except BaseException as exc:  # SystemExit from the tool, decoding errors, ...
        result["errors"].append("PDFiD: %s" % exc)
        return {
            "is_pdf": result["file"]["is_pdf"],
            "header": result["file"]["header"],
            "error": str(exc),
            "version": ENGINE_VERSIONS["pdfid"],
            "entropy": {"total": "", "total_count": "", "stream": "", "stream_count": "",
                        "non_stream": "", "non_stream_count": ""},
            "eof": {"count": 0, "chars_after_last": 0},
            "keywords": [],
            "dates": [],
        }


# ---------------------------------------------------------------------------
# pdf-parser wrapper
# ---------------------------------------------------------------------------
def _make_js_item(source, oid, is_stream):
    source = (source or "").strip()
    if len(source) < 4:
        return None
    deob = deobfuscate_js(source)
    apis = []
    for api, cve, desc_en, desc_ar in EXPLOIT_APIS:
        if api.lower() in source.lower() or api.lower() in deob.lower():
            apis.append({"api": api, "cve": cve, "desc_en": desc_en, "desc_ar": desc_ar})
    tokens = []
    for token, desc in SUSPICIOUS_JS_TOKENS:
        if token in source or token in deob:
            tokens.append({"token": token, "desc": desc})
    encodings = []
    if "%u" in source:
        encodings.append("%u encoding")
    if re.search(r"\\x[0-9a-fA-F]{2}", source):
        encodings.append("\\x hex escapes")
    if re.search(r"\\u[0-9a-fA-F]{4}", source):
        encodings.append("\\u unicode escapes")
    if "fromCharCode" in source:
        encodings.append("String.fromCharCode")
    if "unescape(" in source:
        encodings.append("unescape()")
    if "eval(" in source:
        encodings.append("eval()")
    return {
        "object": oid,
        "stream": is_stream,
        "size": len(source),
        "source": source[:20000],
        "deobfuscated": deob[:20000],
        "apis": apis,
        "tokens": tokens,
        "encodings": encodings,
    }


def _run_pdfparser(data, artifact_dir, report_id, result):
    objects = []
    embedded = []
    texts = []
    objmap = []
    counts = {
        "comment": 0, "xref": 0, "trailer": 0, "startxref": 0,
        "indirect": 0, "stream": 0, "malformed": 0, "objstm": 0,
    }
    # object_id -> {"strings": [...], "stream": "..."}
    object_payloads = {}
    js_candidates = []
    filespec_names = {}
    embedded_ids = set()
    object_refs = set()
    all_object_ids = set()
    parse_errors = []

    try:
        for obj in iter_pdf_objects(data):
            if obj.type == PP.PDF_ELEMENT_COMMENT:
                counts["comment"] += 1
                continue
            if obj.type == PP.PDF_ELEMENT_XREF:
                counts["xref"] += 1
                continue
            if obj.type == PP.PDF_ELEMENT_STARTXREF:
                counts["startxref"] += 1
                continue
            if obj.type == PP.PDF_ELEMENT_TRAILER:
                counts["trailer"] += 1
                try:
                    dictionary = PP.cPDFParseDictionary(obj.content[1:], False)
                    if dictionary.parsed is not None:
                        for key in ("/Root", "/Info", "/Encrypt"):
                            value = dictionary.Get(key)
                            if value and len(value) == 3 and value[2] == "R" and PP.IsNumeric(value[0]):
                                object_refs.add(int(value[0]))
                except Exception:
                    pass
                continue
            if obj.type == PP.PDF_ELEMENT_MALFORMED:
                counts["malformed"] += 1
                continue
            if obj.type != PP.PDF_ELEMENT_INDIRECT_OBJECT:
                continue

            counts["indirect"] += 1
            oid = obj.id
            version = obj.version
            all_object_ids.add(oid)
            try:
                otype = obj.GetType() or ""
            except Exception:
                otype = ""
            has_stream = bool(obj.ContainsStream())
            if has_stream:
                counts["stream"] += 1
            if otype == "/ObjStm":
                counts["objstm"] += 1
            if obj.objstm is not None:
                counts["objstm"] += 1

            filters = _object_filters(obj)
            preview = _object_preview(obj)
            keywords_hit = []
            for kw in ("/JS", "/JavaScript", "/AA", "/OpenAction", "/AcroForm",
                       "/RichMedia", "/Launch", "/EmbeddedFile", "/XFA", "/URI",
                       "/Names", "/Encrypt", "/ObjStm", "/JBIG2Decode", "/SubmitForm",
                       "/ImportData", "/GoToR", "/GoToE", "/Colors"):
                try:
                    if obj.ContainsName(kw):
                        keywords_hit.append(kw)
                except Exception:
                    pass

            entry = {
                "id": oid,
                "version": version,
                "type": otype,
                "has_stream": has_stream,
                "filters": filters,
                "keywords": keywords_hit,
                "from_objstm": obj.objstm is not None,
                "size": None,
                "decoded_size": None,
                "entropy": None,
                "preview": preview,
                "md5": None,
            }

            try:
                for ref in obj.GetReferences():
                    object_refs.add(int(ref[0]))
            except Exception:
                pass

            stream_bytes = None
            decoded_text = ""
            if has_stream:
                try:
                    raw_stream = obj.Stream(False, "")
                    raw_bytes = _to_bytes(raw_stream)
                    entry["size"] = len(raw_bytes)
                    try:
                        decoded = obj.Stream(True, "")
                    except Exception as exc:
                        decoded = raw_stream
                        parse_errors.append("obj %d: stream decode failed (%s)" % (oid, exc))
                    if isinstance(decoded, str) and (
                            decoded.startswith("Unsupported filter") or
                            "decompress failed" in decoded or
                            decoded == "No filters"):
                        decoded_text = _to_text(raw_stream)
                    else:
                        decoded_bytes = _to_bytes(decoded)
                        entry["decoded_size"] = len(decoded_bytes)
                        entry["entropy"] = shannon_entropy(decoded_bytes)
                        entry["md5"] = _hash(decoded_bytes, "md5")
                        stream_bytes = decoded_bytes
                        decoded_text = decoded_bytes.decode("latin-1", "replace")
                    texts.append(decoded_text[:50000])
                except Exception as exc:
                    parse_errors.append("obj %d: stream access failed (%s)" % (oid, exc))

            strings = _extract_pdf_strings(obj.content)
            object_payloads[oid] = {"strings": strings, "stream": decoded_text}

            # ---------- JavaScript candidate collection ----------
            js_sources = []
            js_ref_ids = []
            if obj.ContainsName("/JS") or obj.ContainsName("/JavaScript"):
                if stream_bytes is not None:
                    js_sources.append(decoded_text)
                else:
                    js_sources.extend(strings)
                js_ref_ids.extend(_refs_after_name(obj, "/JS"))
                js_ref_ids.extend(_refs_after_name(obj, "/JavaScript"))
            if otype == "/Action" and obj.ContainsName("/S") and obj.Contains("/JavaScript"):
                if stream_bytes is not None:
                    js_sources.append(decoded_text)
                else:
                    js_sources.extend(strings)
            if stream_bytes is not None and not js_sources:
                low = decoded_text[:20000].lower()
                if "function" in low and ("var " in low or "eval(" in low or "this." in low):
                    js_sources.append(decoded_text)
            if js_sources or js_ref_ids:
                js_candidates.append({
                    "object": oid,
                    "stream": stream_bytes is not None,
                    "sources": js_sources,
                    "refs": js_ref_ids,
                })

            # ---------- Embedded files ----------
            if otype == "/EmbeddedFile":
                embedded_ids.add(oid)
            if otype == "/Filespec":
                name = _filename_from_filespec(obj)
                for ref in _refs_in_dict(obj):
                    if ref:
                        filespec_names.setdefault(ref, name)
                for ref in _refs_after_name(obj, "/EF"):
                    if ref:
                        filespec_names.setdefault(ref, name)

            objects.append(entry)
            objmap.append({
                "id": oid,
                "version": version,
                "type": otype,
                "stream": has_stream,
                "filters": filters,
                "size": entry["size"],
                "entropy": entry["entropy"],
                "keywords": keywords_hit,
            })
    except Exception as exc:
        result["errors"].append("pdf-parser: %s" % exc)

    # ---------- resolve JavaScript references collected above ----------
    js_items = []
    for candidate in js_candidates:
        sources = list(candidate["sources"])
        for ref in candidate["refs"]:
            payload = object_payloads.get(ref)
            if not payload:
                continue
            if payload["stream"]:
                sources.append(payload["stream"])
            sources.extend(payload["strings"])
        for source in sources:
            item = _make_js_item(source, candidate["object"], candidate["stream"])
            if item:
                js_items.append(item)
                if len(js_items) >= MAX_JS_ITEMS:
                    break
        if len(js_items) >= MAX_JS_ITEMS:
            break

    # ---------- resolve Filespec -> EmbeddedFile names ----------
    for obj in objects:
        if obj["id"] in embedded_ids:
            name = filespec_names.get(obj["id"], "")
            if not name:
                name = "embedded_%d.bin" % obj["id"]
            obj["_embedded_name"] = name

    # ---------- carve embedded payloads ----------
    if artifact_dir:
        os.makedirs(artifact_dir, exist_ok=True)
        for obj in objects:
            if obj["id"] not in embedded_ids:
                continue
            if obj["size"] is None or obj["size"] > MAX_ARTIFACT_BYTES:
                continue
            payload = _carve_object_stream(data, obj["id"])
            if payload is None:
                continue
            name = _safe_filename(obj.get("_embedded_name") or ("embedded_%d.bin" % obj["id"]))
            stored = "%d_%s" % (obj["id"], name)
            try:
                with open(os.path.join(artifact_dir, stored), "wb") as fh:
                    fh.write(payload)
            except Exception:
                stored = None
            magic = detect_magic(payload)
            embedded.append({
                "object": obj["id"],
                "name": obj.get("_embedded_name") or name,
                "size": len(payload),
                "size_human": _human_size(len(payload)),
                "md5": _hash(payload, "md5"),
                "sha256": _hash(payload, "sha256"),
                "magic": magic,
                "artifact": stored,
                "is_executable": magic["kind"] in ("pe", "elf", "script", "js"),
            })

    unreferenced = sorted(all_object_ids - object_refs)
    structure = {
        "counts": counts,
        "objects": objects,
        "object_map": objmap,
        "unreferenced": unreferenced,
        "parse_errors": parse_errors[:40],
        "has_encrypt": counts["indirect"] > 0 and any(
            "/Encrypt" in o["keywords"] for o in objects),
        "trailer_count": counts["trailer"],
        "xref_count": counts["xref"],
        "incremental_updates": max(0, counts["trailer"] - 1),
        "malformed": counts["malformed"],
    }
    return structure, js_items, embedded, texts, objmap


def _refs_in_dict(obj):
    refs = []
    try:
        tokens = PP.CopyWithoutWhiteSpace(obj.content)
        for i in range(len(tokens) - 3):
            if (tokens[i][0] == PP.CHAR_REGULAR and PP.IsNumeric(tokens[i][1])
                    and tokens[i + 1][0] == PP.CHAR_REGULAR and PP.IsNumeric(tokens[i + 1][1])
                    and tokens[i + 2][1] == "R"):
                refs.append(int(tokens[i][1]))
    except Exception:
        pass
    return refs


def _filename_from_filespec(obj):
    try:
        tokens = PP.CopyWithoutWhiteSpace(obj.content)
        for i, tok in enumerate(tokens):
            if tok[0] == PP.CHAR_DELIMITER and PP.EqualCanonical(tok[1], "/UF"):
                if i + 1 < len(tokens):
                    return _next_string(tokens, i + 1)
            if tok[0] == PP.CHAR_DELIMITER and PP.EqualCanonical(tok[1], "/F"):
                if i + 1 < len(tokens):
                    value = _next_string(tokens, i + 1)
                    if value:
                        return value
        strings = _extract_pdf_strings(obj.content)
        return strings[0] if strings else ""
    except Exception:
        return ""


def _next_string(tokens, start):
    # literal string
    if tokens[start][1] == "(":
        buf = []
        i = start + 1
        depth = 1
        while i < len(tokens) and depth > 0:
            val = tokens[i][1]
            if val == "(":
                depth += 1
            elif val == ")":
                depth -= 1
                if depth == 0:
                    break
            buf.append(val)
            i += 1
        return "".join(buf)
    if tokens[start][1] == "<":
        buf = []
        i = start + 1
        while i < len(tokens) and tokens[i][1] != ">":
            buf.append(tokens[i][1])
            i += 1
        raw = re.sub(r"[^0-9A-Fa-f]", "", "".join(buf))
        if len(raw) % 2 == 0 and raw:
            try:
                return binascii.unhexlify(raw).decode("latin-1", "replace")
            except Exception:
                return ""
    return ""


def _carve_object_stream(data, target_id):
    """Re-walk the file and return the *decoded* stream of object target_id."""
    try:
        for obj in iter_pdf_objects(data):
            if getattr(obj, "type", None) != PP.PDF_ELEMENT_INDIRECT_OBJECT:
                continue
            if obj.id != target_id or not obj.ContainsStream():
                continue
            decoded = obj.Stream(True, "")
            if isinstance(decoded, str) and (
                    decoded == "No filters" or decoded.startswith("Unsupported filter")
                    or "decompress failed" in decoded):
                decoded = obj.Stream(False, "")
            return _to_bytes(decoded)
    except Exception:
        return None
    return None


# ---------------------------------------------------------------------------
# Rule engine
# ---------------------------------------------------------------------------
def _finding(code, severity, weight, title_en, title_ar, desc_en, desc_ar,
             evidence="", objects=None):
    return {
        "code": code,
        "severity": severity,
        "weight": weight,
        "title_en": title_en,
        "title_ar": title_ar,
        "desc_en": desc_en,
        "desc_ar": desc_ar,
        "evidence": evidence,
        "objects": objects or [],
    }


def _run_rules(result, pdfid_data, structure, js_items, embedded, data):
    findings = []
    kw = {k["name"]: k for k in pdfid_data.get("keywords", [])}
    counts = structure["counts"]
    objects = structure["objects"]
    f = result["file"]

    def count(name):
        return kw.get(name, {}).get("count", 0)

    def hexcount(name):
        return kw.get(name, {}).get("hex", 0)

    def objs_with(*names):
        return sorted({o["id"] for o in objects if any(n in o["keywords"] for n in names)})

    # Header / validity
    if not f["is_pdf"]:
        findings.append(_finding(
            "NOT_PDF", "critical", 40,
            "Not a PDF document", "ليس مستند PDF",
            "The file does not contain a %PDF header. It may be masquerading with a .pdf extension or be corrupted.",
            "الملف لا يحتوي على ترويسة %PDF، وقد يكون متخفياً بامتداد .pdf أو تالفاً.",
            "First bytes: %s" % f["first_bytes_hex"]))
    elif f["header_offset"] > 0:
        findings.append(_finding(
            "HEADER_JUNK", "high", 15,
            "Junk data before PDF header", "بيانات مسبقة قبل ترويسة PDF",
            "The %%PDF header is located at offset %d instead of 0. Attackers prepend junk to evade signature scanners." % f["header_offset"],
            "ترويسة %%PDF موجودة عند الإزاحة %d بدلاً من 0. يُضاف هذا الحشو للتهرب من فاحصي التوقيعات." % f["header_offset"],
            "offset=%d, magic=%s" % (f["header_offset"], f["first_bytes_hex"])))

    # JavaScript
    if count("/JavaScript") or count("/JS") or js_items:
        findings.append(_finding(
            "JS_PRESENT", "high", 18,
            "JavaScript embedded in the document", "وجود جافاسكربت داخل المستند",
            "The PDF contains JavaScript code. Legitimate documents rarely need it; malware uses it to execute payloads.",
            "يحتوي ملف PDF على شيفرة جافاسكربت. نادراً ما تحتاجها المستندات الشرعية، وتستخدمها البرمجيات الخبيثة لتنفيذ الحمولات.",
            "pdfid: /JS=%d /JavaScript=%d ; extracted=%d block(s)" % (count("/JS"), count("/JavaScript"), len(js_items)),
            objs_with("/JS", "/JavaScript")))

    if count("/OpenAction") and (count("/JS") or count("/JavaScript") or js_items):
        findings.append(_finding(
            "OPENACTION_JS", "critical", 24,
            "Automatic JavaScript execution on open", "تنفيذ جافاسكربت تلقائي عند الفتح",
            "An /OpenAction entry runs JavaScript as soon as the PDF is opened — the classic delivery mechanism for PDF exploits.",
            "يوجد /OpenAction يشغّل جافاسكربت فور فتح الملف، وهي آلية التسليم الكلاسيكية لاستغلالات PDF.",
            "pdfid: /OpenAction=%d" % count("/OpenAction"), objs_with("/OpenAction")))

    elif count("/OpenAction"):
        findings.append(_finding(
            "OPENACTION", "medium", 8,
            "Automatic action on document open", "إجراء تلقائي عند فتح المستند",
            "The document defines an action that runs when it is opened. Review the target of /OpenAction.",
            "يعرّف المستند إجراءً يُنفَّذ عند فتحه. يلزم فحص هدف /OpenAction.",
            "pdfid: /OpenAction=%d" % count("/OpenAction"), objs_with("/OpenAction")))

    if count("/AA") and (count("/JS") or count("/JavaScript") or js_items):
        findings.append(_finding(
            "AA_JS", "high", 16,
            "JavaScript attached to additional actions", "جافاسكربت مرتبط بإجراءات إضافية",
            "/AA triggers code on page open/close, focus, mouse events, etc., enabling execution without user interaction.",
            "يُشغّل /AA الشيفرة عند فتح/إغلاق الصفحة أو التركيز أو حركة الفأرة، ما يتيح التنفيذ دون تفاعل المستخدم.",
            "pdfid: /AA=%d" % count("/AA"), objs_with("/AA")))

    # Launch / actions
    if count("/Launch"):
        findings.append(_finding(
            "LAUNCH", "critical", 26,
            "Launch action can run an external program", "إجراء تشغيل يمكنه تنفيذ برنامج خارجي",
            "A /Launch action can start an executable or command. This is a direct code-execution vector.",
            "يمكن لإجراء /Launch تشغيل برنامج أو أمر خارجي، وهو مسار مباشر لتنفيذ الشيفرة.",
            "pdfid: /Launch=%d" % count("/Launch"), objs_with("/Launch")))

    if count("/SubmitForm") or count("/ImportData"):
        findings.append(_finding(
            "FORM_EXFIL", "medium", 9,
            "Form data submission / import action", "إجراء إرسال أو استيراد بيانات النموذج",
            "/SubmitForm can send document data to a remote server; /ImportData can load external content.",
            "يمكن لـ /SubmitForm إرسال بيانات المستند إلى خادم خارجي، ويمكن لـ /ImportData تحميل محتوى خارجي.",
            "SubmitForm=%d, ImportData=%d" % (count("/SubmitForm"), count("/ImportData")),
            objs_with("/SubmitForm", "/ImportData")))

    if count("/GoToR") or count("/GoToE"):
        findings.append(_finding(
            "REMOTE_GOTO", "medium", 7,
            "Remote or embedded GoTo action", "إجراء انتقال بعيد أو مضمّن",
            "The document references another file/remote destination, which can be abused to chain documents.",
            "يشير المستند إلى ملف آخر أو وجهة بعيدة، ويمكن استغلال ذلك لسلسلة مستندات.",
            "GoToR=%d, GoToE=%d" % (count("/GoToR"), count("/GoToE")),
            objs_with("/GoToR", "/GoToE")))

    # Embedded files
    if embedded or count("/EmbeddedFile"):
        exes = [e for e in embedded if e["is_executable"]]
        findings.append(_finding(
            "EMBEDDED_FILE", "high" if exes else "medium",
            22 if exes else 12,
            "Embedded file(s) inside the PDF", "ملفات مضمّنة داخل PDF",
            "The document carries %d embedded file(s). Attackers hide droppers or decoy documents inside PDFs." % max(len(embedded), count("/EmbeddedFile")),
            "يحتوي المستند على %d ملف/ملفات مضمّنة. يخفي المهاجمون ملفات تنفيذ أو مستندات تمويه داخل PDF." % max(len(embedded), count("/EmbeddedFile")),
            "; ".join("%s (%s, %s)" % (e["name"], e["magic"]["en"], e["size_human"]) for e in embedded)[:1200],
            [e["object"] for e in embedded]))
        if exes:
            findings.append(_finding(
                "EMBEDDED_EXECUTABLE", "critical", 30,
                "Embedded executable / script payload", "حمولة تنفيذية أو سكربت مضمّن",
                "One or more embedded files are executables or scripts (PE/ELF/JS). This is a strong malware indicator.",
                "ملف مضمّن أو أكثر عبارة عن برنامج تنفيذي أو سكربت (PE/ELF/JS)، وهو مؤشر قوي على برمجية خبيثة.",
                "; ".join("%s -> %s" % (e["name"], e["magic"]["en"]) for e in exes),
                [e["object"] for e in exes]))

    # Rich media / XFA / JBIG2 / CVE
    if count("/RichMedia"):
        findings.append(_finding(
            "RICHMEDIA", "high", 18,
            "RichMedia / Flash content", "محتوى RichMedia / Flash",
            "RichMedia objects can embed Flash or scripts and have been used in numerous PDF exploits.",
            "يمكن لكائنات RichMedia تضمين Flash أو سكربتات، وقد استُخدمت في استغلالات PDF عديدة.",
            "pdfid: /RichMedia=%d" % count("/RichMedia"), objs_with("/RichMedia")))

    if count("/XFA"):
        findings.append(_finding(
            "XFA", "medium", 8,
            "XFA form present", "وجود نموذج XFA",
            "XFA forms are complex and historically vulnerable; they can also hide script logic.",
            "نماذج XFA معقدة وتاريخياً عرضة للثغرات، ويمكن أن تخفي منطقاً برمجياً.",
            "pdfid: /XFA=%d" % count("/XFA"), objs_with("/XFA")))

    if count("/JBIG2Decode"):
        findings.append(_finding(
            "JBIG2", "high", 16,
            "JBIG2 image filter present", "وجود مرشّح صور JBIG2",
            "The JBIG2 decoder has had critical memory-corruption vulnerabilities (CVE-2009-3459 and others).",
            "مرمّز JBIG2 عانى من ثغرات حرجة في الذاكرة (CVE-2009-3459 وغيرها).",
            "pdfid: /JBIG2Decode=%d" % count("/JBIG2Decode")))

    if count("/Colors > 2^24"):
        findings.append(_finding(
            "CVE_2009_3459", "critical", 26,
            "CVE-2009-3459 indicator (/Colors > 2^24)", "مؤشر ثغرة CVE-2009-3459 (/Colors > 2^24)",
            "An excessive /Colors value detected by PDFiD is a known exploitation pattern.",
            "قيمة /Colors مفرطة اكتشفها PDFiD وهي نمط استغلال معروف.",
            "pdfid: /Colors > 2^24 = %d" % count("/Colors > 2^24")))

    # Obfuscation
    hex_names = sum(hexcount(k) for k in kw)
    if hex_names:
        findings.append(_finding(
            "HEX_NAMES", "medium", 9,
            "Hex-encoded PDF names (#xx)", "أسماء PDF مشفّرة سادسياً (#xx)",
            "%d name token(s) use hexadecimal escaping to hide keywords from static scanners." % hex_names,
            "%d اسم/أسماء تستخدم ترميزاً سادسياً لإخفاء الكلمات المفتاحية عن الفاحصات." % hex_names,
            "hexcode detections: %d" % hex_names))

    obfuscated = []
    for item in js_items:
        if item["encodings"] or item["tokens"]:
            obfuscated.append(item)
    if obfuscated:
        findings.append(_finding(
            "JS_OBFUSCATED", "high", 18,
            "Obfuscated JavaScript", "جافاسكربت مموّه",
            "The extracted scripts use obfuscation techniques (escape sequences, char codes, unescape, eval).",
            "تستخدم السكربتات المستخرجة تقنيات تمويه (تسلسلات هروب، رموز حروف، unescape، eval).",
            "; ".join("obj %d: %s" % (i["object"], ", ".join(i["encodings"] or [t["token"] for t in i["tokens"]]))
                      for i in obfuscated[:12]),
            [i["object"] for i in obfuscated]))

    exploits = []
    for item in js_items:
        for api in item["apis"]:
            exploits.append((item["object"], api))
    if exploits:
        findings.append(_finding(
            "JS_EXPLOIT_API", "critical", 26,
            "JavaScript references known exploit APIs", "جافاسكربت يستدعي واجهات استغلال معروفة",
            "The code calls APIs historically abused in PDF exploits (util.printf, Collab.getIcon, media.newPlayer, exportDataObject, ...).",
            "تستدعي الشيفرة واجهات استُخدمت تاريخياً في استغلالات PDF (util.printf، Collab.getIcon، media.newPlayer، exportDataObject...).",
            "; ".join("obj %d: %s (%s)" % (o, a["api"], a["cve"]) for o, a in exploits[:15]),
            sorted({o for o, _ in exploits})))

    # Structure anomalies
    if counts["malformed"]:
        findings.append(_finding(
            "MALFORMED", "medium", 10,
            "Malformed PDF elements", "عناصر PDF مشوّهة",
            "The parser encountered %d malformed element(s); malformed structures are often used to crash/evade parsers." % counts["malformed"],
            "عثر المُحلّل على %d عنصر/عناصر مشوّهة، وغالباً تُستخدم البنى المشوّهة لإسقاط أو تضليل المحللات." % counts["malformed"]))

    if structure["incremental_updates"] > 0:
        findings.append(_finding(
            "INCREMENTAL", "medium", 8,
            "Incremental updates / multiple trailers", "تحديثات تراكمية / مقطورات متعددة",
            "The file has %d trailer(s), meaning it was updated after creation. Attackers append updates to inject actions into benign files." % counts["trailer"],
            "يحتوي الملف على %d مقطورة، أي أنه عُدّل بعد إنشائه. يضيف المهاجمون تحديثات لإدخال إجراءات في ملفات سليمة." % counts["trailer"],
            "trailers=%d, xref=%d, startxref=%d" % (counts["trailer"], counts["xref"], counts["startxref"])))

    if pdfid_data["eof"]["count"] > 1:
        findings.append(_finding(
            "MULTIPLE_EOF", "low", 6,
            "Multiple %%EOF markers", "علامات %%EOF متعددة",
            "Multiple end-of-file markers (%d) normally indicate incremental updates or concatenated documents." % pdfid_data["eof"]["count"],
            "وجود عدة علامات نهاية ملف (%d) يشير عادةً إلى تحديثات تراكمية أو دمج مستندات." % pdfid_data["eof"]["count"],
            "%%EOF count=%d, bytes after last=%%EOF %d" % (
                pdfid_data["eof"]["count"], pdfid_data["eof"]["chars_after_last"])))

    if pdfid_data["eof"]["chars_after_last"] > 16:
        findings.append(_finding(
            "TRAILING_DATA", "medium", 7,
            "Data after the last %%EOF", "بيانات بعد آخر %%EOF",
            "%d bytes follow the final %%EOF. Appended data is used to hide payloads." % pdfid_data["eof"]["chars_after_last"],
            "توجد %d بايت بعد آخر %%EOF، وتُستخدم البيانات المُلحقة لإخفاء الحمولات." % pdfid_data["eof"]["chars_after_last"]))

    if structure["unreferenced"]:
        findings.append(_finding(
            "UNREFERENCED", "low", 5,
            "Unreferenced objects", "كائنات غير مُشار إليها",
            "%d object(s) are not referenced anywhere in the document graph; this is typical for hidden/staged content." % len(structure["unreferenced"]),
            "%d كائن/كائنات لا يُشار إليها في مخطط المستند، وهو نمط شائع للمحتوى المخفي." % len(structure["unreferenced"]),
            "ids: " + ", ".join(map(str, structure["unreferenced"][:60])),
            structure["unreferenced"][:60]))

    if structure["has_encrypt"] or count("/Encrypt"):
        findings.append(_finding(
            "ENCRYPTED", "low", 7,
            "Document is encrypted", "المستند مشفّر",
            "Encryption may protect the document, but it also hides strings and streams from scanners.",
            "قد يحمي التشفير المستند، لكنه يخفي النصوص والتدفقات عن الفاحصات.",
            "pdfid: /Encrypt=%d" % count("/Encrypt"), objs_with("/Encrypt")))

    if structure["counts"]["objstm"]:
        findings.append(_finding(
            "OBJSTM", "low", 3,
            "Object streams (/ObjStm) in use", "استخدام تدفقات الكائنات (/ObjStm)",
            "Compressed object streams are normal in modern PDFs but are also used to hide object dictionaries.",
            "تدفقات الكائنات المضغوطة طبيعية في PDF الحديث، لكنها تُستخدم أيضاً لإخفاء قواميس الكائنات.",
            "objstm objects=%d" % structure["counts"]["objstm"]))

    # Entropy
    try:
        max_entropy = max([o["entropy"] for o in objects if o["entropy"] is not None] or [0])
    except Exception:
        max_entropy = 0
    if max_entropy >= 7.6:
        findings.append(_finding(
            "HIGH_ENTROPY", "medium", 7,
            "Very high entropy stream (packed/encrypted payload)", "تدفق عالي الإنتروبيا (حمولة مضغوطة/مشفرة)",
            "A stream with entropy %.2f/8 is likely compressed or encrypted binary data, typical for packed payloads." % max_entropy,
            "تدفق بإنتروبيا %.2f/8 غالباً بيانات ثنائية مضغوطة أو مشفرة، وهو نمط الحمولات المحزومة." % max_entropy,
            "max stream entropy=%.2f" % max_entropy))

    # URLs in actions
    if result["iocs"].get("urls"):
        findings.append(_finding(
            "URLS", "medium" if (count("/OpenAction") or count("/AA")) else "low",
            10 if (count("/OpenAction") or count("/AA")) else 4,
            "External URLs referenced", "روابط خارجية مُشار إليها",
            "%d URL(s) are present in the document content/actions." % len(result["iocs"]["urls"]),
            "يوجد %d رابط/روابط داخل محتوى المستند أو إجراءاته." % len(result["iocs"]["urls"]),
            "; ".join(result["iocs"]["urls"][:12])))

    if count("/AcroForm"):
        findings.append(_finding(
            "ACROFORM", "info", 2,
            "Interactive form (AcroForm)", "نموذج تفاعلي (AcroForm)",
            "The document contains form fields, which can carry actions or submit data.",
            "يحتوي المستند على حقول نموذج قد تحمل إجراءات أو ترسل بيانات.",
            "pdfid: /AcroForm=%d" % count("/AcroForm"), objs_with("/AcroForm")))

    if structure["parse_errors"]:
        findings.append(_finding(
            "PARSE_ERRORS", "low", 6,
            "Parser reported errors", "أخطاء أثناء التحليل",
            "The parser reported %d error(s) while decoding streams/objects." % len(structure["parse_errors"]),
            "أبلغ المحلل عن %d خطأ/أخطاء أثناء فك التدفقات أو الكائنات." % len(structure["parse_errors"]),
            "; ".join(structure["parse_errors"][:6])))

    order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
    findings.sort(key=lambda x: (order.get(x["severity"], 9), -x["weight"]))
    return findings


VERDICTS = {
    "clean": ("Clean", "سليم"),
    "low": ("Low risk", "خطورة منخفضة"),
    "suspicious": ("Suspicious", "مشبوه"),
    "malicious": ("Malicious", "خبيث"),
}


def _score(findings):
    raw = sum(f["weight"] for f in findings)
    score = min(100, int(round(raw)))
    severities = [f["severity"] for f in findings]
    if "critical" in severities or score >= 60:
        return score, "malicious"
    if score >= 35:
        return score, "suspicious"
    if score >= 12:
        return score, "low"
    return score, "clean"


def _build_summary(result):
    f = result["file"]
    n_find = len(result["findings"])
    crit = sum(1 for x in result["findings"] if x["severity"] in ("critical", "high"))
    en = ("%s (%s) — verdict: %s, risk score %d/100. %d indicator(s) were identified, "
          "%d of them high/critical. %d object(s) parsed, %d JavaScript block(s), "
          "%d embedded file(s)." % (
              f["name"], f["size_human"], VERDICTS[result["verdict"]][0],
              result["score"], n_find, crit,
              len(result["structure"].get("objects", [])),
              result["javascript"]["count"], len(result["embedded_files"])))
    ar = ("%s (%s) — الحكم: %s، درجة الخطورة %d/100. تم رصد %d مؤشراً، منها %d عالي/حرج. "
          "تم تحليل %d كائناً، و%d كتلة جافاسكربت، و%d ملفاً مضمّناً." % (
              f["name"], f["size_human"], VERDICTS[result["verdict"]][1],
              result["score"], n_find, crit,
              len(result["structure"].get("objects", [])),
              result["javascript"]["count"], len(result["embedded_files"])))
    return en, ar


def _profile_file(data, result):
    """Reliable file-type profiling based on real bytes and parsed structure."""
    f = result["file"]
    structure = result.get("structure", {})
    kw = {k["name"]: k for k in result.get("pdfid", {}).get("keywords", [])}

    def has(name):
        return kw.get(name, {}).get("count", 0) > 0 or name.encode() in data

    low = data[:200000].lower()
    tags = []
    subtype_en = "PDF document"
    subtype_ar = "مستند PDF"
    category = "pdf"
    confidence = 96

    if not f["is_pdf"]:
        category = "non_pdf"
        detected = f["magic"]
        subtype_en = "Not a PDF — detected as %s" % detected["en"]
        subtype_ar = "ليس PDF — النوع الفعلي: %s" % detected["ar"]
        confidence = 98
        if f["name"].lower().endswith(".pdf"):
            subtype_en += " (fake .pdf extension)"
            subtype_ar += " (امتداد .pdf مزيف)"
        return {
            "category": category,
            "label_en": subtype_en,
            "label_ar": subtype_ar,
            "tags": tags,
            "confidence": confidence,
            "valid_pdf": False,
            "pdf_version": f["pdf_version"],
            "linearized": False,
            "encrypted": False,
            "signed": False,
            "portfolio": False,
            "xfa": False,
            "acroform": False,
            "tagged": False,
            "pdfa": False,
            "scanned": False,
            "has_javascript": False,
            "has_embedded": False,
            "reasons_en": ["The %PDF header was not found in the first bytes."],
            "reasons_ar": ["لم يتم العثور على ترويسة PDF في بداية الملف."],
        }

    reasons_en = ["A valid %%PDF header was found at offset %d." % f["header_offset"]]
    reasons_ar = ["تم العثور على ترويسة PDF صالحة عند الإزاحة %d." % f["header_offset"]]
    if f["header_offset"] > 0:
        reasons_en.append("Junk bytes precede the header (offset %d)." % f["header_offset"])
        reasons_ar.append("توجد بايتات حشو قبل الترويسة (الإزاحة %d)." % f["header_offset"])

    encrypted = bool(structure.get("has_encrypt")) or has("/Encrypt")
    signed = b"/ByteRange" in data and b"/Sig" in data
    portfolio = b"/Collection" in data
    xfa = has("/XFA")
    acroform = has("/AcroForm")
    tagged = b"/MarkInfo" in data and b"/Marked" in data
    pdfa = b"pdfaid:part" in low or b"pdfaextension" in low
    linearized = b"/Linearized" in data[:4096]
    has_js = bool(result.get("javascript", {}).get("count"))
    has_emb = bool(result.get("embedded_files"))

    # Text vs scanned-image document
    font_count = data.count(b"/Font")
    image_count = data.count(b"/Image")
    scanned = font_count == 0 and image_count > 0

    if portfolio:
        subtype_en = "PDF Portfolio (embedded-file collection)"
        subtype_ar = "محفظة PDF (مجموعة ملفات مضمّنة)"
        tags.append(("portfolio", "محفظة", "Portfolio"))
    elif xfa:
        subtype_en = "PDF with XFA form"
        subtype_ar = "مستند PDF يحوي نموذج XFA"
    elif acroform:
        subtype_en = "PDF with interactive form (AcroForm)"
        subtype_ar = "مستند PDF يحوي نموذجاً تفاعلياً (AcroForm)"
    elif scanned:
        subtype_en = "Scanned / image-only PDF"
        subtype_ar = "مستند PDF ممسوح ضوئياً (صور فقط)"
    elif signed:
        subtype_en = "Digitally signed PDF"
        subtype_ar = "مستند PDF موقّع رقمياً"
    else:
        subtype_en = "Standard PDF document"
        subtype_ar = "مستند PDF قياسي"

    tags.append(("version", "إصدار %s" % (f["pdf_version"] or "?"), "v%s" % (f["pdf_version"] or "?")))
    if encrypted:
        tags.append(("encrypted", "مشفّر", "Encrypted"))
    if linearized:
        tags.append(("linearized", "مُحسّن للويب", "Linearized"))
    if signed:
        tags.append(("signed", "موقّع", "Signed"))
    if pdfa:
        tags.append(("pdfa", "PDF/A أرشيفي", "PDF/A"))
    if tagged:
        tags.append(("tagged", "مُعلَّم (Tagged)", "Tagged"))
    if has_js:
        tags.append(("js", "يحتوي جافاسكربت", "JavaScript"))
    if has_emb:
        tags.append(("embedded", "ملفات مضمّنة", "Embedded files"))
    if not structure.get("objects"):
        confidence = 60
        reasons_en.append("The header is present but no PDF objects could be parsed.")
        reasons_ar.append("الترويسة موجودة لكن تعذّر تحليل أي كائنات PDF.")
    else:
        reasons_en.append("%d PDF objects parsed successfully." % len(structure.get("objects", [])))
        reasons_ar.append("تم تحليل %d كائناً بنجاح." % len(structure.get("objects", [])))

    return {
        "category": category,
        "label_en": subtype_en,
        "label_ar": subtype_ar,
        "tags": [{"code": c, "ar": a, "en": e} for c, a, e in tags],
        "confidence": confidence,
        "valid_pdf": bool(structure.get("objects")),
        "pdf_version": f["pdf_version"],
        "linearized": linearized,
        "encrypted": encrypted,
        "signed": signed,
        "portfolio": portfolio,
        "xfa": xfa,
        "acroform": acroform,
        "tagged": tagged,
        "pdfa": pdfa,
        "scanned": scanned,
        "has_javascript": has_js,
        "has_embedded": has_emb,
        "reasons_en": reasons_en,
        "reasons_ar": reasons_ar,
    }


BRIEF_CONCLUSIONS = {
    "clean": (
        "No malicious indicators were found. The file is a valid PDF and can be handled normally, "
        "while still following standard precautions for untrusted documents.",
        "لم تُعثر على مؤشرات خبيثة. الملف مستند PDF صالح ويمكن التعامل معه بشكل طبيعي مع الالتزام "
        "باحتياطات التعامل مع المستندات غير الموثوقة."
    ),
    "low": (
        "The document contains minor risk indicators but no evidence of active exploitation. "
        "Open it in a protected viewer if you must, and keep security software updated.",
        "يحتوي المستند على مؤشرات خطورة بسيطة دون دليل على استغلال نشط. افتحه في عارض محمي عند "
        "الضرورة مع إبقاء برامج الحماية محدّثة."
    ),
    "suspicious": (
        "Multiple indicators suggest the document may be weaponised. Do not open it on a production "
        "machine; submit it to a sandbox for dynamic execution.",
        "تشير مؤشرات متعددة إلى احتمال تسليح المستند. لا تفتحه على جهاز إنتاجي، وأرسله إلى Sandbox "
        "للتنفيذ الدينامي."
    ),
    "malicious": (
        "The document exhibits strong malicious behavior (automatic action, obfuscated script or "
        "embedded executable). Quarantine it, block the extracted IOCs, and investigate any host "
        "where it was opened.",
        "يُظهر المستند سلوكاً خبيثاً قوياً (إجراء تلقائي، سكربت مموّه أو ملف تنفيذي مضمّن). "
        "يجب عزله، وحظر مؤشرات الاختراق المستخرجة، وفحص أي جهاز فُتح عليه."
    ),
}


def _build_brief(result):
    findings = result["findings"]
    verdict = result["verdict"]
    top = findings[:6]

    # Confidence: more corroborating evidence => higher confidence.
    critical = sum(1 for x in findings if x["severity"] == "critical")
    high = sum(1 for x in findings if x["severity"] == "high")
    if verdict == "malicious":
        confidence = min(99, 80 + critical * 5 + high * 2)
    elif verdict == "suspicious":
        confidence = min(95, 65 + len(findings) * 3)
    elif verdict == "low":
        confidence = 60
    else:
        confidence = 85 if result["file_type"]["valid_pdf"] else 40

    reasons = []
    for item in top:
        reasons.append({
            "code": item["code"],
            "severity": item["severity"],
            "title_en": item["title_en"],
            "title_ar": item["title_ar"],
            "evidence": item["evidence"],
            "objects": item["objects"][:10],
        })

    return {
        "verdict": verdict,
        "verdict_en": result["verdict_en"],
        "verdict_ar": result["verdict_ar"],
        "score": result["score"],
        "confidence": confidence,
        "file_type_en": result["file_type"]["label_en"],
        "file_type_ar": result["file_type"]["label_ar"],
        "reasons": reasons,
        "conclusion_en": BRIEF_CONCLUSIONS[verdict][0],
        "conclusion_ar": BRIEF_CONCLUSIONS[verdict][1],
        "top_actions_en": _recommended_actions(verdict),
        "top_actions_ar": _recommended_actions_ar(verdict),
    }


def _recommended_actions(verdict):
    base = [
        "Verify the SHA-256 hash before and after transfer.",
        "Keep the original file unchanged as evidence.",
    ]
    if verdict == "malicious":
        return [
            "Quarantine the file and do not open it on any production host.",
            "Block all extracted URLs, domains and IP addresses at the perimeter.",
            "Hunt for the file hash and IOCs on endpoints and mail gateways.",
            "Detonate the sample in an isolated sandbox for full behavioural analysis.",
        ] + base
    if verdict == "suspicious":
        return [
            "Do not open on production; detonate in a sandbox first.",
            "Review the JavaScript and embedded files listed in this report.",
            "Ask the sender to confirm the document through a second channel.",
        ] + base
    if verdict == "low":
        return [
            "Open only in an updated, protected PDF viewer.",
            "Monitor the extracted URLs if the document is business-critical.",
        ] + base
    return ["Handle as an ordinary untrusted document."] + base


def _recommended_actions_ar(verdict):
    base = [
        "التحقق من بصمة SHA-256 قبل النقل وبعده.",
        "الاحتفاظ بالملف الأصلي دون تعديل كدليل رقمي.",
    ]
    if verdict == "malicious":
        return [
            "عزل الملف وعدم فتحه على أي جهاز إنتاجي.",
            "حظر جميع الروابط والنطاقات وعناوين IP المستخرجة على مستوى الشبكة.",
            "البحث عن بصمة الملف ومؤشرات الاختراق على الأجهزة وبوابات البريد.",
            "تشغيل العينة داخل Sandbox معزول لتحليل السلوك الكامل.",
        ] + base
    if verdict == "suspicious":
        return [
            "عدم الفتح على بيئة إنتاجية وتشغيله في Sandbox أولاً.",
            "مراجعة شيفرات جافاسكربت والملفات المضمّنة الواردة في التقرير.",
            "طلب تأكيد المستند من المُرسل عبر قناة اتصال أخرى.",
        ] + base
    if verdict == "low":
        return [
            "فتحه فقط في عارض PDF محدّث ومحمي.",
            "مراقبة الروابط المستخرجة إذا كان المستند حساساً.",
        ] + base
    return ["التعامل معه كمستند غير موثوق عادي."] + base


def _build_timeline(pdfid_data):
    events = []
    for date in pdfid_data.get("dates", []):
        parsed = date.get("parsed")
        if parsed:
            events.append({
                "timestamp": parsed["iso"],
                "raw": parsed["raw"],
                "field": date["name"],
                "event_en": "Document metadata timestamp (%s)" % date["name"],
                "event_ar": "طابع زمني في ميتاداتا المستند (%s)" % date["name"],
            })
    events.sort(key=lambda x: x["timestamp"])
    return events
