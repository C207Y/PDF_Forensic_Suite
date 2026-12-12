# -*- coding: utf-8 -*-
"""
app.py
======
Local web application exposing the unified PDF forensic engine.

    python app.py                 # start on http://127.0.0.1:8000 (opens browser)
    python app.py --port 9000 --no-browser

The server never sends the uploaded file anywhere: analysis is done locally by
the two bundled Didier Stevens tools plus the rule/IOC engine in analyzer.py.
"""

import argparse
import glob
import json
import os
import pathlib
import shutil
import subprocess
import tempfile
import threading
import time
import uuid
import webbrowser
from collections import OrderedDict

from flask import (Flask, abort, jsonify, render_template, request,
                   send_file, send_from_directory, Response)

import analyzer
import report as report_builder

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORKSPACE = os.path.join(BASE_DIR, "workspace")
ARTIFACT_ROOT = os.path.join(WORKSPACE, "artifacts")
os.makedirs(ARTIFACT_ROOT, exist_ok=True)

MAX_UPLOAD = 128 * 1024 * 1024          # 128 MB
MAX_REPORTS = 60                        # in-memory retention
REPORT_TTL_SECONDS = 6 * 60 * 60        # 6 hours

app = Flask(__name__, template_folder="templates", static_folder="static")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD
app.config["JSON_AS_ASCII"] = False

REPORTS = OrderedDict()
REPORTS_LOCK = threading.Lock()

TOOL_INFO = {
    "name": "PDF Forensic Suite",
    "version": "2.0",
    "developer": "C207Y",
    "tagline_en": "Professional PDF malware triage & digital-forensic reporting, 100% local.",
    "tagline_ar": "منصة احترافية لفحص ملفات PDF المشبوهة وإصدار تقارير جنائية رقمية — محلياً بالكامل.",
    "standards": ["NIST SP 800-86", "ISO/IEC 27037:2012", "SWGDE best practices"],
    "privacy_en": "Files are analyzed in local memory and never uploaded to any external server.",
    "privacy_ar": "تُحلَّل الملفات داخل الذاكرة المحلية ولا تُرفع إلى أي خادم خارجي.",
}

# Browser candidates used for real PDF rendering (Edge ships with Windows).
_BROWSER_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
]


def _find_browser():
    override = os.environ.get("PDFX_BROWSER")
    if override and os.path.isfile(override):
        return override
    for path in _BROWSER_CANDIDATES:
        if os.path.isfile(path):
            return path
    for name in ("msedge", "microsoft-edge", "chrome", "google-chrome",
                 "google-chrome-stable", "chromium", "chromium-browser", "brave-browser"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _lang():
    lang = (request.args.get("lang") or "bi").lower()
    return lang if lang in ("en", "ar", "bi") else "bi"



def _store(report):
    rid = report["meta"]["report_id"]
    with REPORTS_LOCK:
        REPORTS[rid] = {"report": report, "ts": time.time()}
        while len(REPORTS) > MAX_REPORTS:
            old_id, _ = REPORTS.popitem(last=False)
            _remove_artifacts(old_id)
        # TTL cleanup
        now = time.time()
        for key in list(REPORTS.keys()):
            if now - REPORTS[key]["ts"] > REPORT_TTL_SECONDS:
                REPORTS.pop(key, None)
                _remove_artifacts(key)
    return rid


def _get(rid):
    with REPORTS_LOCK:
        item = REPORTS.get(rid)
    if not item:
        abort(404, description="Report not found or expired")
    return item["report"]


def _remove_artifacts(rid):
    path = os.path.join(ARTIFACT_ROOT, rid)
    if os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)


def _safe_artifact_path(rid, filename):
    base = os.path.abspath(os.path.join(ARTIFACT_ROOT, rid))
    target = os.path.abspath(os.path.join(base, filename))
    if not target.startswith(base + os.sep):
        abort(403)
    if not os.path.isfile(target):
        abort(404)
    return target


# ---------------------------------------------------------------------------
# Pages
# ---------------------------------------------------------------------------
@app.route("/")
def index():
    return render_template("index.html", tool=TOOL_INFO)


@app.route("/api/about")
def api_about():
    return jsonify({
        "tool": TOOL_INFO,
        "engine": analyzer.ENGINE_VERSIONS,
        "max_upload_mb": MAX_UPLOAD // (1024 * 1024),
        "pdf_export": bool(_find_browser()),
    })


@app.route("/api/health")
def health():
    return jsonify({
        "status": "ok",
        "engine": analyzer.ENGINE_VERSIONS,
        "max_upload_mb": MAX_UPLOAD // (1024 * 1024),
        "time": time.strftime("%Y-%m-%d %H:%M:%S"),
    })


@app.route("/api/analyze", methods=["POST"])
def api_analyze():
    files = request.files.getlist("files")
    if not files:
        return jsonify({"error": "No files uploaded", "error_ar": "لم يتم رفع أي ملف"}), 400

    results = []
    for storage in files:
        filename = storage.filename or "unnamed.pdf"
        data = storage.read()
        if not data:
            continue
        rid = uuid.uuid4().hex[:16]
        artifact_dir = os.path.join(ARTIFACT_ROOT, rid)
        try:
            report = analyzer.analyze(
                filename, data,
                artifact_dir=artifact_dir,
                analyst=request.form.get("analyst") or "Automated Analyst",
                case_id=request.form.get("case_id") or None,
            )
            report["meta"]["report_id"] = rid
        except Exception as exc:  # never let one bad file kill the batch
            results.append({
                "ok": False,
                "name": filename,
                "error": str(exc),
                "error_ar": "تعذّر تحليل الملف",
            })
            continue
        _store(report)
        results.append({
            "ok": True,
            "id": rid,
            "name": filename,
            "size": report["file"]["size"],
            "size_human": report["file"]["size_human"],
            "score": report["score"],
            "verdict": report["verdict"],
            "verdict_en": report["verdict_en"],
            "verdict_ar": report["verdict_ar"],
            "report": report,
        })
    return jsonify({"results": results})


# ---------------------------------------------------------------------------
# Report downloads
# ---------------------------------------------------------------------------
@app.route("/api/report/<rid>")
def api_report(rid):
    return jsonify(_get(rid))


@app.route("/report/<rid>.html")
def report_html(rid):
    data = report_builder.render_html(_get(rid), lang=_lang())
    download = request.args.get("download") == "1"
    headers = {}
    if download:
        headers["Content-Disposition"] = 'attachment; filename="pdf-forensic-%s.html"' % rid
    return Response(data, mimetype="text/html; charset=utf-8", headers=headers)


@app.route("/report/<rid>/print")
def report_print(rid):
    data = report_builder.render_html(_get(rid), lang=_lang(), auto_print=True)
    return Response(data, mimetype="text/html; charset=utf-8")


@app.route("/report/<rid>/brief")
def report_brief(rid):
    auto = request.args.get("print") == "1"
    data = report_builder.render_brief_html(_get(rid), lang=_lang(), auto_print=auto)
    return Response(data, mimetype="text/html; charset=utf-8")


@app.route("/report/<rid>.pdf")
def report_pdf(rid):
    """Render a real PDF with the local Chromium-based browser (no print dialog)."""
    report = _get(rid)
    lang = _lang()
    brief = request.args.get("brief") == "1"
    if brief:
        html_doc = report_builder.render_brief_html(report, lang=lang)
    else:
        html_doc = report_builder.render_html(report, lang=lang)

    browser = _find_browser()
    if not browser:
        return jsonify({
            "error": "No Chromium-based browser found for PDF rendering. Use the print view instead.",
            "error_ar": "لم يُعثر على متصفح Chromium لتوليد PDF. استخدم خيار الطباعة بدلاً من ذلك.",
        }), 503

    tmpdir = tempfile.mkdtemp(prefix="pdfx_pdf_")
    try:
        html_path = os.path.join(tmpdir, "report.html")
        pdf_path = os.path.join(tmpdir, "report.pdf")
        with open(html_path, "w", encoding="utf-8") as fh:
            fh.write(html_doc)
        cmd = [
            browser,
            "--headless=new",
            "--disable-gpu",
            "--no-first-run",
            "--no-default-browser-check",
            "--disable-extensions",
            "--no-pdf-header-footer",
            "--user-data-dir=" + os.path.join(tmpdir, "profile"),
            "--virtual-time-budget=6000",
            "--print-to-pdf=" + pdf_path,
            pathlib.Path(html_path).as_uri(),
        ]
        subprocess.run(cmd, timeout=90, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if not os.path.isfile(pdf_path) or os.path.getsize(pdf_path) < 1000:
            # Older Chromium builds do not understand --headless=new.
            cmd[1] = "--headless"
            subprocess.run(cmd, timeout=90, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if not os.path.isfile(pdf_path) or os.path.getsize(pdf_path) < 1000:
            return jsonify({
                "error": "PDF rendering failed.",
                "error_ar": "تعذّر توليد ملف PDF.",
            }), 500
        with open(pdf_path, "rb") as fh:
            payload = fh.read()
    finally:
        shutil.rmtree(tmpdir, ignore_errors=True)

    kind = "brief" if brief else "full"
    filename = "pdf-forensic-%s-%s-%s.pdf" % (rid, kind, lang)
    return Response(payload, mimetype="application/pdf",
                    headers={"Content-Disposition": 'attachment; filename="%s"' % filename})


@app.route("/report/<rid>.csv")
def report_csv(rid):
    data = report_builder.render_csv(_get(rid))
    return Response(
        data,
        mimetype="text/csv; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="pdf-forensic-%s.csv"' % rid},
    )


@app.route("/report/<rid>.json")
def report_json(rid):
    payload = json.dumps(_get(rid), ensure_ascii=False, indent=2)
    return Response(
        payload,
        mimetype="application/json; charset=utf-8",
        headers={"Content-Disposition": 'attachment; filename="pdf-forensic-%s.json"' % rid},
    )


@app.route("/artifact/<rid>/<path:filename>")
def artifact(rid, filename):
    _get(rid)
    path = _safe_artifact_path(rid, filename)
    return send_file(path, as_attachment=True, download_name=filename)


@app.route("/samples/<path:filename>")
def sample(filename):
    samples_dir = os.path.join(BASE_DIR, "samples")
    return send_from_directory(samples_dir, filename, as_attachment=True)


@app.errorhandler(413)
def too_large(_):
    return jsonify({
        "error": "File too large (limit %d MB)" % (MAX_UPLOAD // (1024 * 1024)),
        "error_ar": "حجم الملف كبير جداً (الحد %d ميجابايت)" % (MAX_UPLOAD // (1024 * 1024)),
    }), 413


@app.errorhandler(404)
def not_found(err):
    if request.path.startswith("/api/") or request.path.startswith("/report/"):
        return jsonify({"error": str(err.description)}), 404
    return err


def main():
    parser = argparse.ArgumentParser(description="PDF Forensic Suite web app")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument("--no-browser", action="store_true")
    parser.add_argument("--debug", action="store_true")
    args = parser.parse_args()

    url = "http://%s:%d" % (args.host, args.port)
    print("=" * 60)
    print("  PDF Forensic Suite")
    print("  URL: %s" % url)
    print("  Engine: PDFiD %s + pdf-parser %s" % (
        analyzer.ENGINE_VERSIONS["pdfid"], analyzer.ENGINE_VERSIONS["pdf_parser"]))
    print("=" * 60)
    if not args.no_browser and not args.debug:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    app.run(host=args.host, port=args.port, debug=args.debug, threaded=True)


if __name__ == "__main__":
    main()
