"""Render docs/PROJECT_DOCUMENTATION.md to a styled HTML and PDF.

Run: python scripts/build_documentation.py
"""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

import markdown

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
MD_PATH = DOCS / "PROJECT_DOCUMENTATION.md"
HTML_PATH = DOCS / "PROJECT_DOCUMENTATION.html"
PDF_PATH = DOCS / "PROJECT_DOCUMENTATION.pdf"

CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]

CSS = """
@page { size: A4; margin: 16mm 14mm 16mm 14mm; }
* { box-sizing: border-box; }
body {
  font-family: "Segoe UI", "Calibri", Arial, sans-serif;
  font-size: 10.4pt; line-height: 1.45; color: #1b1b1b;
  max-width: 100%; margin: 0;
}
h1 {
  font-size: 21pt; color: #0f3557; border-bottom: 3px solid #0f3557;
  padding-bottom: 6px; margin: 0 0 10px 0; break-before: page;
}
h1:first-of-type { break-before: auto; }
h2 {
  font-size: 14.5pt; color: #174d75; margin-top: 20px;
  border-bottom: 1px solid #d5e2ee; padding-bottom: 4px;
  break-after: avoid;
}
h3 { font-size: 12pt; color: #1f5c86; margin-top: 14px; break-after: avoid; }
p { margin: 6px 0; }
strong { color: #102a43; }
a { color: #0b5394; text-decoration: none; }
code {
  font-family: Consolas, "Courier New", monospace; font-size: 9pt;
  background: #f1f4f7; padding: 1px 4px; border-radius: 3px;
}
pre {
  background: #f6f8fa; border: 1px solid #dde3ea; border-radius: 5px;
  padding: 8px 10px; font-size: 8.7pt; line-height: 1.35;
  white-space: pre-wrap; break-inside: avoid;
}
pre code { background: none; padding: 0; }
table {
  width: 100%; border-collapse: collapse; margin: 8px 0 12px 0;
  font-size: 8.9pt; break-inside: auto;
}
th, td { border: 1px solid #c9d4df; padding: 3.5px 6px; text-align: left; vertical-align: top; }
thead th { background: #e8f0f7; color: #0f3557; }
tr { break-inside: avoid; }
tbody tr:nth-child(even) { background: #f8fafc; }
blockquote {
  margin: 8px 0; padding: 6px 12px; border-left: 4px solid #9bb7cf;
  background: #f3f7fb; color: #243b53;
}
ul, ol { margin: 5px 0 5px 22px; padding: 0; }
li { margin: 2px 0; }
hr { border: none; border-top: 1px solid #d5e2ee; margin: 16px 0; }
.toc {
  background: #f6f9fc; border: 1px solid #d5e2ee; border-radius: 5px;
  padding: 8px 14px; font-size: 9.3pt; break-after: page;
}
.toc ul { list-style: none; margin: 0; padding-left: 14px; }
.toc > ul { padding-left: 0; }
.toc a { color: #174d75; }
.doc-meta {
  background: #0f3557; color: #ffffff; padding: 18px 20px;
  border-radius: 6px; margin-bottom: 14px;
}
.doc-meta h1 { color: #ffffff; border: none; margin: 0; font-size: 24pt; }
.doc-meta p { color: #dbe9f5; margin: 3px 0; }
"""


def find_chrome() -> str | None:
    for candidate in CHROME_CANDIDATES:
        if Path(candidate).exists():
            return candidate
    for name in ("chrome", "msedge"):
        found = shutil.which(name)
        if found:
            return found
    return None


def main() -> None:
    text = MD_PATH.read_text(encoding="utf-8")
    html_body = markdown.markdown(
        text,
        extensions=["tables", "fenced_code", "toc", "sane_lists"],
    )
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Exploit Prediction &amp; Patch Prioritization - Project Documentation</title>
<style>{CSS}</style></head>
<body>{html_body}</body></html>"""
    HTML_PATH.write_text(html, encoding="utf-8")
    print(f"[html] {HTML_PATH} ({len(html):,} bytes)")

    chrome = find_chrome()
    if not chrome:
        print("[warn] Chrome/Edge not found; HTML written, PDF skipped.")
        return
    cmd = [
        chrome,
        "--headless=new",
        "--disable-gpu",
        "--no-pdf-header-footer",
        "--run-all-compositor-stages-before-draw",
        "--virtual-time-budget=8000",
        f"--print-to-pdf={PDF_PATH}",
        HTML_PATH.as_uri(),
    ]
    result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
    if PDF_PATH.exists():
        print(f"[pdf]  {PDF_PATH} ({PDF_PATH.stat().st_size:,} bytes)")
    else:
        print("[warn] PDF was not created.")
        print(result.stdout[-1000:])
        print(result.stderr[-1000:])


if __name__ == "__main__":
    main()
