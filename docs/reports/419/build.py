"""Build the CNC 419 report PDF from the Markdown next to this file.

    python docs/reports/419/build.py --browser "C:/path/to/msedge.exe"

Handles only the Markdown this report uses (headings, paragraphs, lists, tables, code, images), so it needs
no extra package. The PDF is printed by a Chromium browser in headless mode.
"""

import argparse
import html
import re
import subprocess
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
NAME = "Team_TRIAD_CNC419_Report"

CSS = """
@page { size: A4; margin: 13mm 14mm 14mm 14mm; }
body { font: 10pt/1.34 "Segoe UI", Arial, sans-serif; color: #111; margin: 0; }
h1 { font-size: 20pt; margin: 0 0 6pt; }
h2 { font-size: 13.5pt; border-bottom: 1px solid #888; padding-bottom: 2pt; margin: 12pt 0 6pt; break-after: avoid; }
h3 { font-size: 11pt; margin: 9pt 0 4pt; break-after: avoid; }
p, ul { margin: 0 0 5pt; } ul { padding-left: 16pt; }
table { border-collapse: collapse; width: 100%; margin: 3pt 0 7pt; font-size: 8.8pt; line-height: 1.28; }
th, td { border: 1px solid #999; padding: 2.5pt 4pt; text-align: left; vertical-align: top; }
th { background: #e8e8e8; } tr { break-inside: avoid; }
code { font-family: Consolas, monospace; font-size: 0.9em; overflow-wrap: anywhere; }
pre { background: #f2f2f2; padding: 5pt 7pt; font-size: 8.4pt; line-height: 1.3; white-space: pre-wrap;
      break-inside: avoid; }
figure { margin: 5pt 0 8pt; break-inside: avoid; text-align: center; }
figure img { max-width: 100%; max-height: 80mm; border: 1px solid #bbb; }
figure.wide img { border: 0; max-height: 100mm; }
figcaption { font-size: 8.8pt; color: #333; margin-top: 2pt; }
"""


def inline(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    return re.sub(r"(?<![\w*])\*([^*<>]+)\*(?![\w*])", r"<em>\1</em>", text)


def to_html(markdown: str) -> str:
    out: list[str] = []
    # a fenced block may hold blank lines, so it is one block; everything else splits on blank lines
    text = markdown.replace("\r\n", "\n").strip()
    blocks = []
    for part in re.split(r"(?ms)^(```.*?^```)$", text):
        blocks += [part] if part.startswith("```") else [b for b in re.split(r"\n\s*\n", part.strip()) if b]
    for block in blocks:
        lines = block.split("\n")
        first = lines[0]
        image = re.match(r"!\[(.*)\]\((.*?)\)(\{wide\})?$", first)
        if first.startswith("```"):
            out.append("<pre>" + html.escape("\n".join(lines[1:-1])) + "</pre>")
        elif image:
            caption, path, wide = image.groups()
            source = (HERE / path).resolve()
            if not source.is_file():
                raise SystemExit(f"missing image: {source}")
            css = ' class="wide"' if wide else ""
            out.append(f'<figure{css}><img src="{source.as_uri()}"><figcaption>{inline(caption)}</figcaption></figure>')
        elif first.startswith("#"):
            level = len(first) - len(first.lstrip("#"))
            out.append(f"<h{level}>{inline(first.lstrip('# '))}</h{level}>")
            if lines[1:]:
                out.append(f"<p>{inline(' '.join(lines[1:]))}</p>")
        elif first.startswith("|"):
            rows = [[c.strip() for c in line.strip().strip("|").split("|")] for line in lines]
            head = "".join(f"<th>{inline(c)}</th>" for c in rows[0])
            body = "".join("<tr>" + "".join(f"<td>{inline(c)}</td>" for c in r) + "</tr>" for r in rows[2:])
            out.append(f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>")
        elif first.startswith("- "):
            items: list[str] = []
            for line in lines:
                if line.startswith("- "):
                    items.append(line[2:])
                else:
                    items[-1] += " " + line.strip()
            out.append("<ul>" + "".join(f"<li>{inline(i)}</li>" for i in items) + "</ul>")
        else:
            out.append(f"<p>{inline(' '.join(lines))}</p>")
    return "\n".join(out)


def main() -> None:
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--browser", required=True, help="path to msedge.exe or chrome.exe")
    browser = args.parse_args().browser
    body = to_html((HERE / f"{NAME}.md").read_text(encoding="utf-8"))
    page = f'<!doctype html><html lang="en"><meta charset="utf-8"><style>{CSS}</style><body>{body}</body></html>'
    with tempfile.TemporaryDirectory() as temp:
        source = Path(temp) / "report.html"
        source.write_text(page, encoding="utf-8")
        target = HERE / f"{NAME}.pdf"
        subprocess.run([browser,  # noqa: S603 - the browser path is typed by the person running this "--headless=new", "--disable-gpu", "--no-first-run", "--no-pdf-header-footer",
                        f"--user-data-dir={temp}/profile", f"--print-to-pdf={target}", source.as_uri()],
                       check=True, timeout=180)
    print(f"wrote {target}")


if __name__ == "__main__":
    main()
