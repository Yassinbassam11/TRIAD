"""Build data/standards/gdpr.yaml and nist_800_53.yaml from the raw public downloads in data/raw/.

Run once after downloading (see services/grc/grc/kb/README.md):
    python -m grc.kb.sources data/raw data/standards

Only the articles and controls listed below are kept, so the knowledge base stays small.
"""

from __future__ import annotations

import html
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

from grc.kb.models import Clause

GDPR_URL = "https://eur-lex.europa.eu/legal-content/EN/TXT/HTML/?uri=CELEX:32016R0679"
GDPR_LICENCE = "EUR-Lex: reuse allowed with source acknowledged (Commission Decision 2011/833/EU). Official text."
GDPR_ARTICLES = [5, 6, 7, 9, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 25, 28, 30, 32, 33, 34, 35, 37, 44, 45, 46]

NIST_URL = (
    "https://raw.githubusercontent.com/usnistgov/oscal-content/main/"
    "nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json"
)
NIST_LICENCE = "NIST SP 800-53 Rev. 5 (OSCAL catalog). US Government work, public domain in the US. Official text."
NIST_CONTROLS = [
    "ac-2", "ac-3", "ac-6", "ac-7", "ac-17", "at-2", "au-2", "au-6", "au-9", "au-11",
    "cm-2", "cm-6", "cm-7", "cp-9", "cp-10", "ia-2", "ia-5", "ir-4", "ir-6", "ir-8",
    "mp-6", "ra-3", "ra-5", "sc-7", "sc-8", "sc-13", "sc-28", "si-2", "si-3", "si-4",
]  # fmt: skip

_TAG = re.compile(r"<[^>]+>")
_SPACE = re.compile(r"\s+")


def clean_html(fragment: str) -> str:
    """Remove tags, decode entities (&amp; etc.) and collapse all whitespace, including non-breaking spaces."""
    text = html.unescape(_TAG.sub(" ", fragment))
    return _SPACE.sub(" ", text.replace("\xa0", " ")).strip()


# ---------------------------------------------------------------- GDPR


def _article_block(page: str, number: int) -> str:
    """Return the HTML of one article: from its <div id="art_N"> to the next article or heading (or the end)."""
    start = page.find(f'id="art_{number}"')
    if start < 0:
        raise ValueError(f"GDPR Article {number} not found in the HTML")
    # The article ends where the next <div> of an article (id="art_N") or of a chapter or section (id="cpt_III.sct_2")
    # opens; a heading div comes before the first article it covers. Titles (id="art_32.tit_1") do not match.
    # Cut where the tag opens: cutting at the id would leave half a tag ('<div class=...') that _TAG cannot remove.
    nxt = re.compile(r'<div\b[^<>]*\sid="(?:art_\d+|cpt_[IVX]+(?:\.sct_\d+)?)"').search(page, start + 10)
    return page[start : nxt.start() if nxt else len(page)]


def parse_gdpr(page: str, articles: list[int]) -> list[Clause]:
    """One clause per numbered paragraph (e.g. Art. 32(1)); an article without paragraphs is one clause."""
    clauses: list[Clause] = []
    for number in articles:
        block = _article_block(page, number)
        title = clean_html(re.search(r'class="oj-sti-art">(.*?)</p>', block, re.S).group(1))
        # Paragraph divs look like <div id="032.001">; split the article at each one.
        marks = list(re.finditer(rf'<div id="{number:03d}\.(\d{{3}})">', block))
        if not marks:
            body = block[block.find("</div>", block.find("oj-sti-art")) :]
            pieces = [(None, body)]
        else:
            pieces = [
                (int(m.group(1)), block[m.end() : marks[i + 1].start() if i + 1 < len(marks) else len(block)])
                for i, m in enumerate(marks)
            ]
        for para, fragment in pieces:
            ref = f"Art. {number}" + (f"({para})" if para else "")
            clauses.append(
                Clause(
                    clause_id=f"GDPR-Art{number}" + (f"({para})" if para else ""),
                    standard="GDPR",
                    ref=ref,
                    title=title,
                    text=clean_html(fragment),
                    text_type="official",
                    source_url=GDPR_URL,
                    licence_note=GDPR_LICENCE,
                )
            )
    return clauses


# ---------------------------------------------------------------- NIST SP 800-53


def _param_text(param: dict[str, Any]) -> str:
    """Render a parameter the way the NIST PDF does: [Assignment: ...] or [Selection: a; b]."""
    if "select" in param:
        return "[Selection: " + "; ".join(param["select"].get("choice", [])) + "]"
    return f"[Assignment: organization-defined {param.get('label', 'value')}]"


def _statement_text(part: dict[str, Any], params: dict[str, str]) -> str:
    """Flatten a statement part and its sub-items (a., b., 1., ...) into one string."""
    label = next((p["value"] for p in part.get("props", []) if p["name"] == "label"), "")
    prose = re.sub(r"\{\{\s*insert: param,\s*([\w.\-]+)\s*\}\}", lambda m: params.get(m.group(1), "[value]"),
                   part.get("prose", ""))  # fmt: skip
    children = " ".join(_statement_text(child, params) for child in part.get("parts", []))
    return " ".join(x for x in (label, prose, children) if x)


def parse_nist(catalog: dict[str, Any], control_ids: list[str]) -> list[Clause]:
    """One clause per base control: its statement only (no discussion, no enhancements)."""
    controls = {c["id"]: c for g in catalog["catalog"]["groups"] for c in g.get("controls", [])}
    clauses: list[Clause] = []
    for cid in control_ids:
        control = controls[cid]  # KeyError here means a typo in NIST_CONTROLS
        params = {p["id"]: _param_text(p) for p in control.get("params", [])}
        statement = next(p for p in control["parts"] if p["name"] == "statement")
        ref = cid.upper()
        clauses.append(
            Clause(
                clause_id=f"NIST-{ref}",
                standard="NIST_SP_800_53_R5",
                ref=ref,
                title=control["title"],
                text=_statement_text(statement, params),
                text_type="official",
                source_url=NIST_URL,
                licence_note=NIST_LICENCE,
            )
        )
    return clauses


# ---------------------------------------------------------------- write YAML


def write_yaml(clauses: list[Clause], path: Path) -> None:
    data = [c.model_dump(exclude_none=True) for c in clauses]
    path.write_text(yaml.safe_dump(data, allow_unicode=True, sort_keys=False, width=120), encoding="utf-8")


def main(raw_dir: Path, out_dir: Path) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    gdpr = parse_gdpr((raw_dir / "gdpr_en.html").read_text(encoding="utf-8"), GDPR_ARTICLES)
    nist = parse_nist(json.loads((raw_dir / "nist_800_53_r5_catalog.json").read_text(encoding="utf-8")), NIST_CONTROLS)
    write_yaml(gdpr, out_dir / "gdpr.yaml")
    write_yaml(nist, out_dir / "nist_800_53.yaml")
    print(f"GDPR: {len(gdpr)} clauses from {len(GDPR_ARTICLES)} articles; NIST: {len(nist)} controls -> {out_dir}")


if __name__ == "__main__":
    main(Path(sys.argv[1]), Path(sys.argv[2]))
