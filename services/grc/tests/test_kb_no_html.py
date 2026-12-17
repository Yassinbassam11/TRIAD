"""No clause may carry HTML or a chapter/section heading from the source page (it would be quoted and embedded)."""

import re

import pytest
from grc.kb.sources import parse_gdpr
from grc.kb.store import data_dir, load_clauses

pytestmark = pytest.mark.unit

# '<' followed by a tag name, '/' or '!'. No closing '>' needed: the bug we had was half a tag.
HTML = re.compile(r"<\s*[/!]?[A-Za-z]|&(?:[A-Za-z]+|#\d+);")


def test_no_clause_contains_html():
    bad = [
        c.clause_id
        for c in load_clauses(data_dir() / "standards")
        if any(HTML.search(value) for value in (c.title, c.text, c.text_ar or ""))
    ]
    assert bad == []


# A heading is "CHAPTER IV" or "Section 3 Title"; a legal cross-reference reads "Section 3 of ..." (lower case).
HEADING = re.compile(r"CHAPTER [IVX]+|\bSection \d+ [A-Z]")


def test_no_gdpr_clause_contains_a_chapter_or_section_heading():
    clauses = load_clauses(data_dir() / "standards")
    assert [c.clause_id for c in clauses if c.standard == "GDPR" and HEADING.search(c.text)] == []


def test_gdpr_parser_stops_before_the_next_section_heading():
    page = (
        '<div class="eli-subdivision" id="art_1"><p class="oj-sti-art">First</p></div>'
        '<div id="001.001"><p>1. The text of the first article ends here.</p></div>'
        '<div id="cpt_I.sct_2"><p>Section 2</p><div class="eli-title" id="cpt_I.sct_2.tit_1"><p>Heading</p></div>'
        '<div class="eli-subdivision" id="art_2"><p class="oj-sti-art">Second</p></div></div>'
    )
    (clause,) = parse_gdpr(page, [1])
    assert clause.text == "1. The text of the first article ends here."


def test_gdpr_parser_does_not_keep_the_opening_tag_of_the_next_article():
    page = (
        '<div class="eli-subdivision" id="art_1"><p class="oj-sti-art">First</p></div>'
        '<div id="001.001"><p>1. The text of the first article ends here.</p></div>'
        '<div class="eli-subdivision" id="art_2"><p class="oj-sti-art">Second</p></div>'
    )
    (clause,) = parse_gdpr(page, [1])
    assert clause.text == "1. The text of the first article ends here."
