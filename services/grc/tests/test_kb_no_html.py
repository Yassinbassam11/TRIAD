"""No clause may carry HTML from the source page (it would be quoted to users and embedded)."""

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


def test_gdpr_parser_does_not_keep_the_opening_tag_of_the_next_article():
    page = (
        '<div class="eli-subdivision" id="art_1"><p class="oj-sti-art">First</p></div>'
        '<div id="001.001"><p>1. The text of the first article ends here.</p></div>'
        '<div class="eli-subdivision" id="art_2"><p class="oj-sti-art">Second</p></div>'
    )
    (clause,) = parse_gdpr(page, [1])
    assert clause.text == "1. The text of the first article ends here."
