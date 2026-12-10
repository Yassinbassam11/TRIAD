"""Context inspector (Y-09, SRS M03-02).

Looks at where a probe value came back in a response and names the reflection context, so the
planner can pick a payload family suited to that context instead of always trying the same one.

This looks only at where the exact probe marker was found in the response text; it does not
parse HTML or SQL, so it can be fooled by a marker that happens to appear in more than one
context (for example inside both an attribute and a script block). Known limitation, not a bug:
a real browser-based context check is more precise but needs the headless browser (Y-15/M04-02).
"""

import enum
import re
from dataclasses import dataclass

PayloadFamily = str


class ReflectionContext(enum.Enum):
    HTML_BODY = "html_body"
    HTML_ATTRIBUTE = "html_attribute"
    JS_STRING = "js_string"
    SQL_CLAUSE = "sql_clause"
    URL = "url"
    NONE = "none"  # marker not found: nothing to mutate towards


# One payload family per context, in the project's own words (not copied from an external list).
_PAYLOAD_FAMILY: dict[ReflectionContext, PayloadFamily] = {
    ReflectionContext.HTML_BODY: "html_tag_injection",
    ReflectionContext.HTML_ATTRIBUTE: "attribute_breakout",
    ReflectionContext.JS_STRING: "js_string_breakout",
    ReflectionContext.SQL_CLAUSE: "sql_boolean_or_time",
    ReflectionContext.URL: "url_encoded_injection",
    ReflectionContext.NONE: "none",
}


@dataclass(frozen=True)
class Reflection:
    context: ReflectionContext
    payload_family: PayloadFamily
    snippet: str  # the few characters around the marker, for the evidence log


def _attribute_context(body: str, idx: int) -> bool:
    """True if `idx` falls between an unescaped `="` ... `"` (or `'`) pair on the same line."""
    line_start = body.rfind("\n", 0, idx) + 1
    before = body[line_start:idx]
    for quote in ('"', "'"):
        last_eq = before.rfind(f"={quote}")
        if last_eq != -1 and before.count(quote, last_eq + 2) % 2 == 0:
            return True
    return False


def _js_string_context(body: str, idx: int) -> bool:
    before = body[max(0, idx - 200):idx]
    return bool(re.search(r"<script\b[^>]*>(?:[^<]*)$", before, re.IGNORECASE | re.DOTALL))


def inspect(body: str, marker: str) -> Reflection:
    """Find `marker` in `body` and classify where it landed. First match wins."""
    idx = body.find(marker)
    if idx == -1:
        return Reflection(ReflectionContext.NONE, _PAYLOAD_FAMILY[ReflectionContext.NONE], "")
    snippet = body[max(0, idx - 20): idx + len(marker) + 20]
    if _js_string_context(body, idx):
        context = ReflectionContext.JS_STRING
    elif _attribute_context(body, idx):
        context = ReflectionContext.HTML_ATTRIBUTE
    else:
        context = ReflectionContext.HTML_BODY
    return Reflection(context, _PAYLOAD_FAMILY[context], snippet)


def inspect_sql_response(error_text_present: bool) -> Reflection:
    """SQL has no "reflection point" the way HTML does; a DB error string is the signal instead."""
    context = ReflectionContext.SQL_CLAUSE if error_text_present else ReflectionContext.NONE
    return Reflection(context, _PAYLOAD_FAMILY[context], "")


def inspect_url(url: str, marker: str) -> Reflection:
    if marker not in url:
        return Reflection(ReflectionContext.NONE, _PAYLOAD_FAMILY[ReflectionContext.NONE], "")
    return Reflection(ReflectionContext.URL, _PAYLOAD_FAMILY[ReflectionContext.URL], url)
