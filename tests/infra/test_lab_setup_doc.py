"""LAB_SETUP.md section numbers: other files point to them, so each must be used once and every link must land."""

import re
from pathlib import Path

import pytest

pytestmark = pytest.mark.unit

TEXT = (Path(__file__).resolve().parents[2] / "docs" / "lab" / "LAB_SETUP.md").read_text(encoding="utf-8")
NUMBERED = re.compile(r"^#{2,3} (\d+(?:\.\d+)?)\.? (.+)$", re.MULTILINE)


def anchor(number: str, title: str) -> str:
    """The anchor GitHub gives a heading such as '## 10. Step-by-step rebuild (H-09)'."""
    return re.sub(r"[^a-z0-9 -]", "", f"{number} {title}".lower().replace(".", "")).replace(" ", "-")


def test_every_section_number_is_used_once():
    numbers = [number for number, _ in NUMBERED.findall(TEXT)]
    assert sorted(numbers) == sorted(set(numbers))


def test_links_to_a_section_point_to_an_existing_heading():
    anchors = {anchor(number, title) for number, title in NUMBERED.findall(TEXT)}
    links = re.findall(r"\]\(#([a-z0-9-]+)\)", TEXT)
    assert links and set(links) <= anchors
