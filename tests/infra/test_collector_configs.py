"""Static checks of the Fluent Bit configs and agent install scripts in lab/collectors (H-05). No Fluent Bit needed."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
COLLECTORS = ROOT / "lab" / "collectors"
CONFIGS = sorted(COLLECTORS.glob("*/fluent-bit.conf"))
AGENTS = {"windows": "dc01", "linux": "lnx-app01"}

pytestmark = pytest.mark.unit


def settings(path: Path, key: str) -> list[str]:
    return re.findall(rf"^\s*{key}\s+(\S+)\s*$", path.read_text(encoding="utf-8"), flags=re.MULTILINE)


def test_every_config_is_checked():
    assert {path.parent.name for path in CONFIGS} == {"aggregator", "linux", "proxy", "windows"}


@pytest.mark.parametrize("path", CONFIGS, ids=lambda p: p.parent.name)
def test_tags_start_with_a_schema_source(path):
    """The API rejects a tag whose first part is not a `source` of the normalized event (README rule 1)."""
    schema = json.loads((ROOT / "contracts" / "schemas" / "normalized_event.schema.json").read_text(encoding="utf-8"))
    sources = set(schema["properties"]["source"]["enum"])
    tags = settings(path, "Tag")
    assert tags
    assert {tag.split(".")[0] for tag in tags} <= sources


@pytest.mark.parametrize("folder", sorted(AGENTS))
def test_agents_send_a_heartbeat_with_their_host_name(folder):
    path = COLLECTORS / folder / "fluent-bit.conf"
    text = path.read_text(encoding="utf-8")
    assert f"@SET host={AGENTS[folder]}" in text
    assert "other.${host}" in settings(path, "Tag")
    assert '{"triad_heartbeat": "${host}"}' in text


@pytest.mark.parametrize("folder", sorted(AGENTS))
def test_agents_send_to_the_collector_with_the_token_from_the_environment(folder):
    path = COLLECTORS / folder / "fluent-bit.conf"
    text = path.read_text(encoding="utf-8")
    assert settings(path, "URI") == ["/ingest/raw"]
    assert "Header            X-Ingest-Token ${INGEST_TOKEN}" in text
    assert settings(path, "Retry_Limit") == ["False"]  # keep retrying through a cable outage (L7)


def test_install_scripts_keep_the_token_out_of_files_in_git():
    linux = (COLLECTORS / "linux" / "install_fluent_bit.sh").read_text(encoding="utf-8")
    windows = (COLLECTORS / "windows" / "install_fluent_bit.ps1").read_text(encoding="utf-8")
    assert "read -rsp" in linux and "umask 077" in linux
    assert "-AsSecureString" in windows and "setx" not in windows.lower()
