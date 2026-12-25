"""The GRC API starts from the folder layout of its image (services/grc/Dockerfile), not only from the repository."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

pytest.importorskip("fastapi")

pytestmark = pytest.mark.unit
ROOT = Path(__file__).resolve().parents[3]
# repository folder -> folder under /app, as the Dockerfile's COPY lines place it
LAYOUT = {"services/grc/grc": "grc", "libs/triad_common": "triad_common",
          "contracts/schemas": "contracts/schemas", "data/horusmart": "data/horusmart"}


def test_the_app_is_created_from_the_image_layout(tmp_path):
    app_dir = tmp_path / "app"
    for source, target in LAYOUT.items():
        shutil.copytree(ROOT / source, app_dir / target, ignore=shutil.ignore_patterns("__pycache__"))
    code = "import grc.api.app as a; a.create_app(); print(a.__file__)"
    env = os.environ | {"PYTHONPATH": str(app_dir)}
    run = subprocess.run([sys.executable, "-c", code], cwd=app_dir, env=env, capture_output=True, text=True,  # noqa: S603
                         timeout=120, check=False)
    assert run.returncode == 0, run.stderr[-2000:]
    assert Path(run.stdout.strip()).is_relative_to(app_dir)  # the copy was imported, not the repository
