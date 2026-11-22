"""pytest 共通設定（リポジトリ直下と tools/ を sys.path に通す。T202）。"""

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
REPO_TMP = ROOT / ".tmp"
for _p in (str(ROOT), str(ROOT / "tools")):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def pytest_configure(config):
    """大量のワークスペース複製が tmpfs (/tmp) や /var を圧迫しないよう repo/.tmp を使う。"""
    del config
    cur = os.environ.get("TMPDIR", "")
    if not cur or cur in ("/tmp", "/var") or cur.startswith(("/tmp/", "/var/")):
        REPO_TMP.mkdir(parents=True, exist_ok=True)
        os.environ["TMPDIR"] = str(REPO_TMP)
        tempfile.tempdir = str(REPO_TMP)
