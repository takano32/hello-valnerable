"""verify スクリプト用メタテストの共通ヘルパ（コピー・スタブ生成・実行）。"""

from __future__ import annotations

import json
import os
import platform
import shutil
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]

# verify は 1 段階あたり最大 120 秒で timeout する。スタブはすぐ返るので待ちは短い。
TIMEOUT = 300

# 段階に渡される `--level` は入口ごとに書式が違う（aarch64 は `--level 5`、x64/armhf は
# `--level=Lv5`）。スタブはどちらでも受ける。
PARSE_LEVEL = """
def level():
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--level" and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--level="):
            return a.split("=", 1)[1]
    return "1"
"""

FAIL_STUB = "import sys\nsys.exit(1)\n"
SILENT_STUB = "import sys\nsys.exit(0)\n"


def verify_env() -> dict[str, str]:
    """verify.sh のビルド環境。x86_64 ホストではクロスコンパイラを指定する。"""
    env = dict(os.environ)
    if platform.machine() != "aarch64" and shutil.which("aarch64-linux-gnu-gcc"):
        env.setdefault("AARCH64_CC", "aarch64-linux-gnu-gcc")
    return env


def copy_repo(dst: Path) -> Path:
    """追跡ファイルだけを dst に写す（ビルド生成物と .git を持ち込まない）。"""
    cp = subprocess.run(["git", "ls-files", "-z"], cwd=REPO, capture_output=True)
    if cp.returncode == 0:
        names = [n for n in cp.stdout.decode().split("\0") if n]
    else:
        skip_dirs = {
            ".git", ".pytest_cache", ".ruff_cache", ".tmp", ".verify-all",
            ".x64build", "x64", "__pycache__",
        }
        names = [
            str(p.relative_to(REPO))
            for p in REPO.rglob("*")
            if p.is_file() and not (skip_dirs & set(p.relative_to(REPO).parts))
        ]
    for name in names:
        src = REPO / name
        if not src.exists():
            continue
        target = dst / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
    return dst


def run_verify(
    script: str, cwd: Path, *args: str, extra_env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """テスト用の孤立 `LOGDIR` を使って `verify*.sh` を実行する。"""
    env = verify_env()
    env["LOGDIR"] = str(cwd / "_logs")
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [str(cwd / script), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        env=env,
    )


def stub_script(path: Path, body: str) -> None:
    """実行可能なスタブ Python スクリプトを配置する。"""
    path.write_text(body, encoding="utf-8")
    path.chmod(0o755)


def markers_of(copy_dir: Path, package: str) -> dict[str, str]:
    """コピー側の台帳から「段階 -> marker」を引く。"""
    code = (
        f"import json; from {package} import LEVELS;"
        "print(json.dumps({k: (v['marker'] or '') for k, v in LEVELS.items()}))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], cwd=copy_dir, capture_output=True, text=True, check=True
    ).stdout
    return json.loads(out)


def write_aarch64_marker_stub(work: Path) -> None:
    """全段階の正規マーカーを返す `exploit_aarch64.py` スタブを配置する。"""
    markers = markers_of(work, "levels_aarch64")
    (work / "_markers.json").write_text(json.dumps(markers), encoding="utf-8")
    stub_script(
        work / "exploit_aarch64.py",
        "import json, sys\n" + PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
key = lv if str(lv).startswith("Lv") else f"Lv{lv}"
print(m.get(key, ""))
""",
    )
