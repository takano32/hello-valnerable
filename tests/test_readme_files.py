"""主要なファイルが README のどこかで説明されているかを見る。

`exploit_armhf.py` が README に一行も出てこないまま 16 段階ぶん育てていた、という
抜けが実際にあった（入口が説明されていないと読者はたどり着けない）。
"""
import glob
import os
from pathlib import Path

from doc_files import read_all_docs

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

TARGETS = (
    "exploit_*.py",
    "verify*.sh",
    "fmtpayload.py",
    "aarch64qemu.py",
    "x64qemu.py",
    "armhfqemu.py",
    "entropy.py",
    "cet_probe.c",
    "sigframe_dump*.c",
    "tools/*.py",
    "tools/*.sh",
    "Makefile",
)


def _rel_paths():
    """`TARGETS` に一致するリポジトリ相対パスを重複なく昇順で返す。"""
    out = []
    for pat in TARGETS:
        for p in sorted(glob.glob(os.path.join(ROOT, pat))):
            out.append(os.path.relpath(p, ROOT).replace(os.sep, "/"))
    return sorted(set(out))


def test_every_entrypoint_is_documented():
    """各ファイルが単なる文字列片ではなく、コード片やリンクとして説明されていること（T399）。"""
    readme = read_all_docs(Path(ROOT))
    missing = []
    for rel in _rel_paths():
        base = os.path.basename(rel)
        if (
            f"`{base}`" not in readme
            and f"`{rel}`" not in readme
            and f"/{base})" not in readme
            and f"`./{base}`" not in readme
        ):
            missing.append(rel)
    assert not missing, f"README にコード/リンクとして出てこないファイル: {missing}"
