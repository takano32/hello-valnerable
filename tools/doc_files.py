"""分割後のドキュメント群（README.md + docs/*.md）の共通探索・読み込みヘルパ。"""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DOC_REL_PATHS = (
    "README.md",
    "docs/x64.md",
    "docs/aarch64.md",
    "docs/cross_qemu.md",
    "docs/appendix.md",
)


def doc_paths(root: Path = ROOT) -> list[Path]:
    """存在するドキュメント（README.md と docs/*.md）を決まった順で返す。"""
    known = [root / rel for rel in DOC_REL_PATHS if (root / rel).is_file()]
    known_set = {p.resolve() for p in known}
    docs_dir = root / "docs"
    if docs_dir.is_dir():
        for extra in sorted(docs_dir.glob("*.md")):
            if extra.resolve() not in known_set:
                known.append(extra)
    return known


def read_all_docs(root: Path = ROOT) -> str:
    """README.md と docs/*.md を連結して返す（横断検査用）。"""
    return "\n\n".join(p.read_text(encoding="utf-8") for p in doc_paths(root))
