#!/usr/bin/env python3
"""verify*.sh が出力した timings.tsv を集計し、遅い段階や timeout 接近を報告する（T416）。"""

from __future__ import annotations

import argparse
from pathlib import Path
import sys


def parse_timings(path: Path) -> list[tuple[str, float]]:
    """`stage<TAB>seconds` 形式の TSV を読み、`(stage, sec)` の配列を返す。"""
    rows: list[tuple[str, float]] = []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split("\t")
        if len(parts) != 2:
            continue
        try:
            rows.append((parts[0], float(parts[1])))
        except ValueError:
            continue
    return rows


def format_report(
    rows: list[tuple[str, float]],
    *,
    label: str = "",
    top: int = 5,
    warn_sec: float = 60.0,
) -> tuple[str, list[tuple[str, float]]]:
    """集計レポート文字列と、`warn_sec` 以上かかった段階一覧を返す。"""
    if not rows:
        prefix = f"[{label}] " if label else ""
        return f"{prefix}timings: 記録なし", []

    total = sum(sec for _, sec in rows)
    slowest = sorted(rows, key=lambda item: item[1], reverse=True)[:top]
    slow_str = ", ".join(f"{name}={sec:.2f}s" for name, sec in slowest)
    head = f"timings ({label})" if label else "timings"
    lines = [f"== {head}: {len(rows)} 段階 合計 {total:.2f}s / 上位: {slow_str} =="]
    near = [(name, sec) for name, sec in rows if sec >= warn_sec]
    if near:
        warned = ", ".join(f"{name}={sec:.2f}s" for name, sec in near)
        lines.append(f"警告: {warn_sec:.0f}s 以上（120s 上限に接近）: {warned}")
    return "\n".join(lines), near


def main(argv: list[str] | None = None) -> int:
    """指定された timings.tsv ファイル群を集計して表示する。"""
    ap = argparse.ArgumentParser(description="timings.tsv を集計して遅い段階を表示する")
    ap.add_argument("files", nargs="+", type=Path, help="集計する timings.tsv")
    ap.add_argument("--top", type=int, default=5, help="上位何件を表示するか")
    ap.add_argument("--warn-sec", type=float, default=60.0, help="警告しきい値（秒）")
    ap.add_argument("--strict", action="store_true", help="しきい値超過で exit 1 にする")
    ap.add_argument("--summary-file", type=Path, default=None, help="Markdown サマリ追記先")
    args = ap.parse_args(argv)

    had_warn = False
    md_lines: list[str] = []
    for path in args.files:
        if not path.is_file():
            continue
        rows = parse_timings(path)
        report, near = format_report(
            rows, label=path.parent.name or str(path), top=args.top, warn_sec=args.warn_sec
        )
        print(report)
        if near:
            had_warn = True
        if args.summary_file is not None and rows:
            top_rows = sorted(rows, key=lambda item: item[1], reverse=True)[: args.top]
            md_lines.append(f"### {path.parent.name or path.name} ({sum(s for _, s in rows):.2f}s)")
            md_lines.append("")
            md_lines.append("| 段階 | 所要時間 (s) |")
            md_lines.append("| --- | ---: |")
            for name, sec in top_rows:
                md_lines.append(f"| {name} | {sec:.2f} |")
            md_lines.append("")

    if args.summary_file is not None and md_lines:
        with args.summary_file.open("a", encoding="utf-8") as fp:
            fp.write("\n".join(md_lines))

    return 1 if (args.strict and had_warn) else 0


if __name__ == "__main__":
    sys.exit(main())
