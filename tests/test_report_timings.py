"""`tools/report_timings.py` の集計・警告しきい値・summary 出力テスト（T416）。"""

from __future__ import annotations

from pathlib import Path

import report_timings


def test_report_timings_warns_near_timeout_and_writes_summary(tmp_path: Path, capsys) -> None:
    """`warn-sec` 超過時に警告を出し、`--strict` で非 0・Markdown サマリも書けること。"""
    logdir = tmp_path / "hello-verify-aarch64"
    logdir.mkdir()
    tsv = logdir / "timings.tsv"
    tsv.write_text("Lv1\t0.150\nLv13\t65.250\nLv5\t2.000\n", encoding="utf-8")
    summary = tmp_path / "summary.md"

    rc = report_timings.main([str(tsv), "--top", "2", "--warn-sec", "60", "--summary-file", str(summary)])
    assert rc == 0
    out = capsys.readouterr().out
    assert "合計 67.40s" in out
    assert "Lv13=65.25s" in out
    assert "警告: 60s 以上" in out

    md = summary.read_text(encoding="utf-8")
    assert "Lv13 | 65.25" in md

    assert report_timings.main([str(tsv), "--warn-sec", "60", "--strict"]) == 1
