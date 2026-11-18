"""`levels_aarch64/` の配線が壊れていないかだけを見る（中身は verify.sh の仕事）。

両アーキで同じ形（キーは表示名・1段階1モジュール・`run()`）を保つための門番。
"""
import pytest

from levels_aarch64 import LEVELS, load, marker, normalize, run_level

KEYS = {"mod", "binary", "aslr", "expect", "marker", "desc"}
ORDER = sorted(LEVELS, key=lambda k: int(k[2:]))


def test_all_levels_registered():
    """`LEVELS` が連番 `Lv1..LvN` を隙間なく持つこと。"""
    assert ORDER == [f"Lv{i}" for i in range(1, len(LEVELS) + 1)]


def test_each_entry_is_complete():
    """aarch64 台帳の各エントリが必須キーと規約値を満たすこと。"""
    for key, e in LEVELS.items():
        # `flaky`（確率要素のある段階の回数）は任意。台帳が正で、verify が読む（T55）
        assert set(e) - {"flaky"} == KEYS, key
        if "flaky" in e:
            assert e["flaky"] in (3, 10), key
        assert e["mod"].startswith("lv"), key
        assert e["binary"].startswith("hello_aarch64"), key
        assert isinstance(e["aslr"], bool), key
        # 4 鍵は必須。それ以外（Lv22 の fortify_source など）も許す
        assert {"relro", "canary", "nx", "pie"} <= set(e["expect"]), key
        assert e["desc"], key


def test_markers_are_documented():
    """全段階に marker があり、verify はこれを出力で確認して PASS/FAIL を決める。

    以前は Lv4/Lv8/Lv9/Lv13（攻撃が通らないことが成功の段階）だけ marker が None で、
    判定が終了コード任せだった。verify.sh をマーカー判定にしたので全部埋めてある。
    """
    missing = [k for k, e in LEVELS.items() if not (e.get("marker") or "").strip()]
    assert missing == [], f"marker が無い段階: {missing}"
    for key, e in LEVELS.items():
        assert isinstance(e["marker"], str), key


@pytest.mark.parametrize("key", ORDER)
def test_module_exists_and_exposes_run(key):
    """台帳の `mod` をロードでき、呼び出し可能な `run` を持つこと。"""
    mod = load(key)
    assert mod.__name__ == f"levels_aarch64.{LEVELS[key]['mod']}"
    assert callable(getattr(mod, "run", None))


def test_normalize_accepts_int_and_str():
    """整数・数字文字列・`LvN` 表記を同一の段階キーへ正規化すること。"""
    assert normalize(12) == normalize("12") == normalize("Lv12") == "Lv12"


def test_marker_matches_registry():
    """`marker(key)` が台帳各エントリの `marker` と一致すること。"""
    for key in LEVELS:
        assert marker(key) == LEVELS[key]["marker"]


def test_unknown_level_is_rejected():
    """存在しない段階キーを渡すと `KeyError` になること。"""
    with pytest.raises(KeyError):
        load("Lv99")


def test_cli_exposes_main_and_options(monkeypatch, capsys):
    """CLI の `--list`・未知段階の exit 2・`--all` の実行順まで検証する（T66）。"""
    import subprocess
    import sys
    from pathlib import Path

    import exploit_aarch64 as cli

    root = Path(__file__).resolve().parent.parent
    r_list = subprocess.run(
        [sys.executable, str(root / "exploit_aarch64.py"), "--list"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_list.returncode == 0
    for lv in ORDER:
        assert lv in r_list.stdout

    r_bad = subprocess.run(
        [sys.executable, str(root / "exploit_aarch64.py"), "--level", "Lv999"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_bad.returncode == 2

    r_conflict = subprocess.run(
        [sys.executable, str(root / "exploit_aarch64.py"), "--all", "--level", "1"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_conflict.returncode == 2

    seen = []
    monkeypatch.setattr(cli, "preflight", lambda *_a, **_kw: True)
    monkeypatch.setattr(cli, "run_level", lambda lv: seen.append(lv) or True)
    monkeypatch.setattr(sys, "argv", ["exploit_aarch64.py", "--all"])
    assert cli.main() == 0
    assert seen == ORDER
    capsys.readouterr()
    assert callable(run_level)


def test_modules_use_binary_helper_not_relative_dot_slash():
    """T145: 段階モジュールが CWD 依存の `./hello_*` を直書きしないこと。"""
    import re
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent / "levels_aarch64"
    bad = [
        p.name for p in sorted(root.glob("*.py"))
        if re.search(r"""["']\./hello_""", p.read_text(encoding="utf-8"))
    ]
    assert bad == [], f"相対 `./...` パスが残っている: {bad}"
