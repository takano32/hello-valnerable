"""`levels_x64/` の配線が壊れていないかだけを見る（中身は verify_x64.sh の仕事）。

aarch64 側（`tests/test_levels_wiring.py`）と同じ形を保つための門番。
"""
import pytest

from levels_x64 import LEVELS, ORDER, load, marker, normalize, run_level

KEYS = {"mod", "binary", "aslr", "expect", "marker", "desc"}


EXPECTED_ORDER = [
    "Lv1", "Lv2", "Lv3", "Lv4", "Lv5", "Lv6", "Lv7", "Lv8", "Lv9",
    "Lv11", "Lv12", "Lv13", "Lv14", "Lv15", "Lv16", "Lv17", "Lv18", "Lv19",
    "Lv20", "Lv21", "Lv22", "Lv23",
]


def test_order_covers_every_level():
    """`ORDER` が `LEVELS` の全段階を期待順で網羅していること。"""
    # sorted(ORDER) == sorted(LEVELS) だけでは任意順列を通してしまうため明示リストで固定（T400）。
    assert ORDER == EXPECTED_ORDER
    assert set(ORDER) == set(LEVELS)


def test_each_entry_is_complete():
    """全エントリが必須キー・緩和策期待値・型制約を満たすこと。"""
    for key, e in LEVELS.items():
        # 台帳の必須キー + 任意の skip（この環境では実演できない段階だけが持つ）
        # `flaky`（確率要素のある段階の回数）は任意。台帳が正で、verify が読む（T55）
        assert set(e) - {"skip", "flaky"} == KEYS, key
        if "flaky" in e:
            assert e["flaky"] in (3, 10), key
        if "skip" in e:
            assert isinstance(e["skip"], str) and len(e["skip"]) > 10, key
        assert e["binary"], key
        assert e["desc"], key
        assert e["marker"], key
        # aarch64 側と同じく、起動前の checksec 照合に使う前提が埋まっていること
        assert isinstance(e["aslr"], bool), key
        # 4 鍵は必須。それ以外（Lv22 の fortify_source など）も許す
        assert {"relro", "canary", "nx", "pie"} <= set(e["expect"]), key


def test_marker_is_unique():
    """同一アーキ内で全段階の判定マーカーが一意であること。"""
    marks = [e["marker"] for e in LEVELS.values()]
    # 同じマーカーを2段階で使うと、片方の出力で他方の判定が通ってしまう
    assert len(marks) == len(set(marks))


def test_module_naming_rule():
    """`lvNN_<slug>`（番号を持たない段階は `srop_<slug>`）。"""
    for key, e in LEVELS.items():
        assert e["mod"] == e["mod"].lower(), key
        assert e["mod"].startswith(("lv", "srop")), key


@pytest.mark.parametrize("key", ORDER)
def test_module_exists_and_exposes_run(key):
    """台帳の `mod` をロードでき、呼び出し可能な `run` を持つこと。"""
    mod = load(key)
    assert mod.__name__ == f"levels_x64.{LEVELS[key]['mod']}"
    assert callable(getattr(mod, "run", None))


def test_normalize_accepts_int_and_str():
    """整数・数字文字列・`LvN` 表記を同一の段階キーへ正規化すること。"""
    assert normalize(15) == normalize("15") == normalize("Lv15") == "Lv15"


def test_marker_matches_registry():
    """`marker(key)` が台帳各エントリの `marker` と一致すること。"""
    for key in LEVELS:
        assert marker(key) == LEVELS[key]["marker"]


def test_unknown_level_is_rejected():
    """存在しない段階キーを渡すと `KeyError` になること。"""
    with pytest.raises(KeyError):
        load("Lv999")


def test_spawn_respects_registry_aslr_setting():
    """`x64qemu.spawn()` の既定は `no_aslr=True`。registry で `aslr: True` な段階が
    `no_aslr=False` を付け忘れると ASLR が切れたまま検証が通ってしまう（T67 / T29）。"""
    import ast
    from pathlib import Path

    root = Path(__file__).resolve().parent.parent / "levels_x64"
    bad = []
    for key, e in LEVELS.items():
        path = root / f"{e['mod']}.py"
        src = path.read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "spawn":
                kw = {a.arg: ast.get_source_segment(src, a.value) for a in node.keywords}
                if e["aslr"] and kw.get("no_aslr") != "False":
                    bad.append(f"{key} ({path.name}:{node.lineno}) aslr=True なのに spawn(..., {kw})")
                elif not e["aslr"] and kw.get("no_aslr") == "False":
                    bad.append(f"{key} ({path.name}:{node.lineno}) aslr=False なのに no_aslr=False")
    assert not bad, "x64 registry の aslr 指定と spawn() の引数が食い違っている: " + " / ".join(bad)


def test_cli_exposes_main_and_options(monkeypatch, capsys):
    """CLI の `--list`・未知段階の exit 2・`--all` の実行順まで検証する（T66）。"""
    import subprocess
    import sys
    from pathlib import Path

    import exploit_x64 as cli

    root = Path(__file__).resolve().parent.parent
    r_list = subprocess.run(
        [sys.executable, str(root / "exploit_x64.py"), "--list"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_list.returncode == 0
    for lv in ORDER:
        assert lv in r_list.stdout

    r_bad = subprocess.run(
        [sys.executable, str(root / "exploit_x64.py"), "--level", "Lv999"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_bad.returncode == 2

    r_conflict = subprocess.run(
        [sys.executable, str(root / "exploit_x64.py"), "--all", "--list"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_conflict.returncode == 2

    seen = []
    monkeypatch.setattr(cli, "preflight", lambda *_a, **_kw: True)
    monkeypatch.setattr(cli, "run_level", lambda lv: seen.append(lv) or True)
    monkeypatch.setattr(sys, "argv", ["exploit_x64.py", "--all"])
    assert cli.main() == 0
    assert seen == ORDER
    capsys.readouterr()
    assert callable(run_level)
