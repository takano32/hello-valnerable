"""armhf の台帳まわりの配線検査（aarch64 / x64 と同じ規則が守られているか）。

実行には qemu-arm が要るが、このファイルは **ビルド済みの成果物があるときだけ**
バイナリを見る検査をする（無ければ skip）。
"""
import os
import shutil

import pytest

from levels_armhf import LEVELS, ORDER, normalize
from levels_armhf.registry import LEVELS as RAW

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

EXPECT_KEYS = {"relro", "canary", "nx", "pie"}
MOD_KEYS = {"mod", "binary", "aslr", "expect", "marker", "desc"}
# 「この環境では実演できない」ことを実測で確かめる段階だけが `skip` を持つ（理由必須）
OPTIONAL_KEYS = {"skip", "flaky"}
SCANF_WHITESPACE = tuple(b"\t\n\x0b\x0c\r ")


def test_levels_have_six_keys():
    """armhf 台帳の各エントリが必須キーと既定オプションキーを満たすこと。"""
    for key, e in RAW.items():
        extra = set(e) - MOD_KEYS
        assert extra <= OPTIONAL_KEYS, f"{key}: 余計なキー {extra}"
        assert MOD_KEYS <= set(e), f"{key}: 足りないキー {MOD_KEYS - set(e)}"
        if "skip" in e:
            assert isinstance(e["skip"], str) and len(e["skip"]) > 10, f"{key}: skip の理由が短い"


def test_order_matches_registry():
    """`ORDER` が armhf 台帳の連番 Lv1..LvN と一致すること。"""
    assert ORDER == sorted(LEVELS, key=lambda k: int(k[2:]))
    # 番号は講義番号（lessons.py）に揃えてある＝Lv1〜LvN が連番で揃う（T193）。
    assert ORDER == [f"Lv{i}" for i in range(1, len(RAW) + 1)]


def test_expect_has_core_four():
    """`expect` 辞書に relro / canary / nx / pie の基本 4 キーがあること。"""
    for key, e in LEVELS.items():
        assert isinstance(e["aslr"], bool), key
        assert EXPECT_KEYS <= set(e["expect"]), key


def test_markers_are_unique_and_uppercase():
    """非空のマーカーが大文字スネーク形式で互いに重複しないこと。"""
    markers = [e["marker"] for e in LEVELS.values() if e["marker"]]
    assert len(markers) == len(set(markers))
    assert all(m.isupper() or "_" in m for m in markers)


def test_normalize_accepts_number_and_name():
    """数値・文字列・小文字 `lvN` を正規化できること。"""
    assert normalize(1) == "Lv1"
    assert normalize("1") == "Lv1"
    assert normalize("lv1") == "Lv1"
    assert normalize("Lv1") == "Lv1"


def test_modules_exist():
    """台帳に記載された各段階モジュールが import 可能で `run` を持つこと。"""
    import importlib
    for key, e in LEVELS.items():
        mod = importlib.import_module(f"levels_armhf.{e['mod']}")
        assert callable(getattr(mod, "run", None)), key


def test_shellcode_has_no_scanf_whitespace():
    """scanf("%s") は 0x09-0x0d と 0x20 で入力を切る。コードに混ざると詰む。"""
    from levels_armhf.common import shellcode
    sc = shellcode()
    assert sc, "コードが空"
    bad = [b for b in sc if b in SCANF_WHITESPACE]
    assert not bad, f"空白バイトが混ざっている: {[hex(b) for b in bad]}"


def test_payload_has_no_marker_string():
    """ペイロードに marker 文字列を入れない（scanf の echo で偽陽性になるため）。"""
    from levels_armhf.common import make_payload
    pl = make_payload()
    for e in LEVELS.values():
        assert e["marker"].encode() not in pl, e["marker"]


@pytest.mark.skipif(not shutil.which("checksec"), reason="checksec が無い")
@pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "hello_armhf")),
                    reason="hello_armhf 未ビルド（make armhf）")
def test_elf_facts_agrees_with_checksec():
    """readelf の代替実装が checksec と同じ答えを出すこと（CI では checksec が読めない）。"""
    import json
    import subprocess

    from levels_armhf.common import elf_facts

    cp = subprocess.run(["checksec", "--file=" + os.path.join(ROOT, "hello_armhf"),
                         "--output=json"], capture_output=True, text=True)
    if cp.returncode != 0 or not cp.stdout.strip().startswith("{"):
        pytest.skip("この環境の checksec は ARM32 を読めない")
    want = next(iter(json.loads(cp.stdout).values()))
    got = elf_facts("hello_armhf")
    for key in ("relro", "canary", "nx", "pie"):
        assert got[key] == want[key], (key, got[key], want[key])


@pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "hello_armhf")),
                    reason="hello_armhf 未ビルド（make armhf）")
def test_gadget_address_matches_registry():
    """ビルド済み `hello_armhf` 内の跳躍ガジェット実アドレスが台帳定数と一致すること。"""
    from levels_armhf.common import GADGET_JUMP_SP, gadget_address
    assert gadget_address() == GADGET_JUMP_SP


def test_cli_exposes_main_and_options(monkeypatch, capsys):
    """armhf CLI の `--list`・未知段階の exit 2・`--all` の実行順を検証する（T66）。"""
    import subprocess
    import sys
    from pathlib import Path

    import exploit_armhf as cli

    root = Path(ROOT)
    r_list = subprocess.run(
        [sys.executable, str(root / "exploit_armhf.py"), "--list"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_list.returncode == 0
    for lv in ORDER:
        assert lv in r_list.stdout

    r_bad = subprocess.run(
        [sys.executable, str(root / "exploit_armhf.py"), "--level", "Lv999"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_bad.returncode == 2

    r_conflict = subprocess.run(
        [sys.executable, str(root / "exploit_armhf.py"), "--level", "1", "--list"],
        cwd=root, capture_output=True, text=True, timeout=30,
    )
    assert r_conflict.returncode == 2

    seen = []
    monkeypatch.setattr(cli, "preflight", lambda *_a, **_kw: True)
    monkeypatch.setattr(cli, "run_level", lambda lv: seen.append(lv) or True)
    monkeypatch.setattr(sys, "argv", ["exploit_armhf.py", "--all"])
    assert cli.main() == 0
    assert seen == ORDER
    capsys.readouterr()


def test_modules_use_binary_helper_not_relative_dot_slash():
    """T145: 段階モジュールが CWD 依存の `./hello_*` を直書きしないこと。"""
    import re
    from pathlib import Path

    root = Path(ROOT) / "levels_armhf"
    bad = [
        p.name for p in sorted(root.glob("*.py"))
        if re.search(r"""["']\./hello_""", p.read_text(encoding="utf-8"))
    ]
    assert bad == [], f"相対 `./...` パスが残っている: {bad}"
