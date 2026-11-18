"""armhf の台帳まわりの配線検査（aarch64 / x64 と同じ規則が守られているか）。

実行には qemu-arm が要るが、このファイルは **ビルド済みの成果物があるときだけ**
バイナリを見る検査をする（無ければ skip）。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from levels_armhf import LEVELS, ORDER, normalize  # noqa: E402
from levels_armhf.registry import LEVELS as RAW  # noqa: E402

EXPECT_KEYS = {"relro", "canary", "nx", "pie"}
MOD_KEYS = {"mod", "binary", "aslr", "expect", "marker", "desc"}
# 「この環境では実演できない」ことを実測で確かめる段階だけが `skip` を持つ（理由必須）
OPTIONAL_KEYS = {"skip", "flaky"}


def test_levels_have_six_keys():
    for key, e in RAW.items():
        extra = set(e) - MOD_KEYS
        assert extra <= OPTIONAL_KEYS, f"{key}: 余計なキー {extra}"
        assert MOD_KEYS <= set(e), f"{key}: 足りないキー {MOD_KEYS - set(e)}"
        if "skip" in e:
            assert isinstance(e["skip"], str) and len(e["skip"]) > 10, f"{key}: skip の理由が短い"


def test_order_matches_registry():
    assert ORDER == sorted(LEVELS, key=lambda k: int(k[2:]))
    # 番号は講義番号（lessons.py）に揃えてある＝Lv1〜Lv23 が全部ある
    assert ORDER == ["Lv1", "Lv2", "Lv3", "Lv4", "Lv5", "Lv6", "Lv7", "Lv8", "Lv9", "Lv10", "Lv11",
                     "Lv12", "Lv13", "Lv14", "Lv15", "Lv16", "Lv17", "Lv18", "Lv19", "Lv20", "Lv21",
                     "Lv22", "Lv23"]


def test_expect_has_core_four():
    for key, e in LEVELS.items():
        assert isinstance(e["aslr"], bool), key
        assert EXPECT_KEYS <= set(e["expect"]), key


def test_markers_are_unique_and_uppercase():
    markers = [e["marker"] for e in LEVELS.values() if e["marker"]]
    assert len(markers) == len(set(markers))
    assert all(m.isupper() or "_" in m for m in markers)


def test_normalize_accepts_number_and_name():
    assert normalize(1) == "Lv1"
    assert normalize("1") == "Lv1"
    assert normalize("lv1") == "Lv1"
    assert normalize("Lv1") == "Lv1"


def test_modules_exist():
    import importlib
    for key, e in LEVELS.items():
        mod = importlib.import_module(f"levels_armhf.{e['mod']}")
        assert callable(getattr(mod, "run", None)), key


def test_shellcode_has_no_scanf_whitespace():
    """scanf("%s") は 0x09-0x0d と 0x20 で入力を切る。コードに混ざると詰む。"""
    from levels_armhf.common import shellcode
    sc = shellcode()
    assert sc, "コードが空"
    bad = [b for b in sc if b in (9, 10, 11, 12, 13, 32)]
    assert not bad, f"空白バイトが混ざっている: {[hex(b) for b in bad]}"


def test_payload_has_no_marker_string():
    """ペイロードに marker 文字列を入れない（scanf の echo で偽陽性になるため）。"""
    from levels_armhf.common import make_payload
    pl = make_payload()
    for e in LEVELS.values():
        assert e["marker"].encode() not in pl, e["marker"]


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
    want = list(json.loads(cp.stdout).values())[0]
    got = elf_facts("hello_armhf")
    for key in ("relro", "canary", "nx", "pie"):
        assert got[key] == want[key], (key, got[key], want[key])


@pytest.mark.skipif(not os.path.exists(os.path.join(ROOT, "hello_armhf")),
                    reason="hello_armhf 未ビルド（make armhf）")
def test_gadget_address_matches_registry():
    from levels_armhf.common import GADGET_JUMP_SP, gadget_address
    assert gadget_address() == GADGET_JUMP_SP
