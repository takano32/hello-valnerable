"""armhf の `elf_facts()`（readelf で自前判定）が `checksec` と同じ答えを出すか。

`elf_facts()` は「CI の checksec が ARM32 を読めない」ための代替実装なので、
**読める環境では本家と一致していること**を確かめておかないと、代替側だけが
静かに間違っていても気づけない。手元の checksec 2.6.0 は ARM32 を読める。

CI では `make test` がビルドより前に走るので、この5件は「未ビルド」で skip される
（CI の checksec は ARM32 を読めないので、いずれにせよ比較できない）。
**手元で `make armhf` したあとに `make test` を回すと、本家との一致が確かめられる。**
"""
import json
import os
import shutil
import subprocess

import pytest

from levels_armhf.common import binary, elf_facts

KEYMAP = {"relro": "relro", "canary": "canary", "nx": "nx", "pie": "pie"}
BINS = ["hello_armhf", "hello_armhf_nx", "hello_armhf_fmt_lazy",
        "hello_armhf_fmt_full", "hello_armhf_static"]


def _checksec(name):
    """`checksec --output=json` の結果を辞書で返す。未対応・エラー時は None。"""
    cp = subprocess.run(["checksec", "--file=" + binary(name), "--output=json"],
                        capture_output=True, text=True)
    if cp.returncode != 0 or not cp.stdout.strip().startswith("{"):
        return None                      # この版は ARM32 を読めない
    return next(iter(json.loads(cp.stdout).values()))


@pytest.mark.skipif(not shutil.which("checksec"), reason="checksec が無い")
@pytest.mark.parametrize("name", BINS)
def test_elf_facts_matches_checksec(name):
    """`elf_facts` の推定値が `checksec` 出力の主要 4 項目と一致すること。"""
    if not os.path.exists(binary(name)):
        pytest.skip(f"{name} が未ビルド（make armhf）")
    ref = _checksec(name)
    if ref is None:
        pytest.skip("この checksec は ARM32 を読めない（CI と同じ状況）")
    got = elf_facts(name)
    diff = {k: (ref.get(v), got.get(k)) for k, v in KEYMAP.items() if str(ref.get(v)) != str(got.get(k))}
    assert not diff, f"{name}: elf_facts と checksec が食い違う {diff}"


def test_elf_facts_static_ignores_libc_chk_helpers(monkeypatch):
    """静的リンク版に含まれる libc.a 由来の __memcpy_chk 等を FORTIFY=yes と誤認しない（T411）。"""
    import levels_armhf.common as armhf_common

    def fake_run(cmd, *args, **kwargs):
        """`readelf -hW / -sW` 相当の固定出力を返すスタブ。"""
        class Res:
            """subprocess.CompletedProcess 相当の最小ダミー結果。"""

            returncode = 0
            stdout = ""

        r = Res()
        if "-hW" in cmd:
            r.stdout = "ELF Header:\n  Type:                              EXEC (Executable file)\n"
        elif "-sW" in cmd:
            r.stdout = (
                "   420: 00000000     0 FILE    LOCAL  DEFAULT  ABS memcpy_chk.o\n"
                "  2357: 00012340    20 FUNC    GLOBAL DEFAULT    3 __stack_chk_fail\n"
                "  2755: 00014000    24 FUNC    GLOBAL HIDDEN     3 __memcpy_chk\n"
                "  3170: 00014020    24 FUNC    GLOBAL HIDDEN     3 __memset_chk\n"
            )
        elif "-lW" in cmd:
            r.stdout = "  GNU_STACK      0x000000 0x00000000 0x00000000 0x00000 0x00000 RW  0x10\n  GNU_RELRO\n"
        elif "-dW" in cmd:
            r.stdout = "There is no dynamic section in this file.\n"
        return r

    monkeypatch.setattr(armhf_common.subprocess, "run", fake_run)
    got = elf_facts("hello_armhf_static")
    assert got["fortify_source"] == "no"
    assert got["canary"] == "yes"
    assert got["relro"] == "partial"
