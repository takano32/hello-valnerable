# -*- coding: utf-8 -*-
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
    cp = subprocess.run(["checksec", "--file=" + binary(name), "--output=json"],
                        capture_output=True, text=True)
    if cp.returncode != 0 or not cp.stdout.strip().startswith("{"):
        return None                      # この版は ARM32 を読めない
    return list(json.loads(cp.stdout).values())[0]


@pytest.mark.parametrize("name", BINS)
def test_elf_facts_matches_checksec(name):
    if not shutil.which("checksec"):
        pytest.skip("checksec が無い")
    if not os.path.exists(binary(name)):
        pytest.skip(f"{name} が未ビルド（make armhf）")
    ref = _checksec(name)
    if ref is None:
        pytest.skip("この checksec は ARM32 を読めない（CI と同じ状況）")
    got = elf_facts(name)
    diff = {k: (ref.get(v), got.get(k)) for k, v in KEYMAP.items() if str(ref.get(v)) != str(got.get(k))}
    assert not diff, f"{name}: elf_facts と checksec が食い違う {diff}"
