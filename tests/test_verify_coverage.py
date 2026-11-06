"""verify スクリプトの段階リストが、台帳（registry）と一致しているか。

段階を台帳に足して verify 側を忘れると、その段階は一度も実行されないまま `PASS=20` のような
数字だけが出る（合計の期待値も検査していなかった）。台帳とシェルの実行リストを機械で突き合わせる。
"""
import pathlib
import re
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from levels_aarch64 import LEVELS as AARCH64  # noqa: E402
from levels_armhf import LEVELS as ARMHF  # noqa: E402
from levels_x64 import LEVELS as X64  # noqa: E402


def _read(name):
    return (ROOT / name).read_text(encoding="utf-8")


def _aarch64_names():
    # for lv in $(seq 1 22)
    m = re.search(r"for lv in \$\(seq 1 (\d+)\)", _read("verify.sh"))
    assert m, "verify.sh の段階ループが見つからない"
    return {f"Lv{i}" for i in range(1, int(m.group(1)) + 1)}


def _x64_names():
    names = set(re.findall(r'run "(Lv\d+)"', _read("verify_x64.sh")))
    names.add("Lv1")          # Lv1 は特別扱い（execstack の SKIP 判定）
    return names


def _armhf_names():
    # LEVELS="1 2 3 ..."
    m = re.search(r'^LEVELS="([^"]+)"', _read("verify_armhf.sh"), re.M)
    assert m, "verify_armhf.sh の LEVELS が見つからない"
    return {f"Lv{x}" for x in m.group(1).split()}


@pytest.mark.parametrize(
    "names,registry,name",
    [(_aarch64_names, AARCH64, "verify.sh"), (_x64_names, X64, "verify_x64.sh"),
     (_armhf_names, ARMHF, "verify_armhf.sh")],
    ids=["aarch64", "x64", "armhf"],
)
def test_verify_runs_every_stage_in_the_registry(names, registry, name):
    ran = names()
    missing = sorted(set(registry) - ran, key=lambda k: int(k[2:]))
    extra = sorted(ran - set(registry), key=lambda k: int(k[2:]))
    assert not missing, f"{name} が実行していない段階: {missing}（台帳にはある）"
    assert not extra, f"{name} が台帳に無い段階を実行しようとしている: {extra}"


# --- 10 回集計（確率段階）のリストも台帳と突き合わせる -------------------------
# ここが台帳とずれると、新しい flaky 段階が 10 回検査から漏れても気づけない
# （`test_verify_runs_every_stage_in_the_registry` は主ループしか見ていない）。


def _aarch64_repeat():
    m = re.search(r"for lv in ([\d ]+); do\s*\n\s*case \" \$SKIP_LEVELS \"", _read("verify.sh"))
    assert m, "verify.sh の10回集計ループが見つからない"
    return {f"Lv{x}" for x in m.group(1).split()}


def _x64_repeat():
    return set(re.findall(r'run10 "(Lv\d+)"', _read("verify_x64.sh")))


def _armhf_repeat():
    m = re.search(r"^    for lv in ([\d ]+); do", _read("verify_armhf.sh"), re.M)
    assert m, "verify_armhf.sh の10回集計ループが見つからない"
    names = {f"Lv{x}" for x in m.group(1).split()}
    names |= {"Lv8"}          # Lv8 は 3 回だけ別ループ
    return names


@pytest.mark.parametrize(
    "names,registry,name",
    [(_aarch64_repeat, AARCH64, "verify.sh"), (_x64_repeat, X64, "verify_x64.sh"),
     (_armhf_repeat, ARMHF, "verify_armhf.sh")],
    ids=["aarch64", "x64", "armhf"],
)
def test_repeat_loop_stages_exist_in_the_registry(names, registry, name):
    repeat = names()
    unknown = sorted(repeat - set(registry), key=lambda k: int(k[2:]))
    assert not unknown, f"{name} の10回集計が台帳に無い段階を回している: {unknown}"


@pytest.mark.parametrize("name", ["verify.sh", "verify_x64.sh", "verify_armhf.sh"])
def test_repeat_loop_refuses_empty_marker(name):
    """marker が空だと `grep -qF -- ""` が常に真になり、rc だけで 10/10 になる。"""
    src = _read(name)
    assert "台帳から marker を取れない" in src, f"{name} に marker 空のガードが無い"
