"""verify スクリプトの段階リストが、台帳（registry）と一致しているか。

段階を台帳に足して verify 側を忘れると、その段階は一度も実行されないまま `PASS=20` のような
数字だけが出る（合計の期待値も検査していなかった）。台帳とシェルの実行リストを機械で突き合わせる。
"""
import importlib
import pathlib
import re

import pytest

from levels_aarch64 import LEVELS as AARCH64
from levels_armhf import LEVELS as ARMHF
from levels_x64 import LEVELS as X64

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _read(name):
    """リポジトリ直下のファイルを UTF-8 テキストとして読む。"""
    return (ROOT / name).read_text(encoding="utf-8")


def _aarch64_names():
    """`verify.sh` のループ範囲から aarch64 段階キー集合を抽出する。"""
    # for lv in $(seq 1 22)
    m = re.search(r"for lv in \$\(seq 1 (\d+)\)", _read("verify.sh"))
    assert m, "verify.sh の段階ループが見つからない"
    return {f"Lv{i}" for i in range(1, int(m.group(1)) + 1)}


def _x64_names():
    """`verify_x64.sh` が実行する x64 段階キー集合を抽出する。"""
    names = set(re.findall(r'run "(Lv\d+)"', _read("verify_x64.sh")))
    names.add("Lv1")          # Lv1 は特別扱い（execstack の SKIP 判定）
    return names


def _armhf_names():
    """`verify_armhf.sh` の `LEVELS` 変数から armhf 段階キー集合を抽出する。"""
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
    """各アーキの verify スクリプトが台帳の全段階を漏れなく実行すること。"""
    ran = names()
    missing = sorted(set(registry) - ran, key=lambda k: int(k[2:]))
    extra = sorted(ran - set(registry), key=lambda k: int(k[2:]))
    assert not missing, f"{name} が実行していない段階: {missing}（台帳にはある）"
    assert not extra, f"{name} が台帳に無い段階を実行しようとしている: {extra}"


# --- 10 回集計（確率段階）のリストも台帳と突き合わせる -------------------------
# verify スクリプトは台帳の `flaky` を読む（T55。直書きだと4重管理になる）。ここでは
# 「スクリプトが flaky を読む形になっていること」と「flaky の集合が README の記載と
# 一致すること」を見る（正規表現でリストを吸い出す旧方式は、スクリプト側の書き換えで
# 静かに壊れたのでやめた）。


def _registry_flaky(registry: dict, want: int | None = None) -> set:
    """台帳で `flaky` 回数が設定されている段階キー集合を返す。"""
    return {k for k, v in registry.items()
            if v.get("flaky") is not None and (want is None or v["flaky"] == want)}


@pytest.mark.parametrize("script,pkg", [("verify.sh", "levels_aarch64"),
                                        ("verify_x64.sh", "levels_x64"),
                                        ("verify_armhf.sh", "levels_armhf")])
def test_verify_reads_flaky_from_the_registry(script, pkg):
    """verify スクリプトが `flaky` を台帳から集めていること（直書きの残骸がないこと）。"""
    src = _read(script)
    assert "get(\"flaky\")" in src or "get('flaky')" in src, \
        f"{script} が台帳の flaky を読んでいない（直書きに戻っていないか）"
    # 直書きの「確率段階の番号リスト」が戻ってきていないかも見る
    literal = re.findall(r"^\s*for lv in ([\d ]+); do", src, re.M)
    assert not literal, f"{script} に番号直書きのループが戻っている: {literal}"


@pytest.mark.parametrize("pkg", ["levels_aarch64", "levels_x64", "levels_armhf"])
def test_registry_flaky_values_are_sane(pkg):
    """flaky は 3 か 10（回数）。他の値が入ったらここで気づく。"""
    mod = importlib.import_module(pkg)
    bad = [(k, v["flaky"]) for k, v in mod.LEVELS.items()
           if v.get("flaky") is not None and v["flaky"] not in (3, 10)]
    assert not bad, f"flaky の値が想定外: {bad}"


def test_armhf_repeat_counts_match_the_registry():
    """armhf の10回集計（flaky==10）と3回（flaky==3）が台帳と一致すること。"""
    names = _armhf_names()
    reg = importlib.import_module("levels_armhf")
    assert _registry_flaky(reg.LEVELS, 10) <= names, "flaky==10 の段階が主ループに無い"
    assert _registry_flaky(reg.LEVELS, 3) <= names, "flaky==3 の段階が主ループに無い"


def test_x64_repeat_order_follows_the_ledger_order():
    """x64 の run10 は台帳の ORDER 順に回る（以前は手書きの順で、ORDER と食い違った）。"""
    src = _read("verify_x64.sh")
    assert 'ORDER if LEVELS[k].get("flaky")' in src, "台帳から取っていない"
    assert "for _name in $_flaky" in src, "集めた一覧を回していない"
    assert "_flaky=" in src and "台帳から flaky の段階を取れない" in src, "空のときのガードが無い"


# --- 期待する PASS 数を誰かが見る（T53。以前は合計の期待値を検査していなかった） ----
def _readme_status():
    """README の「いまの状態」から PASS / SKIP を拾う（行ベース。書式が変わっても壊れにくい）。"""
    out = {}
    for line in (ROOT / "README.md").read_text(encoding="utf-8").splitlines():
        if "armhf" in line and "PASS=" in line and "SKIP=" in line:
            m = re.search(r"PASS=(\d+)\s*/\s*SKIP=(\d+)", line)
            if m:
                out["armhf"] = (int(m.group(1)), int(m.group(2)))
        if "AArch64" in line and "ALL PASS" in line:
            m = re.search(r"skip=(\d+)", line)
            out["aarch64"] = (0, int(m.group(1)) if m else 0)
        if "x86_64" in line and "PASS=" in line and "SKIP=" in line:
            m = re.search(r"PASS=(\d+)\s+FAIL=(\d+)\s+SKIP=(\d+)", line)
            if m:
                out["x64"] = (int(m.group(1)), int(m.group(3)))
    return out


def test_readme_status_has_expected_pass_and_skip_counts():
    """README の状態行から PASS/SKIP を拾えていること（拾えなければこの検査は空回りする）。"""
    st = _readme_status()
    assert "armhf" in st, f"README の armhf の状態行を読めない: {st}"
    assert "x64" in st, f"README の x64 の状態行を読めない: {st}"
    assert st["armhf"][0] + st["armhf"][1] == len(ARMHF), st
    assert st["x64"][0] + st["x64"][1] == len(X64), st


def test_armhf_pass_count_matches_registry_minus_declared_skips():
    """armhf: 段階数 − 宣言 SKIP = README の PASS 数。"""
    src = _read("verify_armhf.sh")
    m = re.search(r'EXPECTED_SKIPS=\$\{EXPECTED_SKIPS:-"([^"]+)"\}', src)
    assert m, "EXPECTED_SKIPS が見つからない"
    declared = len(m.group(1).split())
    st = _readme_status().get("armhf")
    assert st, "README の armhf の PASS/SKIP を読めない"
    pass_n, skip_n = st
    assert len(ARMHF) == pass_n + skip_n, \
        f"台帳 {len(ARMHF)} 段階 ≠ PASS {pass_n} + SKIP {skip_n}"
    assert skip_n == declared, f"README の SKIP={skip_n} ≠ スクリプトの宣言 {declared}"
