"""verify スクリプト自身のメタテスト（わざと失敗させて FAIL を返すか）。

2026-10-31 のレビューで偽陽性を4件見つけた（`lv02` の常時 True／aarch64 が rc だけ見ていた／
ret2plt の echo 衝突／armhf Lv15）が、どれも手作業で「わざと壊して PASS するか」を試して
見つけた。ここでは *検証スクリプト側* を固定する:

- 段階が失敗したら verify が非 0 で終わること（`exit "$fail"` 忘れの検出）
- 段階が 0 で終わっても判定マーカーが無ければ FAIL になること（rc だけで判定する退行の検出）
- 逆に、段階が成功したときに PASS を返すこと（常に FAIL するスクリプトにしない）

一時ディレクトリに `git ls-files` のコピーを作り、入口の `exploit_*.py` をスタブに差し替えて
`verify_*.sh` を回す。バイナリのビルドは verify 側がやるので、偽の攻撃でも経路は本番と同じ。
"""

import json
import os
import platform
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]

# verify は 1 段階あたり最大 120 秒で timeout する。スタブはすぐ返るので待ちは短い。
TIMEOUT = 300


def _env() -> dict:
    """verify.sh のビルド環境。CI（x86_64 ランナー）は `AARCH64_CC=aarch64-linux-gnu-gcc` を
    渡して aarch64 をクロスビルドしている（workflow の job env と同じ）。Makefile の既定は
    `AARCH64_CC ?= cc` なので、ここで渡さないとホストの cc が aarch64 の asm を組み立てようとして
    `no such instruction` で落ちる（CI で実際に踏んだ）。"""
    env = dict(os.environ)
    if platform.machine() != "aarch64" and shutil.which("aarch64-linux-gnu-gcc"):
        env.setdefault("AARCH64_CC", "aarch64-linux-gnu-gcc")
    return env


def _copy_repo(dst: Path) -> Path:
    """追跡ファイルだけを dst に写す（ビルド生成物と .git を持ち込まない）。"""
    out = subprocess.run(
        ["git", "ls-files", "-z"], cwd=REPO, capture_output=True, check=True
    ).stdout
    for name in out.decode().split("\0"):
        if not name:
            continue
        src = REPO / name
        target = dst / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)  # 実行ビットは保つ
    return dst


def _run(script: str, cwd: Path, *args: str) -> subprocess.CompletedProcess:
    # **ログはコピーの中に隔離する。** verify_*.sh の LOGDIR は既定で
    # `/tmp/hello-verify-<arch>` なので、手元で verify を回しながら `make test` すると
    # 同じディレクトリを取り合う（実測: メタテストが1回だけ落ちた。`Lv*.log` を
    # 両者が上書きする）。cwd はテストごとの tmp コピーなので、その中に置く。
    env = _env()
    env["LOGDIR"] = str(cwd / "_logs")
    return subprocess.run(
        [str(cwd / script), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
        env=env,
    )


def _stub(path: Path, body: str) -> None:
    path.write_text(body)
    path.chmod(0o755)


def _markers_of(copy_dir: Path, package: str) -> dict:
    """コピー側の台帳から「段階 -> marker」を取る（verify も同じ台帳を引く）。"""
    code = (
        f"import json; from {package} import LEVELS;"
        "print(json.dumps({k: (v['marker'] or '') for k, v in LEVELS.items()}))"
    )
    out = subprocess.run(
        [sys.executable, "-c", code], cwd=copy_dir, capture_output=True, text=True, check=True
    ).stdout
    return json.loads(out)


# 段階に渡される `--level` は入口ごとに書式が違う（aarch64 は `--level 5`、x64/armhf は
# `--level=Lv5`）。スタブはどちらでも受ける。
_PARSE_LEVEL = """
def level():
    args = sys.argv[1:]
    for i, a in enumerate(args):
        if a == "--level" and i + 1 < len(args):
            return args[i + 1]
        if a.startswith("--level="):
            return a.split("=", 1)[1]
    return "1"
"""

FAIL_STUB = "import sys\nsys.exit(1)\n"

SILENT_STUB = "import sys\nsys.exit(0)\n"


def test_aarch64_verify_fails_when_stage_exits_nonzero(tmp_path):
    work = _copy_repo(tmp_path)
    _stub(work / "exploit_aarch64.py", FAIL_STUB)
    r = _run("./verify.sh", work, "--quick")
    assert r.returncode != 0, f"失敗した段階があるのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout
    assert "Lv12 FAIL" in r.stdout


def test_aarch64_verify_fails_when_marker_is_missing(tmp_path):
    """rc=0 でもマーカーが無ければ FAIL。rc だけで判定する退行をここで止める。"""
    work = _copy_repo(tmp_path)
    _stub(work / "exploit_aarch64.py", SILENT_STUB)
    r = _run("./verify.sh", work, "--quick")
    assert r.returncode != 0, f"マーカーが出ていないのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout
    assert "Lv5 FAIL" in r.stdout


def test_aarch64_verify_passes_when_every_marker_appears(tmp_path):
    work = _copy_repo(tmp_path)
    markers = _markers_of(work, "levels_aarch64")
    (work / "_markers.json").write_text(json.dumps(markers))
    _stub(
        work / "exploit_aarch64.py",
        "import json, sys\n" + _PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
print(m.get(lv if str(lv).startswith("Lv") else f"Lv{lv}", ""))
""",
    )
    r = _run("./verify.sh", work, "--quick")
    assert r.returncode == 0, f"全段階が成功したのに FAIL:\n{r.stdout[-2000:]}"
    assert "ALL PASS (skip=0" in r.stdout


def test_x64_verify_fails_when_stage_exits_nonzero(tmp_path):
    work = _copy_repo(tmp_path)
    _stub(work / "exploit_x64.py", FAIL_STUB)
    r = _run("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"失敗した段階があるのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout
    assert "FAIL Lv12" in r.stdout


def test_x64_verify_fails_when_marker_is_missing(tmp_path):
    work = _copy_repo(tmp_path)
    _stub(work / "exploit_x64.py", "import sys\nprint('何も出さない')\n")
    r = _run("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"マーカーが出ていないのに exit 0:\n{r.stdout[-2000:]}"
    assert "FAIL あり" in r.stdout


def test_x64_verify_passes_when_every_marker_appears(tmp_path):
    work = _copy_repo(tmp_path)
    markers = _markers_of(work, "levels_x64")
    assert len(markers) >= 20, f"マーカーの抽出に失敗した: {markers}"
    (work / "_markers.json").write_text(json.dumps(markers))
    _stub(
        work / "exploit_x64.py",
        "import json, sys\n" + _PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
print(m.get(lv, ""))
""",
    )
    r = _run("./verify_x64.sh", work, "--quick")
    assert r.returncode == 0, f"全段階が成功したのに FAIL:\n{r.stdout[-2000:]}"
    assert "ALL PASS" in r.stdout


@pytest.mark.skipif(shutil.which("qemu-arm") is None, reason="qemu-arm が無い")
def test_armhf_verify_fails_when_stage_exits_nonzero(tmp_path):
    work = _copy_repo(tmp_path)
    _stub(work / "exploit_armhf.py", FAIL_STUB)
    r = _run("./verify_armhf.sh", work, "--quick")
    assert r.returncode != 0, f"失敗した段階があるのに exit 0:\n{r.stdout[-2000:]}"
    assert re.search(r"FAIL=(?!0\b)\d+", r.stdout), r.stdout[-2000:]
    assert "FAIL Lv12" in r.stdout


@pytest.mark.skipif(shutil.which("qemu-arm") is None, reason="qemu-arm が無い")
def test_armhf_verify_fails_when_result_line_is_missing(tmp_path):
    """armhf は `RESULT: LvN PASS|SKIP` を見る。rc=0 だけでは通さない。"""
    work = _copy_repo(tmp_path)
    _stub(work / "exploit_armhf.py", SILENT_STUB)
    r = _run("./verify_armhf.sh", work, "--quick")
    assert r.returncode != 0, f"RESULT 行が無いのに exit 0:\n{r.stdout[-2000:]}"


@pytest.mark.skipif(shutil.which("qemu-arm") is None, reason="qemu-arm が無い")
def test_armhf_verify_passes_when_every_stage_reports_pass(tmp_path):
    work = _copy_repo(tmp_path)
    markers = _markers_of(work, "levels_armhf")
    (work / "_markers.json").write_text(json.dumps(markers))
    _stub(
        work / "exploit_armhf.py",
        "import json, sys\n" + _PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
mark = m.get(lv, "")
# SKIP_ の段階は「実演できないことを確かめた」段階なので、RESULT 行も SKIP にする
# （verify 側は SKIP 段階に marker を要求せず、RESULT: LvN SKIP を要求する）
if mark and mark.startswith("SKIP_"):
    print(f"RESULT: {lv} SKIP  (わざと)")
else:
    print(mark)
    print(f"RESULT: {lv} PASS")
""",
    )
    r = _run("./verify_armhf.sh", work, "--quick")
    assert r.returncode == 0, f"全段階が成功したのに FAIL:\n{r.stdout[-2000:]}"
    assert "FAIL=0" in r.stdout


def test_x64_lv1_empty_marker_is_not_a_pass(tmp_path):
    """台帳の marker が空のとき、`grep -F ""` が何にでも一致して Lv1 が PASS にならないこと。

    Lv1 だけ判定が直書きで、他の段階にある「marker が空なら FAIL」のガードが無かった（T50）。
    スタブで marker を空にすると、修正前は非空のログに `grep -F ""` が一致して PASS になった。
    """
    work = _copy_repo(tmp_path)
    lv1 = _markers_of(work, "levels_x64")["Lv1"]
    assert lv1, "Lv1 の marker を台帳から取れない"
    reg = work / "levels_x64" / "registry.py"
    src = reg.read_text(encoding="utf-8")
    assert f'"{lv1}"' in src
    reg.write_text(src.replace(f'"{lv1}"', '""', 1), encoding="utf-8")
    _stub(work / "exploit_x64.py", "import sys\nprint('何か出力する（marker ではない）')\n")

    r = _run("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"marker が空なのに exit 0:\n{r.stdout[-2000:]}"
    assert "台帳から marker を取れない" in r.stdout, r.stdout[-2000:]


# --- T57: 接頭辞が衝突する marker（`PWNED_ARMHF_LV1` ⊂ `PWNED_ARMHF_LV10`）で偽 PASS しない
def test_aarch64_prefix_marker_does_not_satisfy_the_longer_one(tmp_path):
    """Lv12 のログに `PWNED_AARCH64_LV1` しか出ていなければ Lv12 は FAIL。

    以前は `grep -F` の部分一致だったので、短い方の marker が長い方の判定を満たした。
    """
    work = _copy_repo(tmp_path)
    markers = _markers_of(work, "levels_aarch64")
    assert "PWNED_AARCH64_LV1" == markers["Lv1"]
    assert markers["Lv12"].startswith("PWNED_AARCH64_LV1")
    # Lv12 の出力だけ「短い方」に差し替える
    markers["Lv12"] = "PWNED_AARCH64_LV1"
    (work / "_markers.json").write_text(json.dumps(markers))
    _stub(work / "exploit_aarch64.py",
          "import json, sys\n" + _PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
print(m.get(lv if str(lv).startswith("Lv") else f"Lv{lv}", ""))
""")
    r = _run("./verify.sh", work, "--quick")
    assert r.returncode != 0, f"接頭辞だけの出力で通ってしまった:\n{r.stdout[-1500:]}"
    assert "Lv12 FAIL" in r.stdout


# --- T51: 非 x86_64 ホストでも、Traceback で落ちた Lv1 は SKIP にしない
def test_x64_lv1_traceback_is_not_skipped(tmp_path):
    """qemu の制約による失敗だけ SKIP。スクリプトが例外で死んだら FAIL。"""
    work = _copy_repo(tmp_path)
    _stub(work / "exploit_x64.py", "import sys\nraise RuntimeError('わざと')\n")
    r = _run("./verify_x64.sh", work, "--quick")
    assert r.returncode != 0, f"Traceback を SKIP 扱いにして緑になった:\n{r.stdout[-1500:]}"
    assert "FAIL Lv1" in r.stdout


# --- T58: 宣言していない SKIP があれば FAIL（「ALL PASS (skip=N)」で緑にしない）
def test_armhf_undeclared_skip_fails(tmp_path):
    """台帳が `SKIP_` の段階を増やしたのに宣言（EXPECTED_SKIPS）を直していなければ FAIL。

    「SKIP が3つ増えた」ことに気づけないと、検証が静かに縮む（T58）。
    """
    work = _copy_repo(tmp_path)
    markers = _markers_of(work, "levels_armhf")
    # Lv5 を「実演できない段階」に仕立てる（台帳の marker を SKIP_ で始まる値にする）
    reg = work / "levels_armhf" / "registry.py"
    src = reg.read_text(encoding="utf-8")
    assert f'"{markers["Lv5"]}"' in src
    reg.write_text(src.replace(f'"{markers["Lv5"]}"', '"SKIP_LV5"', 1), encoding="utf-8")

    body = "import json, sys\n" + _PARSE_LEVEL + """
m = json.load(open("_markers.json"))
lv = level()
if lv == "Lv5":
    print("RESULT: Lv5 SKIP  (わざと)")
else:
    print(m.get(lv, ""))
    print(f"RESULT: {lv} PASS")
"""
    (work / "_markers.json").write_text(json.dumps(markers))
    _stub(work / "exploit_armhf.py", body)
    r = _run("./verify_armhf.sh", work, "--quick")
    assert r.returncode != 0, f"未宣言の SKIP で緑になった:\n{r.stdout[-1500:]}"
    assert "宣言していない段階が SKIP した" in r.stdout, r.stdout[-1500:]


# --- T55: 台帳の flaky が空のとき、10回集計が黙って消えないこと
@pytest.mark.parametrize("script,pkg", [("verify_x64.sh", "levels_x64"),
                                        ("verify_armhf.sh", "levels_armhf")])
def test_verify_fails_when_the_flaky_list_is_empty(tmp_path, script, pkg):
    """`flaky` を全部消すと「台帳から取れない」で FAIL すること。

    リストが空だと `for` が0回で回り、**10回集計が丸ごと消えたまま緑**になる
    （実際に踏んだ。python -c を複数行で渡して IndentationError → 空リスト）。
    """
    work = _copy_repo(tmp_path)
    reg = work / pkg / "registry.py"
    src = reg.read_text(encoding="utf-8")
    assert '"flaky"' in src
    reg.write_text(re.sub(r'\s*"flaky": \d+,', "", src), encoding="utf-8")
    # 段階は即座に返すスタブにする（本物を回すと5分かかる。見たいのは flaky の集計だけ）
    markers = _markers_of(work, pkg)
    (work / "_markers.json").write_text(json.dumps(markers))
    cli = "exploit_x64.py" if "x64" in pkg else "exploit_armhf.py"
    lv_expr = 'lv if str(lv).startswith("Lv") else f"Lv{lv}"' if "x64" in pkg else 'f"Lv{lv}"'
    _stub(work / cli, "import json, sys\n" + _PARSE_LEVEL + f"""
m = json.load(open("_markers.json"))
lv = level()
mark = m.get({lv_expr}, "")
if mark and mark.startswith("SKIP_"):
    print(f"RESULT: {{lv}} SKIP  (わざと)")
else:
    print(mark)
    print(f"RESULT: {{lv}} PASS")
""")
    # --quick は10回集計を省くので、フルで回す
    r = _run(f"./{script}", work)
    assert r.returncode != 0, f"flaky が空なのに緑になった:\n{r.stdout[-1500:]}"
    assert "台帳から flaky" in r.stdout, r.stdout[-1500:]
