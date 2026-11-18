"""`tools/add_stage.py` が守る台帳 ↔ Makefile ↔ verify ↔ README の整合検査（T405〜T409）。"""
import subprocess
import sys
from pathlib import Path

from tools.add_stage import _module_stub, check_all, main as add_stage_main, render_checklist

ROOT = Path(__file__).resolve().parent.parent


def test_stage_registry_makefile_verify_and_readme_are_consistent():
    """T405 / T406 / T407: 4者間の整合がすべて取れていること。"""
    issues = check_all(ROOT)
    assert issues == [], "整合エラー:\n  " + "\n  ".join(issues)


def test_add_stage_cli_check_passes():
    """`python3 tools/add_stage.py --check` が終了コード 0 と OK を返すこと。"""
    cp = subprocess.run(
        [sys.executable, str(ROOT / "tools" / "add_stage.py"), "--check"],
        cwd=ROOT, capture_output=True, text=True, timeout=30,
    )
    assert cp.returncode == 0, cp.stderr
    assert "OK:" in cp.stdout


def test_add_stage_generator_produces_valid_python_stub(tmp_path, capsys):
    """T409: 雛形生成が構文的に正しい Python モジュールと編集手順を出すこと。"""
    stub = _module_stub("aarch64", 24, "hello_aarch64_demo", "demo stage")
    compile(stub, "lv24_demo.py", "exec")
    assert "stage_marker(24)" in stub
    assert "binary(" in stub

    checklist = render_checklist(24, "demo", "hello_demo", "demo stage", ["aarch64", "x64"])
    assert "lv24_demo" in checklist
    assert "lessons.py" in checklist

    rc = add_stage_main(["--num", "24", "--slug", "demo", "--binary", "hello_demo", "--desc", "demo"])
    assert rc == 0
    out = capsys.readouterr().out
    assert "hello_aarch64_demo" in out
