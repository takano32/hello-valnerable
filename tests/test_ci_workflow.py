#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""`.github/workflows/verify.yaml` が「約束どおり」かを機械で見張る。

CI は呼び出しの入口を全部**文字列の約束**で持っている（`make lint` / `./verify_armhf.sh` /
`SKIP_LEVELS: "14"` / artifact の `/tmp/hello-verify-*`）。リネームや引数変更で静かに
壊れても、CI が緑のままなら誰も気づかない。ここで YAML を読んで突き合わせる。
"""
import fnmatch
import os
import re
import sys
from pathlib import Path

import pytest

yaml = pytest.importorskip("yaml")

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
WF = ROOT / ".github" / "workflows" / "verify.yaml"

from levels_aarch64 import LEVELS as AARCH64_LEVELS  # noqa: E402


@pytest.fixture(scope="module")
def wf():
    return yaml.safe_load(WF.read_text(encoding="utf-8"))


def _runs(wf):
    for job in wf["jobs"].values():
        for step in job["steps"]:
            yield step.get("run", "")


def _makefile_targets():
    src = (ROOT / "Makefile").read_text(encoding="utf-8")
    # `target:` / `target: deps`（`:=` の代入と区別する）
    return set(re.findall(r"^([A-Za-z_][A-Za-z0-9_-]*)\s*:(?!=)", src, re.M))


def test_yaml_parses(wf):
    assert "verify" in wf["jobs"]


def test_triggers_are_expected(wf):
    """push / PR / schedule / 手動。夜間が消えると QUICK=0 の証拠が無くなる。"""
    on = wf[True] if True in wf else wf["on"]
    assert set(on) == {"push", "pull_request", "schedule", "workflow_dispatch"}


def test_every_make_target_exists(wf):
    """run: の中の `make <target>` が Makefile に実在すること。"""
    targets = _makefile_targets()
    missing = []
    for run in _runs(wf):
        for m in re.finditer(r"\bmake\s+([a-zA-Z][a-zA-Z0-9_-]*)", run):
            if m.group(1) not in targets:
                missing.append(m.group(1))
    assert not missing, f"Makefile に無いターゲットを呼んでいる: {sorted(set(missing))}"


def test_every_verify_script_exists(wf):
    """run: の中の `./verify_*.sh` が実在し、実行ビットが立っていること。"""
    for run in _runs(wf):
        for name in re.findall(r"\./(verify[A-Za-z_]*\.sh)", run):
            path = ROOT / name
            assert path.exists(), f"{name} が無い"
            assert os.access(path, os.X_OK), f"{name} に実行ビットが無い"


def test_quick_is_off_only_for_nightly(wf):
    """push ゲートは快速（QUICK=1）、schedule / full だけ 0。"""
    quick = wf["jobs"]["verify"]["env"]["QUICK"]
    assert "schedule" in quick and "'0'" in quick and "'1'" in quick


def test_skip_levels_are_valid_and_asserted(wf):
    """SKIP_LEVELS の段階が実在し、理由が書かれ、`--assert-skips` で検査されていること。"""
    seen = 0
    for job in wf["jobs"].values():
        for step in job["steps"]:
            env = step.get("env") or {}
            if "SKIP_LEVELS" not in env:
                continue
            seen += 1
            for lv in env["SKIP_LEVELS"].replace(",", " ").split():
                assert f"Lv{lv}" in AARCH64_LEVELS, f"SKIP_LEVELS に実在しない段階: Lv{lv}"
            assert env.get("SKIP_REASON"), "SKIP の理由が無い"
            assert "--assert-skips" in (step.get("run") or ""), \
                "SKIP を検査していない（--assert-skips が無い）"
    assert seen, "SKIP_LEVELS を使う step が1つも無い（逆向きの経路が消えた？）"


def test_artifact_paths_cover_every_logdir(wf):
    """artifact の path が、各 verify スクリプトの LOGDIR を実際に拾えること。"""
    paths = []
    for job in wf["jobs"].values():
        for step in job["steps"]:
            with_ = step.get("with") or {}
            if "path" in with_:
                paths += [p.strip() for p in str(with_["path"]).splitlines() if p.strip()]
    assert paths, "artifact の path が無い"
    for script in ("verify.sh", "verify_x64.sh", "verify_armhf.sh"):
        src = (ROOT / script).read_text(encoding="utf-8")
        m = re.search(r"LOGDIR=\$\{LOGDIR:-([^}]+)\}", src)
        assert m, f"{script} に LOGDIR の既定値が無い"
        logdir = m.group(1)
        sample = f"{logdir}/lv1.log"
        assert any(fnmatch.fnmatch(sample, p) for p in paths), \
            f"{script} のログ（{logdir}）が artifact の path に入らない: {paths}"


def test_timeout_and_concurrency(wf):
    """ハングで既定の 360 分を食わないこと・夜間フルが push に巻き込まれないこと。"""
    job = wf["jobs"]["verify"]
    assert job["timeout-minutes"] <= 90
    conc = wf["concurrency"]
    assert conc["cancel-in-progress"] is False
    assert "event_name" in conc["group"]


def test_shellcheck_is_installed_by_the_workflow(wf):
    """shellcheck はランナー任せにしない（イメージ更新で消えると検査ごと消える）。

    `make lint` は shellcheck が無ければ失敗するので、workflow 側で明示的に入れる。
    """
    installs = [step.get("run", "") for job in wf["jobs"].values() for step in job["steps"]]
    # apt の行は `sudo apt-get $APT install -y …` の形（間に変数が入る）
    apt = "\n".join(r for r in installs if "apt-get" in r and "install" in r)
    assert apt, "apt で依存を入れる step が見つからない"
    assert "shellcheck" in apt, "workflow が shellcheck を入れていない"
