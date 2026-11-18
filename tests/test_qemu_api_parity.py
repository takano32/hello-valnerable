"""3アーキの qemu ヘルパが同じ入口を持っているか。

x64qemu には `spawn` / `argv` / `libc_elf` / `libc_base` があるのに、aarch64qemu には
`process` しか無い——という非対称があった。段階を書く側から見ると「アーキによって
呼び方が変わる」ことになり、片方だけ直す事故の温床になる。ここで名前の集合を見張る。
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

HELPERS = ("aarch64qemu", "x64qemu", "armhfqemu")
# 3アーキとも持っているべき入口（`process` は aarch64 / armhf、x64 は `spawn` 経由）
COMMON = ("binary", "spawn", "argv", "libc_elf", "libc_base", "guest_base", "read_guest", "read_guest_when")


@pytest.mark.parametrize("mod", HELPERS)
def test_helper_exposes_common_api(mod: str) -> None:
    """3 アーキの qemu ヘルパが共通の公開 API をすべて備えていること。"""
    m = pytest.importorskip(mod)
    missing = [n for n in COMMON if not hasattr(m, n)]
    assert not missing, f"{mod} に無い入口: {missing}"


def test_spawn_defaults_to_aslr_off() -> None:
    """段階の再現性を優先して既定は ASLR オフ（ASLR を見る段階だけ明示する）。

    armhf は `no_aslr` を取らない。qemu-arm はゲストの ASLR を実装しておらず、
    指定しても意味がないため（ゲストのスタックは実行のたびに同じ位置になる）。
    """
    import inspect

    import aarch64qemu
    import x64qemu

    for m in (aarch64qemu, x64qemu):
        sig = inspect.signature(m.spawn)
        assert sig.parameters["no_aslr"].default is True, m.__name__


@pytest.mark.parametrize("mod", HELPERS)
@pytest.mark.parametrize("bad", ["", ".", "..", "../etc/passwd", "/bin/sh", "sub/file"])
def test_binary_rejects_path_traversal(mod: str, bad: str) -> None:
    """T114: binary() が絶対パスや親ディレクトリ参照を通さないこと。"""
    m = pytest.importorskip(mod)
    with pytest.raises(ValueError):
        m.binary(bad)


def test_armhf_libc_base_returns_none_when_maps_missing(monkeypatch) -> None:
    """T133: 3アーキとも maps 取得失敗時に None を返すこと。"""
    import armhfqemu
    monkeypatch.setattr("time.sleep", lambda *_a: None)
    assert armhfqemu.libc_base(-1, tries=1) is None


@pytest.mark.parametrize("pkg", ["levels_aarch64.common", "levels_x64.common", "levels_armhf.common"])
def test_level_common_exposes_unified_helpers(pkg: str) -> None:
    """T138/T280: 3アーキの `common.py` が preflight / clean / clean_addr / WS を同じ契約で公開すること。"""
    import importlib
    import inspect

    mod = importlib.import_module(pkg)
    for attr in ("preflight", "clean", "clean_addr", "WS", "send_and_collect"):
        assert hasattr(mod, attr), f"{pkg} に {attr} が無い"
    params = list(inspect.signature(mod.preflight).parameters)
    assert params == ["binary_name", "expect"], (pkg, params)
    assert mod.clean(b"\x41\x42\x00") is True
    assert mod.clean(b"\x41 \x42") is False
    assert mod.clean_addr(0x00414243) is True
    assert mod.clean_addr(0x00410a43) is False


def test_qemu_discovery_and_arch_normalization(monkeypatch, tmp_path) -> None:
    """T264 / T273: qemu・sysroot 探索の env 上書きと platform.machine 正規化。"""
    import qemu_common

    monkeypatch.setenv("HELLO_QEMU_TEST", "/custom/bin/qemu-test")
    assert qemu_common.find_qemu(("qemu-x86_64",), "HELLO_QEMU_TEST") == "/custom/bin/qemu-test"
    monkeypatch.delenv("HELLO_QEMU_TEST")
    monkeypatch.setattr("shutil.which", lambda cmd: "/usr/bin/" + cmd if cmd.endswith("-static") else None)
    assert qemu_common.find_qemu(("qemu-foo", "qemu-foo-static"), "HELLO_QEMU_TEST") == "/usr/bin/qemu-foo-static"

    sysroot = tmp_path / "sysroot"
    (sysroot / "lib").mkdir(parents=True)
    monkeypatch.setenv("QEMU_LD_PREFIX", str(tmp_path / "ld_prefix"))
    assert qemu_common.find_sysroot(("/nonexistent",), "HELLO_TEST_SYSROOT") == str(tmp_path / "ld_prefix")
    monkeypatch.delenv("QEMU_LD_PREFIX")
    assert qemu_common.find_sysroot(("/nonexistent",), "HELLO_TEST_SYSROOT", str(sysroot / "lib" / "libc.so.6")) == str(sysroot)

    assert qemu_common.is_host_arch(("aarch64", "arm64"), "ARM64") is True
    assert qemu_common.is_host_arch(("x86_64", "amd64"), "X86_64") is True
    assert qemu_common.is_host_arch(("x86_64", "amd64"), "riscv64") is False


def test_pwntools_version_guard_and_base_of_retry_window(monkeypatch) -> None:
    """T156 / T265 / T174: pwntools 版ガードと base_of リトライ上限。"""
    import inspect
    import levels_x64.common as x64c
    import qemu_common

    assert qemu_common.check_pwntools_version("4.15.0") is True
    seen = []

    class DummyLog:
        def warning(self, msg: str) -> None:
            seen.append(msg)

    assert qemu_common.check_pwntools_version("5.0.0", logger=DummyLog()) is False
    assert seen and "4.x" in seen[0]
    assert inspect.signature(x64c.base_of).parameters["tries"].default >= 150
