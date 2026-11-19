"""3アーキの qemu ラッパ・共通層・entropy 計測で共有する軽量ユーティリティ（pwntools 非依存）。"""

from __future__ import annotations

import json
import os
import platform
import resource
import shutil
import subprocess
import time
import warnings
from collections.abc import Callable

WS_RAW = b"\t\n\x0b\x0c\r "
WS = frozenset(WS_RAW)
PTY_BAD = WS | frozenset(b"\x04")


def validate_binary_name(base_dir: str, name: str) -> str:
    """パストラバーサルや空文字列を拒否して `base_dir/<name>` を返す。"""
    if (
        not name
        or name in (".", "..")
        or os.path.isabs(name)
        or os.sep in name
        or (os.altsep and os.altsep in name)
    ):
        raise ValueError(f"不正なバイナリ名: {name!r}")
    return os.path.join(base_dir, name)


def find_libc(candidates: tuple[str, ...], env_var: str = "HELLO_LIBC") -> str:
    """環境変数または候補リストから実在する libc パスを返す。"""
    override = os.environ.get(env_var)
    if override:
        return override
    for path in candidates:
        if os.path.exists(path):
            return path
    return candidates[-1]


def find_qemu(candidates: tuple[str, ...], env_var: str) -> str:
    """環境変数または `PATH` 候補から使用する `qemu-*` 実行ファイル名を返す（T264）。"""
    override = os.environ.get(env_var)
    if override:
        return override
    for cmd in candidates:
        hit = shutil.which(cmd)
        if hit:
            return hit
    return candidates[0]


def find_sysroot(
    candidates: tuple[str, ...], env_var: str, libc_path: str | None = None
) -> str:
    """`-L` に渡す sysroot を環境変数・候補・`libc_path` から決定する（T264）。"""
    override = os.environ.get(env_var) or os.environ.get("QEMU_LD_PREFIX")
    if override:
        return override
    for path in candidates:
        if os.path.isdir(path):
            return path
    if libc_path:
        parent = os.path.dirname(libc_path)
        if os.path.basename(parent) in ("lib", "lib64"):
            return os.path.dirname(parent)
    return candidates[0]


def is_host_arch(aliases: tuple[str, ...], machine: str | None = None) -> bool:
    """`platform.machine()` 表記を正規化して対象アーキの別名集合と照合する（T273）。"""
    raw = (platform.machine() if machine is None else machine).strip().lower()
    return raw in {a.lower() for a in aliases}


_WARNED_PWN_VERSIONS: set[str] = set()


def check_pwntools_version(version_str: str, tested_major: int = 4, logger=None) -> bool:
    """pwntools が検証済みメジャー版（既定 4.x）か検査し、異なる場合は警告する（T156 / T265）。"""
    head = str(version_str).strip().split(".", 1)[0]
    digits = ""
    for ch in head:
        if ch.isdigit():
            digits += ch
        else:
            break
    major = int(digits) if digits else -1
    if major == tested_major:
        return True
    key = f"{version_str}:{tested_major}"
    if key not in _WARNED_PWN_VERSIONS:
        _WARNED_PWN_VERSIONS.add(key)
        msg = (
            f"pwntools {version_str} は検証済みメジャー版 {tested_major}.x とは異なります"
            "（ELF/ROP/SigreturnFrame 互換性に注意）"
        )
        if logger is not None:
            logger.warning(msg)
        else:
            warnings.warn(msg, RuntimeWarning, stacklevel=2)
    return False


def _match_maps_line(line: str, want: str, mode: str, want_basename: str | None) -> int | None:
    """`/proc/<pid>/maps` の 1 行が照合条件に合致すれば先頭アドレスを返す。"""
    parts = line.split()
    if len(parts) < 6:
        return None
    path = parts[-1]
    if mode == "basename":
        if os.path.basename(path) != want:
            return None
        return int(parts[0].split("-")[0], 16)
    if mode == "libc":
        if "libc" not in path:
            return None
        try:
            same = os.path.realpath(path) == want
        except OSError:
            same = False
        if same or (want_basename is not None and os.path.basename(path) == want_basename):
            return int(parts[0].split("-")[0], 16)
        return None
    try:
        if os.path.realpath(path) != want:
            return None
    except OSError:
        return None
    return int(parts[0].split("-")[0], 16)


def proc_maps_base(
    pid: int | str,
    want: str,
    *,
    mode: str = "basename",
    tries: int = 50,
    interval: float = 0.02,
    want_basename: str | None = None,
) -> int | None:
    """`/proc/<pid>/maps` を最大 `tries` 回走査して一致する領域の先頭アドレスを返す。"""
    for _ in range(tries):
        try:
            with open(f"/proc/{pid}/maps") as fp:
                for line in fp:
                    addr = _match_maps_line(line, want, mode, want_basename)
                    if addr is not None:
                        return addr
        except OSError:
            pass
        time.sleep(interval)
    return None


def read_guest(pid: int, addr: int, n: int, tries: int = 20) -> bytes | None:
    """`/proc/<pid>/mem` から 2 回連続で同じ非ゼロ値になるまで読む（取れなければ None）。"""
    for _ in range(tries):
        try:
            fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
            try:
                first = os.pread(fd, n, addr)
                time.sleep(0.05)
                second = os.pread(fd, n, addr)
            finally:
                os.close(fd)
        except OSError:
            time.sleep(0.05)
            continue
        if first == second and first.strip(b"\x00"):
            return first
        time.sleep(0.05)
    return None


def read_guest_when(
    pid: int, addr: int, n: int, ok: Callable[[int], bool], tries: int = 100
) -> bytes | None:
    """`ok(value)` が成り立つまで `/proc/<pid>/mem` を読み直す（取れなければ None）。"""
    for _ in range(tries):
        try:
            fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
            try:
                raw = os.pread(fd, n, addr)
            finally:
                os.close(fd)
        except OSError:
            time.sleep(0.02)
            continue
        if raw and ok(int.from_bytes(raw, "little")):
            return raw
        time.sleep(0.02)
    return None


def clean_bytes(data: bytes) -> bool:
    """`scanf("%s")` が入力を切る空白文字を含まないか。"""
    return not any(b in WS for b in data)


def clean_addr(addr: int, size: int = 8) -> bool:
    """アドレスのバイト表現（little-endian）が空白文字を含まないか。"""
    return clean_bytes(addr.to_bytes(size, "little"))


def checksec_preflight(
    path: str,
    display_name: str,
    expect: dict | None,
    rebuild_cmd: str,
    logger,
    *,
    facts_fn: Callable[[str], dict] | None = None,
    runner=subprocess.run,
) -> bool:
    """`checksec --output=json`（必要時 `facts_fn`）でバイナリの緩和策と台帳期待値を照合する。"""
    if not expect:
        return True
    try:
        if facts_fn is not None:
            got = facts_fn(display_name)
        else:
            out = runner(
                ["checksec", "--file=" + path, "--output=json"],
                capture_output=True, text=True, timeout=20,
            ).stdout
            got = json.loads(out)[path]
    except (subprocess.SubprocessError, OSError, ValueError, KeyError) as e:
        logger.failure(
            f"checksec で確認できない（{e}）。緩和策の突き合わせができないので FAIL にする"
            "（apt install checksec）"
        )
        return False

    bad = {k: (expect[k], got.get(k)) for k in expect if str(got.get(k)) != str(expect[k])}
    if bad:
        for k, (want, have) in bad.items():
            logger.failure(f"{display_name}: {k} は {want!r} のはずが {have!r}")
        logger.failure(f"ビルドオプションが README とずれている。{rebuild_cmd} で作り直すこと")
        return False
    logger.info(f"{display_name}: " + " ".join(f"{k}={got.get(k)}" for k in expect))
    return True


def disable_core_dumps() -> None:
    """プロセスの core dump 生成上限を 0 にして大量のコア溜まりを防ぐ。"""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (OSError, ValueError):
        pass


def send_and_collect(
    io,
    payload: bytes,
    *,
    timeout: float = 5.0,
    decode: bool = True,
    block: bool = True,
    send_raw: bool = False,
) -> tuple[str | bytes, int | None]:
    """`sendline`/`send` → `shutdown("send")` → `recvall` → `poll` → `close` の定型 IO（T337）。"""
    env_to = os.environ.get("HELLO_COLLECT_TIMEOUT", "").strip()
    if env_to:
        try:
            timeout = max(timeout, float(env_to))
        except ValueError:
            pass
    try:
        if send_raw:
            io.send(payload)
        else:
            io.sendline(payload)
        io.shutdown("send")
        out = io.recvall(timeout=timeout)
        rc = io.poll(block=block)
    finally:
        io.close()
    if decode:
        return out.decode(errors="replace"), rc
    return out, rc
