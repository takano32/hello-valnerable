#!/usr/bin/python3
"""Ubuntu 26.04 基準スナップショットとのツールチェーンドリフトを検知・報告する（T415）。

本リポジトリの定数やテスト期待値は Ubuntu 26.04（gcc 15.2 / glibc 2.43 / qemu 10.2 /
pwntools 4.15 / checksec 2.6）を基準に検証されている。ランナー更新等でメジャー/マイナー版が
ドリフトした際に、黙って原因不明のテスト失敗になるのを防ぐため、版を記録・比較する。
"""

from __future__ import annotations

import argparse
import os
import re
import subprocess
import sys

BASELINE = {
    "gcc": "15.",
    "glibc": "2.43",
    "qemu": "10.",
    "pwntools": "4.",
}


def _cmd_first_line(cmd: list[str]) -> str:
    env = {**os.environ, "LC_ALL": "C"}
    try:
        r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=10, check=False)
        out = (r.stdout or r.stderr or "").strip().splitlines()
        return out[0] if out else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def probe_versions() -> dict[str, str]:
    """現在環境の gcc / glibc / qemu / pwntools バージョン文字列を取得する。"""
    cc_line = _cmd_first_line(["cc", "--version"])
    m_gcc = re.search(r"(\d+\.\d+\.\d+)", cc_line)
    gcc_ver = m_gcc.group(1) if m_gcc else cc_line

    ldd_line = _cmd_first_line(["ldd", "--version"])
    m_glibc = re.search(r"(\d+\.\d+)$", ldd_line) or re.search(r"(\d+\.\d+)", ldd_line)
    glibc_ver = m_glibc.group(1) if m_glibc else ldd_line

    qemu_line = _cmd_first_line(["qemu-x86_64", "--version"]) or _cmd_first_line(["qemu-arm", "--version"])
    m_qemu = re.search(r"version\s+(\d+\.\d+\.\d+)", qemu_line)
    qemu_ver = m_qemu.group(1) if m_qemu else qemu_line

    try:
        import pwn
        pwn_ver = str(getattr(pwn, "version", ""))
    except Exception:  # noqa: BLE001
        pwn_ver = ""

    return {
        "gcc": gcc_ver,
        "glibc": glibc_ver,
        "qemu": qemu_ver,
        "pwntools": pwn_ver,
    }


def check_drift(versions: dict[str, str], baseline: dict[str, str] = BASELINE) -> list[str]:
    """基準スナップショット（接頭辞）から外れている項目一覧を返す。"""
    drifts: list[str] = []
    for key, want_prefix in baseline.items():
        got = versions.get(key, "")
        if not got:
            drifts.append(f"{key}: 未検出（期待接頭辞 {want_prefix}*）")
        elif not got.startswith(want_prefix):
            drifts.append(f"{key}: 実測={got} != 基準={want_prefix}*")
    return drifts


def main(argv: list[str] | None = None) -> int:
    """ツールチェーン版を表示し、ドリフトがあれば警告（`--strict` 時は exit 1）を返す。"""
    ap = argparse.ArgumentParser(description="ツールチェーン版の記録とドリフト検知")
    ap.add_argument("--strict", action="store_true", help="ドリフト検出時に exit 1 にする")
    args = ap.parse_args(argv)

    versions = probe_versions()
    summary = " / ".join(f"{k}={v or 'N/A'}" for k, v in versions.items())
    print(f"[toolchain] {summary}")
    drifts = check_drift(versions)
    if drifts:
        for d in drifts:
            print(f"[toolchain] DRIFT: {d}", file=sys.stderr)
        return 1 if args.strict else 0
    print("[toolchain] OK (Ubuntu 26.04 基準スナップショットと一致)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
