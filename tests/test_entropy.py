"""`entropy.py` と `entropy_aarch64.py` の単体テスト（T401）。

実機プロセスを 200 回起動せずに、CLI 引数解釈・`/proc/<pid>/maps` 解析・統計集計・
ラッパ `entropy_aarch64.py` の転送・canary 失敗時警告（T293）を検証する。
"""

from __future__ import annotations

import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest

import entropy

ROOT = Path(__file__).resolve().parent.parent


def test_cli_help_lists_arch_and_n() -> None:
    """`entropy.py --help` と `entropy_aarch64.py --help` が終了コード 0 でオプションを出す。"""
    for script in ("entropy.py", "entropy_aarch64.py"):
        cp = subprocess.run(
            [sys.executable, script, "--help"],
            capture_output=True,
            text=True,
            check=False,
        )
        assert cp.returncode == 0, cp.stderr
        assert "--n" in cp.stdout


def test_mapping_base_parses_self_maps() -> None:
    """`_mapping_base` が実プロセスの `/proc/self/maps` からベース名一致で先頭を引ける。"""
    exe_name = os.path.basename(os.path.realpath(sys.executable))
    base = entropy._mapping_base("self", exe_name)
    assert isinstance(base, int) and base > 0 and (base & 0xFFF) == 0


def test_mapping_base_returns_none_when_absent() -> None:
    """存在しないマッピング名なら `None` を返す。"""
    assert entropy._mapping_base("self", "definitely_not_mapped_binary_xyz") is None


def test_canaries_warns_on_parse_failures(capsys: pytest.CaptureFixture[str]) -> None:
    """無効な canary 出力を受け取っても黙殺せず警告を stderr に出す（T293）。"""

    class FakeIO:
        """偽出力を順番に返し、close() を持つプロセス入出力スタブ。"""

        def __init__(self, reply: bytes) -> None:
            """1 回分の固定応答バイト列を保持する。"""
            self._reply = reply

        def sendline(self, _data: bytes) -> None:
            """入力送信を受け捨てる（検査不要）。"""
            pass

        def recvline(self, timeout: float = 3) -> bytes:
            """初期化時に渡された固定応答 1 行を返す。"""
            del timeout
            return self._reply

        def close(self) -> None:
            """終了処理を擬似実装する（後始末の呼び出し許容用）。"""
            pass

    replies = iter([b"0x1122334455667700\n", b"not_hex\n", b""])
    spec = {"fmt_bin": "dummy", "canary_idx": 41, "spawn": lambda _b: FakeIO(next(replies))}
    vals = entropy.canaries(3, spec)
    err = capsys.readouterr().err
    assert vals == [0x1122334455667700]
    assert "2/3" in err


def test_main_summarizes_bases_and_canaries(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """`main()` が PIE と canary の統計をフォーマットして終了 0 を返す。"""
    monkeypatch.setattr(entropy, "pie_bases", lambda n, _spec: [0x555555000000, 0x555556001000])
    monkeypatch.setattr(entropy, "canaries", lambda n, _spec: [0x0102030405060700, 0x1122334455667700])
    rc = entropy.main(["--arch", "aarch64", "--n", "2"])
    out = capsys.readouterr().out
    assert rc == 0
    assert "aarch64（n=2）" in out
    assert "PIE: n=2" in out
    assert "canary: n=2" in out
    assert "最下位バイトが 0x00 の割合=2/2" in out


def test_entropy_aarch64_forwards_arch_flag(monkeypatch: pytest.MonkeyPatch) -> None:
    """`entropy_aarch64.py` は `--arch aarch64` を先頭に足して `entropy.main` へ委譲する。"""
    seen: list[list[str]] = []

    def fake_main(argv: list[str]) -> int:
        """`entropy.main()` に渡された引数リストを記録する。"""
        seen.append(argv)
        return 0

    monkeypatch.setattr(entropy, "main", fake_main)
    monkeypatch.setattr(sys, "argv", ["entropy_aarch64.py", "--n", "5"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_path(str(ROOT / "entropy_aarch64.py"), run_name="__main__")
    assert exc.value.code == 0
    assert seen == [["--arch", "aarch64", "--n", "5"]]


def test_armhf_canaries_uses_sequential_probe_and_four_byte_summary(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """T134: `armhf` も非位置指定プローブと 4 バイト単位要約で統一エントリから計測できる。"""
    seen_payloads: list[bytes] = []

    class FakeArmhfIO:
        """armhf 用の `%p.` 連打応答を返すダミー入出力。"""

        pid = -1

        def sendline(self, data: bytes) -> None:
            """送信されたプローブ書式を記録する。"""
            seen_payloads.append(data)

        def recvrepeat(self, timeout: float = 0.4) -> bytes:
            """69 番目に有効な 32bit canary を含むトークン列を返す。"""
            del timeout
            toks = [b"0x1" for _ in range(80)]
            toks[68] = b"0xdeadbe00"
            return b".".join(toks)

        def close(self) -> None:
            """終了処理を擬似実装する。"""
            pass

    monkeypatch.setattr(entropy, "_spawn_with_aslr", lambda _arch: (lambda _b: FakeArmhfIO()))
    monkeypatch.setattr(entropy, "pie_bases", lambda _n, _spec: [0x10000])
    rc = entropy.main(["--arch", "armhf", "--n", "1"])
    out = capsys.readouterr().out
    assert rc == 0
    assert seen_payloads == [b"%p." * 79 + b"%p"]
    assert "armhf（n=1）" in out
    assert "canary: n=1 ユニーク=1" in out
    assert "byte3:" in out and "byte4:" not in out
