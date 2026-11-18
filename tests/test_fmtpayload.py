"""fmtpayload のテスト。

回帰させたくないのは2点。

1. `%hn` が書き込む値が、狙った 2 バイトと一致すること（累計文字数の計算）
2. delta が 0 のときに `%0c` を出さないこと（`%0c` は 1 文字出力してカウンタがずれる）
"""
import struct

import pytest

import fmtpayload as fp

SAMPLE_32BIT = 0xDEADBEEF
SAMPLE_HIGH_NONZERO = 0x0001_0000
SAMPLE_48BIT_ADDR = 0xE642_62A5_C560
SAMPLE_RET_ADDR = 0x0000_7F00_1234
GOT_SLOT_ADDRS = [0x404010, 0x404012, 0x404014, 0x404016]
FIRST_ARG_IDX = 18
PTR_BLOCK_OFFSET = 96
COMPACT_PTR_OFFSET = 64


def test_halves_splits_value_into_little_endian_u16_chunks() -> None:
    """`halves_of` が値を下位 16 ビット単位の配列に分解すること。"""
    assert fp.halves_of(SAMPLE_32BIT, 4) == [0xBEEF, 0xDEAD, 0, 0]


def test_ladder_sorts_targets_and_accumulates_deltas() -> None:
    """`ladder` が昇順ターゲットを返し、delta の累計が各ターゲットに一致すること。"""
    steps = fp.ladder(SAMPLE_RET_ADDR, 3)
    targets = [t for _i, t, _d in steps]
    assert targets == sorted(targets)
    cur = 0
    for _i, t, d in steps:
        cur += d
        assert cur == t


def test_build_payload_written_values_match_target_halves() -> None:
    """`build_payload` が生成する書式指定の合計出力文字数が各ハーフワード値と一致すること。"""
    payload = fp.build_payload(SAMPLE_48BIT_ADDR, GOT_SLOT_ADDRS, first_index=FIRST_ARG_IDX)
    got = {idx: v for idx, v in fp.written_values(payload)}
    for i, half in enumerate(fp.halves_of(SAMPLE_48BIT_ADDR, 4)):
        assert got[FIRST_ARG_IDX + i] == half


def test_build_payload_omits_zero_width_c_specifier() -> None:
    """差分 0 のハーフワードに対して `%0c`（1文字出力してしまう）を出さないこと。"""
    payload = fp.build_payload(SAMPLE_HIGH_NONZERO, GOT_SLOT_ADDRS[:3], first_index=FIRST_ARG_IDX)
    assert b"%0c" not in payload
    assert b"%$" not in payload


def test_build_payload_places_packed_pointers_at_offset() -> None:
    """ポインタ列が指定 `ptr_offset` にリトルエンディアンで配置されること。"""
    addrs = GOT_SLOT_ADDRS[:3]
    payload = fp.build_payload(
        SAMPLE_32BIT, addrs, first_index=FIRST_ARG_IDX, ptr_offset=PTR_BLOCK_OFFSET
    )
    assert len(payload) == PTR_BLOCK_OFFSET + 8 * len(addrs)
    for i, addr in enumerate(addrs):
        start = PTR_BLOCK_OFFSET + 8 * i
        assert payload[start:start + 8] == struct.pack("<Q", addr)


def test_terminate_puts_nul_before_pointers() -> None:
    """`terminate=True` で書式文字列直後の NUL 以降に書式指定子が残らないこと。"""
    payload = fp.build_payload(
        SAMPLE_32BIT, [GOT_SLOT_ADDRS[0]], first_index=17,
        ptr_offset=COMPACT_PTR_OFFSET, terminate=True,
    )
    nul = payload.index(b"\x00")
    assert b"$hn" not in payload[nul:]


def test_build_payload_rejects_unaligned_ptr_offset() -> None:
    """8 バイト境界でない `ptr_offset` で `ValueError` を送出すること。"""
    with pytest.raises(ValueError):
        fp.build_payload(SAMPLE_32BIT, [GOT_SLOT_ADDRS[0]], first_index=FIRST_ARG_IDX, ptr_offset=97)


def test_build_payload_rejects_overflowing_format_spec() -> None:
    """書式文字列が `ptr_offset` に収まらないとき `ValueError` を送出すること。"""
    with pytest.raises(ValueError):
        fp.build_payload(SAMPLE_32BIT, [GOT_SLOT_ADDRS[0]], first_index=FIRST_ARG_IDX, ptr_offset=8)
