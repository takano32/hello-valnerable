#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""fmtpayload のテスト。

回帰させたくないのは2点。

1. `%hn` が書き込む値が、狙った 2 バイトと一致すること（累計文字数の計算）
2. delta が 0 のときに `%0c` を出さないこと（`%0c` は 1 文字出力してカウンタがずれる）
"""
import struct

import pytest

import fmtpayload as fp


def test_halves():
    assert fp.halves_of(0xDEADBEEF, 4) == [0xBEEF, 0xDEAD, 0, 0]


def test_ladder_is_monotonic():
    steps = fp.ladder(0x0000_7F00_1234, 3)
    targets = [t for _i, t, _d in steps]
    assert targets == sorted(targets)
    # delta の累計が target に一致する
    cur = 0
    for _i, t, d in steps:
        cur += d
        assert cur == t


def test_written_values_match_halves():
    value = 0xE642_62A5_C560
    payload = fp.build_payload(value, [0x404010, 0x404012, 0x404014, 0x404016], first_index=18)
    got = {idx: v for idx, v in fp.written_values(payload)}
    halves = fp.halves_of(value, 4)
    for i, half in enumerate(halves):
        assert got[18 + i] == half


def test_no_zero_width_c():
    # ハーフに 0 が混じる値（0x00010000 → [0, 1, 0, 0]）
    payload = fp.build_payload(0x0001_0000, [0x404010, 0x404012, 0x404014], first_index=18)
    assert b"%0c" not in payload
    assert b"%$" not in payload


def test_pointers_at_offset():
    addrs = [0x404010, 0x404012, 0x404014]
    payload = fp.build_payload(0x41424344, addrs, first_index=18, ptr_offset=96)
    assert len(payload) == 96 + 8 * len(addrs)
    for i, a in enumerate(addrs):
        assert payload[96 + 8 * i:96 + 8 * i + 8] == struct.pack("<Q", a)


def test_terminate_puts_nul_after_spec():
    payload = fp.build_payload(0x41424344, [0x404010], first_index=17,
                               ptr_offset=64, terminate=True)
    # 書式の直後（最初の NUL）より後ろに書式指定子が無い
    nul = payload.index(b"\x00")
    assert b"$hn" not in payload[nul:]


def test_offset_must_be_aligned():
    with pytest.raises(ValueError):
        fp.build_payload(0x41424344, [0x404010], first_index=18, ptr_offset=97)


def test_spec_too_long():
    with pytest.raises(ValueError):
        fp.build_payload(0x41424344, [0x404010], first_index=18, ptr_offset=8)
