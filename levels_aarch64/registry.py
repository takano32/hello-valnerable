"""段階 -> 題材・ASLR・期待する緩和策・判定マーカー・説明（aarch64）。

`levels_x64/registry.py` と同じ項目・同じ並び。キーは表示名（`"Lv1"` …）。
`aslr` と `expect` は起動前の `preflight()`（checksec 照合）に使う。
`marker` は stdout に出る判定マーカー（`verify.sh` が段階ごとに一意な文字列として要求する）。
段階が内部で照合する文字列もこの値を使う（2026-10-31 に段階ごとへ分割。`tests/test_markers_unique.py`）。
各段階（確認・対照段階を含む）が非空の一意 `marker` を持つ。
"""

LEVELS = {
    "Lv1": {
        "mod": "lv01_no_mitigation", "binary": "hello_aarch64", "aslr": False,
        "expect": {"relro": "partial", "canary": "no", "nx": "no", "pie": "no"},
        "marker": 'PWNED_AARCH64_LV1', "desc": '緩和策なし・ASLR 無効。固定ガジェットで一撃',
    },
    "Lv2": {
        "mod": "lv02_aslr", "binary": "hello_aarch64", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "no", "pie": "no"},
        "marker": 'PWNED_AARCH64_LV2', "desc": 'ASLR 有効。それでも No PIE なら固定アドレスで届く（PIE との対照つき）',
    },
    "Lv3": {
        "mod": "lv03_nx", "binary": "hello_aarch64_nx", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'PWNED_AARCH64_LV3', "desc": 'NX 有効。ガジェット経由は通るが、スタック上のコードは NX が止める（対照つき）',
    },
    "Lv4": {
        "mod": "lv04_default_prot", "binary": "hello_aarch64_prot", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "NO_PWN_ALL_MITIGATIONS_AARCH64", "desc": '既定防御（Canary/PIE/NX）。リーク口が無く届かないことの確認',
    },
    "Lv5": {
        "mod": "lv05_fmt_leak", "binary": "hello_aarch64_fmt", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_AARCH64_LV5', "desc": '書式文字列で canary と PIE を漏らして陥落',
    },
    "Lv6": {
        "mod": "lv06_read_leak", "binary": "hello_aarch64_read", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_AARCH64_LV6', "desc": 'read() の非 NUL 終端でカナリアを戻し、x30 から PIE を漏らす',
    },
    "Lv7": {
        "mod": "lv07_ret2win", "binary": "hello_aarch64_win", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'PWNED_RET2WIN_AARCH64', "desc": '番外: win() をリターンアドレス経由で呼ぶ',
    },
    "Lv8": {
        "mod": "lv08_safe_version", "binary": "hello_aarch64_safe", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "SAFE_INPUT_AARCH64", "desc": '番外: scanf("%255s") の正しい書き方では溢れない',
    },
    "Lv9": {
        "mod": "lv09_global_buf", "binary": "hello_aarch64_global", "aslr": True,
        "expect": {"relro": "full", "canary": "no", "nx": "yes", "pie": "yes"},
        "marker": "GLOBAL_NO_CANARY_AARCH64", "desc": '番外: グローバル配列にはカナリアが付かない',
    },
    "Lv10": {
        "mod": "lv10_ret2libc", "binary": "hello_aarch64_read", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_LIBC_AARCH64_LV10', "desc": 'read() リークから libc に落として system(cmd)',
    },
    "Lv11": {
        "mod": "lv11_rop_chain", "binary": "hello_aarch64_nx", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'PWNED_ROP_AARCH64_LV11', "desc": 'ROP チェーンを繋いで execve を組み立てる',
    },
    "Lv12": {
        "mod": "lv12_fmt_write", "binary": "hello_aarch64_fmt", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_AARCH64_LV12', "desc": '書式文字列の書き込み側。%hn で戻り先を書き換える（GOT は Full RELRO で不可）',
    },
    "Lv13": {
        "mod": "lv13_fork_canary", "binary": "hello_aarch64_fork", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "FORK_CANARY_AARCH64", "desc": 'fork サーバの canary 総当たり（fork で値が変わらない）',
    },
    "Lv14": {
        "mod": "lv14_srop", "binary": "hello_aarch64_big", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_ROP_AARCH64_LV14', "desc": 'SROP。rt_sigreturn で全レジスタを復元して execve',
    },
    "Lv15": {
        "mod": "lv15_got_overwrite", "binary": "hello_aarch64_fmt_lazy", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_AARCH64_LV15', "desc": '部分 RELRO の printf@got を system に差し替える',
    },
    "Lv16": {
        "mod": "lv16_pivot", "binary": "hello_aarch64_pivot", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'PWNED_ROP_AARCH64_LV16', "desc": '壊した x29 を outer の mov sp, x29 に食わせるピボット',
    },
    "Lv17": {
        "mod": "lv17_mprotect", "binary": "hello_aarch64_read", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_MPROTECT_AARCH64', "desc": 'mprotect で NX を外してスタックを実行する',
    },
    "Lv18": {
        "mod": "lv18_pie_partial", "binary": "hello_aarch64_piebrute", "aslr": True,
        "expect": {"relro": "full", "canary": "no", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_PIE_AARCH64', "desc": 'PIE の下位2バイト書き換え（fork サーバで同一ベースのまま）',
    },
    "Lv19": {
        "mod": "lv19_fmt_read", "binary": "hello_aarch64_fmt", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "PWNED_FMT_READ_AARCH64", "desc": '%s による任意読み出し',
    },
    "Lv20": {
        "mod": "lv20_static_syscall", "binary": "hello_aarch64_static", "aslr": True,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "no"},
        "marker": 'PWNED_STATIC_AARCH64', "desc": '静的リンクで libc 無し。syscall を直に組む',
    },
    "Lv21": {
        "mod": "lv21_dlresolve", "binary": "hello_aarch64_dl", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'PWNED_DLRESOLVE_AARCH64', "desc": "ret2dlresolve（libc を漏らさずに system を解決）",
    },
    "Lv22": {
        "mod": "lv22_fortify", "binary": "hello_aarch64_fmt_fortify", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes",
                   "fortify_source": "yes"},
        "marker": 'FORTIFY_WRITE_BLOCKED_AARCH64',
        "desc": "FORTIFY_SOURCE: 素の %p 連打は通るが、位置指定 %N$ と %hn の書き込みは abort",
    },
    "Lv23": {
        "mod": "lv23_int_index", "binary": "hello_aarch64_idx", "aslr": True,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_IDX_AARCH64_LV23',
        "desc": "範囲検査の無い添字（CWE-129）: 相対インデックスは PIE のベースを打ち消す。未解決 GOT の下位バイトを書き換える",
    },
}

# 段階の並び。x64 / armhf と同じく `ORDER` として公開する（`tools/list_stages.py` が
# 3アーキを同じ形で引けるようにするため。以前は aarch64 だけ LEVELS の挿入順だった）。
ORDER = sorted(LEVELS, key=lambda k: int(k[2:]))
