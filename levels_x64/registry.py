"""段階 -> 題材・ASLR・期待する緩和策・判定マーカー・説明（x64）。

`levels_aarch64/registry.py` と同じ項目・同じ並び。キーは表示名。
`aslr` は段階の前提（ASLR を有効にして走らせるか）、`expect` は起動前の `preflight()`
（checksec 照合）が要求する緩和策。`expect` の値は `x64/` のビルド済みバイナリを
`checksec` で実測したもの（`make x64` の後）。ビルドオプションが変わったらここも直す。

`marker` は stdout に出る判定マーカー（verify_x64.sh が終了コードと二重に見る）。
"""

LEVELS = {
    "Lv1": {
        "mod": "lv01_shellcode", "binary": "hello_vuln", "aslr": False,
        "expect": {"relro": "partial", "canary": "no", "nx": "no", "pie": "no"},
        "marker": "uid=",
        "desc": "緩和なし: スタックのコード（jmp rsp）が走る（qemu では execstack が効かない）",
        "skip": "qemu-user は PT_GNU_STACK の実行ビットを見ないので、この箱では実演できない（ネイティブの CI では通る）",
    },
    "Lv2": {
        "mod": "lv02_aslr", "binary": "hello_vuln_aslr", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "no", "pie": "no"},
        "marker": 'PWNED_WITH_ASLR_ON', "desc": 'ASLR 有効。固定アドレスのガジェットで通る',
    },
    "Lv3": {
        "mod": "lv03_nx", "binary": "hello_vuln_nx", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_NX_AND_ASLR",
        "desc": "NX の対照＋その答え（libc に落として ret2libc。Lv2 と同じ題材スクリプト）",
    },
    "Lv4": {
        "mod": "lv04_default_prot", "binary": "hello", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "NO_PWN_ALL_MITIGATIONS_X64", "desc": '既定防御フル。リーク口が無く届かないことの確認',
    },
    "Lv5": {
        "mod": "lv05_fmt_leak", "binary": "hello_fmt", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_FULL_MITIGATION', "desc": '書式文字列でリーク → ret2libc',
    },
    "Lv6": {
        "mod": "lv06_read_leak", "binary": "hello_read", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'PWNED_READ_NOFMT', "desc": 'read の非 NUL 終端でリーク → ret2libc',
    },
    "Lv7": {
        "mod": "lv07_ret2win", "binary": "hello_win", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'SHELL_VIA_RET2WIN', "desc": 'ret2win',
    },
    "Lv8": {
        "mod": "lv08_safe", "binary": "hello_safe", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "SAFE_INPUT_LV8",
        "desc": "番外: scanf(\"%255s\") なら 300/4096 バイトでも 1 回の読み取りは 255 文字（exit 0）",
    },
    "Lv9": {
        # Lv9 だけ aslr を切る。PIE の .bss に 4096 バイト書くと、ASLR 有効時は
        # 未マップ域に届いて SIGSEGV になる（x86_64 ネイティブ CI で実測）。題材の主張は
        # 「.bss だから canary が付かない」なので、ASLR は前提にしない。
        "mod": "lv09_global", "binary": "hello_global", "aslr": False,
        "expect": {"relro": "full", "canary": "no", "nx": "yes", "pie": "yes"},
        "marker": "GLOBAL_NO_CANARY_LV9",
        "desc": "番外: 溢れる先が .bss なら カナリアが付かず、300/4096 バイトでも落ちない",
    },
    "Lv11": {
        "mod": "lv11_rop_chain", "binary": "hello_vuln_nx", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_X64_LV11",
        "desc": "ROP チェーンで引数を積んでから puts を呼び、main へ戻る",
    },
    "Lv12": {
        "mod": "lv12_fmt_write", "binary": "hello_fmt_write", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "FMT_WRITE_LV12",
        "desc": "書式文字列の書き込み側: Full RELRO で GOT は不可 → アプリのデータ(g_flag)を %hn で書く",
    },
    "Lv13": {
        "mod": "lv13_fork_canary", "binary": "hello_fork", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'FORK_CANARY_LV13', "desc": 'fork サーバの canary 総当たり',
    },
    "Lv14": {
        "mod": "lv14_srop", "binary": "hello_srop", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'SROP_EXIT_42', "desc": 'sigframe を復元して exit(42)',
    },
    "Lv15": {
        "mod": "lv15_got_overwrite", "binary": "hello_fmt_lazy", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'GOT_OVERWRITE_LV15', "desc": '部分 RELRO の GOT 書き換え',
    },
    "Lv16": {
        "mod": "lv16_pivot", "binary": "hello_pivot", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'PIVOT_LV16', "desc": 'leave; ret でピボット',
    },
    "Lv17": {
        "mod": "lv17_mprotect", "binary": "hello_mprotect", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": 'PWNED_MPROTECT_X64', "desc": 'mprotect で NX を外す（qemu でも見える Lv1 の代替）',
    },
    "Lv18": {
        "mod": "lv18_pie_partial", "binary": "hello_pie", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "no", "nx": "yes", "pie": "yes"},
        "marker": 'PIE_PARTIAL_LV18', "desc": 'PIE の下位2バイト書き換え（fork サーバ）',
    },
    "Lv19": {
        "mod": "lv19_fmt_read", "binary": "hello_fmt", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": 'ARBITRARY_READ_LV19', "desc": '%s の任意読み出し',
    },
    "Lv20": {
        "mod": "lv20_static_syscall", "binary": "hello_static", "aslr": True,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "no"},
        "marker": 'STATIC_SYSCALL_LV20', "desc": '静的リンク・syscall 直叩き',
    },
    "Lv21": {
        "mod": "lv21_dlresolve", "binary": "hello_dl", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "DLRESOLVE_LV21", "desc": "ret2dlresolve",
    },
    "Lv22": {
        "mod": "lv22_fortify", "binary": "hello_fmt_fortify", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes",
                   "fortify_source": "yes"},
        "marker": "FORTIFY_WRITE_BLOCKED_X64",
        "desc": "FORTIFY_SOURCE: 素の %p 連打は通るが、位置指定 %N$ と %hn の書き込みは abort",
    },
    "Lv23": {
        "mod": "lv23_int_index", "binary": "hello_idx", "aslr": True,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "PWNED_IDX_X64_LV23",
        "desc": "範囲検査の無い添字（CWE-129）: 相対インデックスは PIE のベースを打ち消す。未解決 GOT を書き換える",
    },
}

# 実行順。**講義番号順（Lv1…Lv23）で、verify_x64.sh の教育順とは違う**
# （verify_x64.sh は Lv17→Lv14 のように前提の順で回す。`--all` は番号順）。
# 並びは講義番号（lessons.py）の順。x64 は Lv10（ret2libc）と Lv11（ROP チェーン）を
# 独立段階にせず、Lv3/Lv5（ret2libc）と Lv20（ROP で syscall）で兼ねている。
# 講義10（ret2libc）は Lv3 が兼ねる（x64 は NX の対照と ret2libc が同じ題材の同じ手順）
# 講義10（ret2libc）は Lv3 が兼ねる（ret2plt で自分で漏らす段階は、題材が入力を echo する
# ため出力の切り分けができず、偽陽性になったので撤回した。付録C 参照）
ORDER = ["Lv1", "Lv2", "Lv3", "Lv4", "Lv5", "Lv6", "Lv7", "Lv8", "Lv9",
         "Lv11", "Lv12", "Lv13", "Lv14", "Lv15", "Lv16", "Lv17", "Lv18", "Lv19",
         "Lv20", "Lv21", "Lv22", "Lv23"]
