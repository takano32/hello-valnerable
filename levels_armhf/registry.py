"""armhf の段階の台帳。aarch64 / x64 と同じ6項目（`expect` は checksec の実測値）。

Lv1〜Lv22 の22段階（Lv14 / Lv18 / Lv21 は理由つき SKIP）。armhf はネイティブ実行ができないので、検証はすべて qemu-arm 越しになる。
"""

LEVELS = {
    "Lv1": {
        "mod": "lv01_no_mitigation", "binary": "hello_armhf", "aslr": False,
        "flaky": 10,
        "expect": {"relro": "partial", "canary": "no", "nx": "no", "pie": "no"},
        "marker": "PWNED_ARMHF_LV1",
        "desc": "緩和策なし: 260 バイトで lr を奪い、`bx sp` ガジェット経由でスタック上のシェルコードへ",
    },
    "Lv2": {
        "mod": "lv02_pie_contrast", "binary": "hello_armhf_aslr", "aslr": True,
        "expect": {"relro": "full", "canary": "no", "nx": "no", "pie": "yes"},
        "marker": "PWNED_ARMHF_LV2",
        "desc": "PIE: 同じ固定アドレスは No PIE では当たり、PIE では外れる（qemu はゲスト ASLR を効かせない）",
    },
    "Lv3": {
        "mod": "lv03_nx_contrast", "binary": "hello_armhf_nx", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV3",
        "desc": "NX: execstack なら走るスタックのシェルコードが、NX では同じペイロードで止まる",
    },
    "Lv10": {
        "mod": "lv10_ret2libc", "binary": "hello_armhf_read", "aslr": False,
        "flaky": 10,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV10",
        "desc": "ret2libc: read 版の題材で libc の `pop {r0, r4, pc}` から puts('/bin/sh') を呼ぶ（NX 回避）",
    },
    "Lv4": {
        "mod": "lv04_default_defenses", "binary": "hello_armhf_prot", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "NO_PWN_ARMHF_LV4",
        "desc": "既定の防御（canary+PIE+NX+Full RELRO）では Lv1 の手が通らない（canary で abort）",
    },
    "Lv5": {
        "mod": "lv05_fmt_leak", "binary": "hello_armhf_fmt", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "PWNED_ARMHF_LV5",
        "desc": "書式文字列で canary（69番目）と PIE 戻り先（71番目）を漏らし、win へ戻す",
    },
    "Lv6": {
        "mod": "lv06_read_leak", "binary": "hello_armhf_read_def", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "PWNED_ARMHF_LV6",
        "desc": "入力が read だと NUL 終端しない: 256 で止まる → 1 バイト潰すと canary の残りが漏れる",
    },
    "Lv12": {
        "mod": "lv12_fmt_write", "binary": "hello_armhf_fmt_write", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV12",
        "desc": "書式文字列の書き込みでアプリのデータ(g_flag)を %hn で書き換える（Full RELRO で GOT は不可）",
    },
    "Lv13": {
        "mod": "lv13_fork_canary", "binary": "hello_armhf_fork", "aslr": True,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV13",
        "desc": "fork サーバの canary を1バイトずつ総当たり（32bit は3バイト×平均128回）",
    },
    "Lv11": {
        "mod": "lv11_rop_chain", "binary": "hello_armhf_read", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV11",
        "desc": "ROP チェーンで引数を積んでから libc の puts を呼ぶ（Lv10 は system 直呼び）",
    },
    "Lv20": {
        "mod": "lv20_static_syscall", "binary": "hello_armhf_static", "aslr": False,
        # canary は aarch64 / x64 の静的リンク段階と同じく "yes"。libc.a を静的に
        # リンクした副作用で __stack_chk_fail が見えるため（題材の関数には入っていない）。
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV20",
        "desc": "静的リンク（libc.so 無し）で write を syscall 直叩きする",
    },
    "Lv19": {
        "mod": "lv19_fmt_read", "binary": "hello_armhf_fmt_lazy", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV19",
        "desc": "`%s` で GOT を読み、libc のベースを出す（maps と一致するか検算）",
    },
    "Lv15": {
        "mod": "lv15_got_overwrite", "binary": "hello_armhf_fmt_lazy", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV15",
        "desc": "部分 RELRO の GOT を %hn で書き換えて printf を system にする",
    },
    "Lv8": {
        "mod": "lv08_safe", "binary": "hello_armhf_safe", "aslr": True,
        "flaky": 3,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "SAFE_INPUT_ARMHF_LV8",
        "desc": "番外: `%255s` なら 300/4096 バイトでも 255 文字で切り詰められて溢れない",
    },
    "Lv9": {
        "mod": "lv09_global", "binary": "hello_armhf_global", "aslr": True,
        "expect": {"relro": "full", "canary": "no", "nx": "yes", "pie": "yes"},
        "marker": "GLOBAL_NO_CANARY_ARMHF_LV9",
        "desc": "番外: 溢れる先が .bss のグローバルなら、300/4096 バイトでも落ちない（exit 0）",
    },
    "Lv7": {
        "mod": "lv07_ret2win", "binary": "hello_armhf_win", "aslr": True,
        "flaky": 10,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV7",
        "desc": "番外: canary 無し・No PIE なら、戻り先を win() に置くだけで勝てる（offset 264）",
    },
    "Lv22": {
        "mod": "lv22_fortify", "binary": "hello_armhf_fmt_fortify", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes",
                   "fortify_source": "yes"},
        "marker": "PWNED_ARMHF_LV22",
        "desc": "FORTIFY_SOURCE: 素の %p 連打は通るが、位置指定 %N$ と %n の書き込みは abort",
    },
    "Lv17": {
        "mod": "lv17_mprotect", "binary": "hello_armhf_nx", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV17",
        "desc": "NX を ROP で mprotect(スタックのページ, RWX) してから、スタック上のコードを走らせる",
    },
    "Lv16": {
        "mod": "lv16_pivot", "binary": "hello_armhf_pivot", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "PWNED_ARMHF_LV16",
        "desc": "保存 lr を奪って sp を .bss の2段目チェーンへ移す（_dl_fixup 用に 4KB 確保）",
    },
    # 以下3件は「この環境では実演できない」ことを実測で確かめる段階（理由つき SKIP）。
    # 講義としては aarch64/x64 側にあり、armhf では qemu か題材のリンカ配置が邪魔をする。
    "Lv14": {
        "mod": "lv14_srop_blocked", "binary": "hello_armhf_win", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "SKIP_SROP_ARMHF",
        "desc": "SROP: qemu-arm が rt_sigreturn を自分で処理するため実演不可（errno=513 を実測）",
        "skip": "qemu-arm が rt_sigreturn を自分で処理し、積んだ rt_sigframe を読まない",
    },
    "Lv18": {
        "mod": "lv18_pie_partial_blocked", "binary": "hello_armhf_fmt", "aslr": True,
        "expect": {"relro": "full", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "SKIP_PIE_PARTIAL_ARMHF",
        "desc": "PIE 部分書き換え: qemu-arm はベース固定なので総当たりが成立しない（3回同値を実測）",
        "skip": "qemu-arm はゲストの PIE ベースを固定するため、下位2バイトの総当たりが成立しない",
    },
    "Lv21": {
        "mod": "lv21_dlresolve_blocked", "binary": "hello_armhf_pivot", "aslr": True,
        "expect": {"relro": "partial", "canary": "no", "nx": "yes", "pie": "no"},
        "marker": "SKIP_DLRESOLVE_ARMHF",
        "desc": "ret2dlresolve: .rel.plt と .bss が約130KB 離れており reloc_arg が届かない（SIGSEGV を実測）",
        "skip": ".rel.plt と .bss が約130KB 離れており、32bit の reloc_arg では _dl_fixup が辿れない",
    },
    "Lv23": {
        "mod": "lv23_int_index", "binary": "hello_armhf_idx", "aslr": True,
        "expect": {"relro": "partial", "canary": "yes", "nx": "yes", "pie": "yes"},
        "marker": "PWNED_IDX_ARMHF_LV23",
        "desc": "範囲検査の無い添字（CWE-129）: 相対インデックスは PIE のベースを打ち消す。未解決 GOT を書き換える",
    },
}

ORDER = ["Lv1", "Lv2", "Lv3", "Lv4", "Lv5", "Lv6", "Lv7", "Lv8", "Lv9", "Lv10",
         "Lv11", "Lv12", "Lv13", "Lv14", "Lv15", "Lv16", "Lv17", "Lv18", "Lv19", "Lv20",
         "Lv21", "Lv22", "Lv23"]
