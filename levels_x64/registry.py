"""段階 -> 題材・モジュール・判定マーカー・説明（x64）。

`levels_aarch64/registry.py` と同じ項目・同じ並び。キーは表示名。
`binary` は `x64/` にクロスビルドした題材、`marker` は stdout に出る判定マーカー
（verify_x64.sh が終了コードと二重に見る）。`aslr` と `expect` は aarch64 側では
起動前の checksec 照合に使うが、x64 側はまだ入れていないので None。
"""

LEVELS = {
    "Lv1": {
        "mod": "lv01_shellcode", "binary": "hello_vuln", "aslr": None,
        "expect": None,
        "marker": "uid=", "desc": "緩和なし。スタックのシェルコードで /bin/sh（qemu では SKIP）",
    },
    "Lv2": {
        "mod": "lv02_aslr", "binary": "hello_vuln_aslr", "aslr": None,
        "expect": None,
        "marker": "PWNED_WITH_ASLR_ON", "desc": "ASLR 有効。固定アドレスのガジェットで通る",
    },
    "Lv3": {
        "mod": "lv02_aslr", "binary": "hello_vuln_nx", "aslr": None,
        "expect": None,
        "marker": "PWNED", "desc": "NX 有効。libc に落として ret2libc（Lv2 と同じ題材スクリプト）",
    },
    "Lv4": {
        "mod": "lv04_default_prot", "binary": "hello", "aslr": None,
        "expect": None,
        "marker": "シェルには到達できない", "desc": "既定防御フル。リーク口が無く届かないことの確認",
    },
    "Lv5": {
        "mod": "lv05_fmt_leak", "binary": "hello_fmt", "aslr": None,
        "expect": None,
        "marker": "PWNED_FULL_MITIGATION", "desc": "書式文字列でリーク → ret2libc",
    },
    "Lv6": {
        "mod": "lv06_read_leak", "binary": "hello_read", "aslr": None,
        "expect": None,
        "marker": "PWNED_READ_NOFMT", "desc": "read の非 NUL 終端でリーク → ret2libc",
    },
    "Lv7": {
        "mod": "lv07_ret2win", "binary": "hello_win", "aslr": None,
        "expect": None,
        "marker": "SHELL_VIA_RET2WIN", "desc": "ret2win",
    },
    "Lv1b": {
        "mod": "lv01b_mprotect", "binary": "hello_mprotect", "aslr": None,
        "expect": None,
        "marker": "PWNED_MPROTECT_X64", "desc": "mprotect で NX を外す（qemu でも見える Lv1 の代替）",
    },
    "SROP": {
        "mod": "srop_sigreturn", "binary": "hello_srop", "aslr": None,
        "expect": None,
        "marker": "SROP_EXIT_42", "desc": "sigframe を復元して exit(42)",
    },
    "Lv13": {
        "mod": "lv13_fork_canary", "binary": "hello_fork", "aslr": None,
        "expect": None,
        "marker": "FORK_CANARY_LV13", "desc": "fork サーバの canary 総当たり",
    },
    "Lv15": {
        "mod": "lv15_got_overwrite", "binary": "hello_fmt_lazy", "aslr": None,
        "expect": None,
        "marker": "GOT_OVERWRITE_LV15", "desc": "部分 RELRO の GOT 書き換え",
    },
    "Lv16": {
        "mod": "lv16_pivot", "binary": "hello_pivot", "aslr": None,
        "expect": None,
        "marker": "PIVOT_LV16", "desc": "leave; ret でピボット",
    },
    "Lv18": {
        "mod": "lv18_pie_partial", "binary": "hello_pie", "aslr": None,
        "expect": None,
        "marker": "PIE_PARTIAL_LV18", "desc": "PIE の下位2バイト書き換え（fork サーバ）",
    },
    "Lv19": {
        "mod": "lv19_fmt_read", "binary": "hello_fmt", "aslr": None,
        "expect": None,
        "marker": "ARBITRARY_READ_LV19", "desc": "%s の任意読み出し",
    },
    "Lv20": {
        "mod": "lv20_static_syscall", "binary": "hello_static", "aslr": None,
        "expect": None,
        "marker": "STATIC_SYSCALL_LV20", "desc": "静的リンク・syscall 直叩き",
    },
    "Lv21": {
        "mod": "lv21_dlresolve", "binary": "hello_dl", "aslr": None,
        "expect": None,
        "marker": "DLRESOLVE_LV21", "desc": "ret2dlresolve",
    },
}

# 実行順（verify_x64.sh と同じ並び）
ORDER = ["Lv1", "Lv2", "Lv3", "Lv4", "Lv5", "Lv6", "Lv7", "Lv1b", "SROP",
         "Lv15", "Lv19", "Lv20", "Lv16", "Lv21", "Lv13", "Lv18"]
