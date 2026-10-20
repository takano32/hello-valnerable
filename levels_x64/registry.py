"""x64 の段階 -> (モジュール名, 判定マーカー, 説明)。

マーカーは「その段階が本当に成功したときだけ出る文字列」。検証スクリプトは
終了コードとこのマーカーの両方を見る（片方だけだと echo に拾われて偽陽性になる）。
"""

LEVELS = {
    "Lv1":  ("shellcode", "uid=",                    "緩和なし。スタックのシェルコードで /bin/sh（qemu では SKIP）"),
    "Lv2":  ("aslr",      "PWNED_WITH_ASLR_ON",      "ASLR 有効。固定アドレスのガジェットで通る"),
    "Lv3":  ("aslr",      "PWNED",                   "NX 有効。libc に落として ret2libc"),
    "Lv4":  ("default",   "シェルには到達できない",    "既定防御フル。リーク口が無く届かないことの確認"),
    "Lv5":  ("fmt",       "PWNED_FULL_MITIGATION",   "書式文字列でリーク → ret2libc"),
    "Lv6":  ("read",      "PWNED_READ_NOFMT",        "read の非 NUL 終端でリーク → ret2libc"),
    "Lv7":  ("win",       "SHELL_VIA_RET2WIN",       "ret2win"),
    "Lv1b": ("mprotect",  "PWNED_MPROTECT_X64",      "mprotect で NX を外す（qemu でも見える Lv1 の代替）"),
    "SROP": ("srop",      "SROP_EXIT_42",            "sigframe を復元して exit(42)"),
    "Lv13": ("fork",      "FORK_CANARY_LV13",        "fork サーバの canary 総当たり"),
    "Lv15": ("fmt_lazy",  "GOT_OVERWRITE_LV15",      "部分 RELRO の GOT 書き換え"),
    "Lv16": ("pivot",     "PIVOT_LV16",              "leave; ret でピボット"),
    "Lv18": ("pie",       "PIE_PARTIAL_LV18",        "PIE の下位2バイト書き換え（fork サーバ）"),
    "Lv19": ("fmt_read",  "ARBITRARY_READ_LV19",     "%s の任意読み出し"),
    "Lv20": ("static",    "STATIC_SYSCALL_LV20",     "静的リンク・syscall 直叩き"),
    "Lv21": ("dl",        "DLRESOLVE_LV21",          "ret2dlresolve"),
}

# 実行順（verify_x64.sh と同じ並び）
ORDER = ["Lv1", "Lv2", "Lv3", "Lv4", "Lv5", "Lv6", "Lv7", "Lv1b", "SROP",
         "Lv15", "Lv19", "Lv20", "Lv16", "Lv21", "Lv13", "Lv18"]
