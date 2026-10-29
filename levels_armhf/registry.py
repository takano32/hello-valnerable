"""armhf の段階の台帳。aarch64 / x64 と同じ6項目（`expect` は checksec の実測値）。

いまは Lv1 だけ。armhf はネイティブ実行ができないので、判定はすべて qemu-arm 越しになる。
"""

LEVELS = {
    "Lv1": {
        "mod": "lv01_no_mitigation", "binary": "hello_armhf", "aslr": False,
        "expect": {"relro": "partial", "canary": "no", "nx": "no", "pie": "no"},
        "marker": "PWNED_ARMHF_LV1",
        "desc": "緩和策なし: 260 バイトで lr を奪い、`bx sp` ガジェット経由でスタック上のシェルコードへ",
    },
}

ORDER = ["Lv1"]
