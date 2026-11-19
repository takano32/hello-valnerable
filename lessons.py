#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""3アーキ共通の「講義番号」と、各アーキの段階 ID の対応表。

各アーキの段階番号はアーキごとに独立して振ってあるので、**同じ番号が別の講義**を指す場合がある
（たとえば aarch64/armhf の Lv10 は ret2libc だが x64 では Lv3 が兼ねる。以前は armhf Lv15 も
別講義だったが、現在は Lv15=GOT 書き換え・Lv22=FORTIFY など全3アーキで揃えてある）。ここでは講義の並びを
1本に決めて、アーキを横に並べる。**そのアーキに無い講義は `None`**（表では `—`）にして、
不足が一目で分かるようにする。

新しい段階を足したら、ここにも 1 行足す（`make list` と README の表がこれを見る）。
`tests/test_lessons.py` が「登録した段階が全部ここに出ているか」「ここに書いた ID が
実在するか」を両方向で見張る。
"""

# (講義の見出し, {"aarch64": ID, "x64": ID, "armhf": ID})。値が None のアーキは未実装。
LESSONS = [
    ("緩和なし・スタックのコードが走る",        {"aarch64": "Lv1",  "x64": "Lv1",  "armhf": "Lv1"}),
    ("PIE / ASLR の対照",                       {"aarch64": "Lv2",  "x64": "Lv2",  "armhf": "Lv2"}),
    ("NX の対照（同じペイロードで止まる）",      {"aarch64": "Lv3",  "x64": "Lv3",  "armhf": "Lv3"}),
    ("既定防御で届かないことの確認（陰性対照）",   {"aarch64": "Lv4",  "x64": "Lv4",  "armhf": "Lv4"}),
    ("書式文字列でリーク",                       {"aarch64": "Lv5",  "x64": "Lv5",  "armhf": "Lv5"}),
    ("read() は NUL 終端しない",                 {"aarch64": "Lv6",  "x64": "Lv6",  "armhf": "Lv6"}),
    ("ret2win（リーク不要）",                    {"aarch64": "Lv7",  "x64": "Lv7",  "armhf": "Lv7"}),
    ("正しい書き方（%255s）",                    {"aarch64": "Lv8",  "x64": "Lv8",  "armhf": "Lv8"}),
    ("グローバル配列にはカナリアが付かない",      {"aarch64": "Lv9",  "x64": "Lv9",  "armhf": "Lv9"}),
    ("ret2libc",                                 {"aarch64": "Lv10", "x64": "Lv3",  "armhf": "Lv10"}),
    ("ROP チェーンで引数を積む（syscall / 関数）", {"aarch64": "Lv11", "x64": "Lv11", "armhf": "Lv11"}),
    ("書式文字列の書き込み（%hn）",              {"aarch64": "Lv12", "x64": "Lv12", "armhf": "Lv12"}),
    ("fork サーバの canary 総当たり",            {"aarch64": "Lv13", "x64": "Lv13", "armhf": "Lv13"}),
    ("SROP（rt_sigreturn）",                     {"aarch64": "Lv14", "x64": "Lv14", "armhf": "Lv14"}),
    ("部分 RELRO の GOT 書き換え",               {"aarch64": "Lv15", "x64": "Lv15", "armhf": "Lv15"}),
    ("フレームを壊してピボット",                 {"aarch64": "Lv16", "x64": "Lv16", "armhf": "Lv16"}),
    ("mprotect で NX を外す",                    {"aarch64": "Lv17", "x64": "Lv17", "armhf": "Lv17"}),
    ("PIE の下位バイト書き換え",                 {"aarch64": "Lv18", "x64": "Lv18", "armhf": "Lv18"}),
    ("%s で任意読み出し",                        {"aarch64": "Lv19", "x64": "Lv19", "armhf": "Lv19"}),
    ("静的リンクで libc 無し",                   {"aarch64": "Lv20", "x64": "Lv20", "armhf": "Lv20"}),
    ("ret2dlresolve",                            {"aarch64": "Lv21", "x64": "Lv21", "armhf": "Lv21"}),
    ("FORTIFY_SOURCE",                           {"aarch64": "Lv22", "x64": "Lv22", "armhf": "Lv22"}),
    ("範囲検査の無い添字（CWE-129）",              {"aarch64": "Lv23", "x64": "Lv23", "armhf": "Lv23"}),
]

ARCHS = ("aarch64", "x64", "armhf")

# 単一アーキのみに実験段階を追加する場合に、意図的な未実装セル `(講義見出し, arch)` を
# 宣言する集合（既定は空＝全講義3アーキ揃いを要求。T403）。
ALLOW_GAPS: set[tuple[str, str]] = set()


def gaps(include_allowed: bool = False):
    """未実装の (講義, アーキ) を返す（`include_allowed=False` なら `ALLOW_GAPS` を除外）。"""
    all_gaps = [(name, arch) for name, row in LESSONS for arch in ARCHS if row.get(arch) is None]
    if include_allowed:
        return all_gaps
    return [item for item in all_gaps if item not in ALLOW_GAPS]


if __name__ == "__main__":
    for name, row in LESSONS:
        cells = "  ".join(f"{arch}:{row.get(arch) or '—':<5}" for arch in ARCHS)
        print(f"{name:<34} {cells}")
    print()
    for name, arch in gaps():
        print(f"未実装: {arch} の「{name}」")
