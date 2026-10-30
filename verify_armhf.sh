#!/bin/bash
# armhf（32bit ARM）の段階を回す。ネイティブ実行はできない（この箱の CPU は AArch32
# 非対応で rc=127）ので、必ず qemu-arm 越しになる。判定は終了コードと
# `RESULT: LvN PASS` の二重。
#
#   ./verify_armhf.sh            # 本番（Lv1 は10回の再現性も見る）
#   ./verify_armhf.sh --quick    # 10回の再現性を省く
set -uo pipefail
cd "$(dirname "$0")" || exit 1

PY=/usr/bin/python3
quick=0
[ "${1:-}" = "--quick" ] && quick=1

echo "== ビルド =="
if ! make armhf; then
    echo "ビルドに失敗した（arm-linux-gnueabihf-gcc は入っている？）"
    exit 1
fi
if ! command -v qemu-arm >/dev/null 2>&1; then
    echo "qemu-arm が無い。実行は armhf ネイティブでは不可なので、これが要る"
    exit 1
fi

pass=0
fail=0
LEVELS="1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16"

for lv in $LEVELS; do
    out=$(timeout 120 "$PY" exploit_armhf.py --level="Lv$lv" 2>&1)
    rc=$?
    if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -q "RESULT: Lv$lv PASS"; then
        printf 'PASS Lv%s\n' "$lv"
        pass=$((pass + 1))
    else
        printf 'FAIL Lv%s (rc=%s)\n' "$lv" "$rc"
        printf '%s\n' "$out" | tail -6
        fail=$((fail + 1))
    fi
done

if [ "$quick" -eq 0 ]; then
    echo "== 10回の再現性 =="
    echo "  Lv1  決定論的（毎回同じ）"
    echo "  Lv5  canary のバイトに空白が入ると scanf で切れるので、プロセスごとやり直す"
    echo "  Lv7  canary + 書式文字列で GOT を書く（同じくやり直しが入る）"
    echo "  Lv8  fork サーバの canary 総当たり（乱数なので回数がばらつく）"
    echo "  Lv10 GOT を %s で読む（libc のアドレスに空白が入ると撃ち直す）"
    # 引数なしの10回（速い段階）。Lv8 だけは1回 2〜3 秒かかるので 3 回にとどめる。
    for lv in 1 5 7 10; do
        ok=0
        for _ in $(seq 1 10); do
            if timeout 120 "$PY" exploit_armhf.py --level="Lv$lv" >/dev/null 2>&1; then
                ok=$((ok + 1))
            fi
        done
        printf 'Lv%s 10回: %d/10\n' "$lv" "$ok"
        if [ "$ok" -lt 10 ]; then
            fail=$((fail + 1))
        fi
    done
    ok=0
    for _ in $(seq 1 3); do
        if timeout 180 "$PY" exploit_armhf.py --level="Lv8" >/dev/null 2>&1; then
            ok=$((ok + 1))
        fi
    done
    printf 'Lv8 3回: %d/3\n' "$ok"
    if [ "$ok" -lt 3 ]; then
        fail=$((fail + 1))
    fi
fi

echo "PASS=$pass FAIL=$fail"
exit "$fail"
