#!/bin/bash
# armhf（32bit ARM）の段階を回す。ネイティブ実行はできない（この箱の CPU は AArch32
# 非対応で rc=127）ので、必ず qemu-arm 越しになる。判定は終了コードと
# `RESULT: LvN PASS` の二重。
#
#   ./verify_armhf.sh            # 本番（Lv1 は10回の再現性も見る）
#   ./verify_armhf.sh --quick    # 10回の再現性を省く
set -uo pipefail
cd "$(dirname "$0")" || exit 1

# 段階は「落ちること」が期待の場面が多い（SIGSEGV を意図的に起こす）。core を残すと
# 1本あたり 11MB が積み上がる（実測: 782 本 ＝ 7.3GB）ので、このスクリプト配下では切る。
ulimit -c 0

PY=/usr/bin/python3
# 失敗時に artifact として拾えるよう、段階の出力を固定パスに残す。
LOGDIR=${LOGDIR:-/tmp/hello-verify-armhf}
mkdir -p "$LOGDIR"
quick=0
repeat=1
prev=""
for a in "$@"; do
    [ "$a" = "--quick" ] && quick=1
    [ "$prev" = "--repeat" ] && repeat="$a"
    prev="$a"
done
case "$repeat" in
    ''|*[!0-9]*|0) echo "usage: $0 [--quick] [--repeat N]（N は 1 以上の整数）" >&2; exit 2 ;;
esac
[ "$repeat" -gt 1 ] && echo "[repeat] 全段階を $repeat 回ずつ回す"
[ "$quick" -eq 1 ] && echo "[quick] 10回の再現性は省略"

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
skip=0
LEVELS="1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23"

for lv in $LEVELS; do
    # 判定マーカーは台帳（levels_armhf/registry.py）が正。`RESULT:` 行だけで判定すると、
    # 題材が入力を echo する段階で偽陽性になり得るので、台帳の marker も要求する。
    # SKIP_ で始まる marker は「実演できないことの確認」なので出力には出ない（要求しない）。
    marker=$("$PY" -c "from levels_armhf import LEVELS; print(LEVELS['Lv$lv']['marker'] or '')" 2>/dev/null)
    # marker が空だと grep が常に偽になり、RESULT 行だけで判定したのと同じになる。
    # 台帳から何も取れないのは異常なので FAIL（SKIP_ の除外より先に見る）。
    if [ -z "$marker" ]; then
        printf 'FAIL Lv%s (台帳から marker を取れない)\n' "$lv"
        fail=$((fail + 1))
        continue
    fi
    case "$marker" in SKIP_*) marker="" ;; esac
    i=1
    ok=1
    while [ "$i" -le "$repeat" ]; do
        out=$(timeout 120 "$PY" exploit_armhf.py --level="Lv$lv" 2>&1)
        rc=$?
        printf '%s\n' "$out" > "$LOGDIR/Lv$lv.log"
        # SKIP は「この環境では実演できないことを実測で確かめた」段階なので、通った扱いにする
        if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qE "RESULT: Lv$lv (PASS|SKIP)" &&
           printf '%s' "$out" | grep -qF -- "$marker"; then
            :
        else
            ok=0
            break
        fi
        i=$((i + 1))
    done
    if [ "$ok" -eq 1 ]; then
        if printf '%s' "$out" | grep -q "RESULT: Lv$lv SKIP"; then
            printf 'SKIP Lv%s  %s\n' "$lv" "$(printf '%s' "$out" | grep -o 'SKIP  (.*)' | head -1)"
            skip=$((skip + 1))
            continue
        fi
        if [ "$repeat" -gt 1 ]; then
            printf 'PASS Lv%s (%s 回とも)\n' "$lv" "$repeat"
        else
            printf 'PASS Lv%s\n' "$lv"
        fi
        pass=$((pass + 1))
    else
        printf 'FAIL Lv%s (rc=%s, %s 回目, %s)\n' "$lv" "$rc" "$i" "$LOGDIR/Lv$lv.log"
        printf '%s\n' "$out" | tail -6
        fail=$((fail + 1))
    fi
done

if [ "$quick" -eq 0 ]; then
    echo "== 10回の再現性 =="
    echo "  Lv1  決定論的（毎回同じ）"
    echo "  Lv5  書式文字列のリーク。canary のバイトに空白が入ると scanf で切れるので、プロセスごとやり直す"
    echo "  Lv7  番外 ret2win。canary も PIE も無いので決定的なはずだが、念のため集計する"
    echo "  Lv8  番外 safe。%255s で切り詰められるので溢れない（3 回だけ）"
    echo "  Lv10 ret2libc。libc のアドレスに空白が入ると撃ち直すので回数がばらつく"
    # 引数なしの10回（速い段階）。Lv8 だけは1回 2〜3 秒かかるので 3 回にとどめる。
    for lv in 1 5 7 10; do
        marker=$("$PY" -c "from levels_armhf import LEVELS; print(LEVELS['Lv$lv']['marker'] or '')" 2>/dev/null)
        if [ -z "$marker" ]; then
            printf 'FAIL Lv%s (台帳から marker を取れない)\n' "$lv"
            fail=$((fail + 1))
            continue
        fi
        ok=0
        n=0
        for _ in $(seq 1 10); do
            n=$((n + 1))
            out=$(timeout 120 "$PY" exploit_armhf.py --level="Lv$lv" 2>&1); rc=$?
            # 本判定と同じ条件（rc と marker）。/dev/null に捨てていた頃は
            # marker を出さない退行でも 10/10 になっていた。
            if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qF -- "$marker"; then
                ok=$((ok + 1))
            else
                # 失敗した回のログを残す（T49。次の回で上書きされないように名前を分ける）
                printf '%s\n' "$out" > "$LOGDIR/Lv${lv}_fail_$(date +%H%M%S)_$n.log"
            fi
        done
        printf 'Lv%s 10回: %d/10\n' "$lv" "$ok"
        if [ "$ok" -lt "${MIN_OK:-9}" ]; then
            echo "   失敗した回のログは $LOGDIR/Lv${lv}_fail_*.log に残してある"
            fail=$((fail + 1))
        fi
    done
    marker=$("$PY" -c "from levels_armhf import LEVELS; print(LEVELS['Lv8']['marker'] or '')" 2>/dev/null)
    if [ -z "$marker" ]; then
        printf 'FAIL Lv8 (台帳から marker を取れない)\n'
        fail=$((fail + 1))
        marker="__unreachable__"
    fi
    ok=0
    for _ in $(seq 1 3); do
        out=$(timeout 180 "$PY" exploit_armhf.py --level="Lv8" 2>&1); rc=$?
        if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qF -- "$marker"; then
            ok=$((ok + 1))
        fi
    done
    printf 'Lv8 3回: %d/3\n' "$ok"
    if [ "$ok" -lt 3 ]; then
        fail=$((fail + 1))
    fi
fi

echo "PASS=$pass FAIL=$fail SKIP=$skip"
exit "$fail"
