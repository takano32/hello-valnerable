#!/bin/bash
# 3アーキの検証を並列で回す（`make verify-all` から呼ぶ）。
#
# 3つは互いに独立（aarch64 ネイティブ / x64 qemu / armhf qemu）なので、直列に並べる理由が
# 無い。ログは .verify-all/<arch>.log に分けて、最後にアーキごとの結果だけ出す。
# 失敗したアーキはログの末尾をその場で表示する（CI のログを掘らずに原因が分かる）。
#
# 使い方:
#   tools/verify_all.sh           # フル（確率系は10回）
#   tools/verify_all.sh --quick   # 確率系を省略
set -u

QUICK="${1:-}"
LOGDIR=".verify-all"
ARCHES="aarch64 x64 armhf"

mkdir -p "$LOGDIR"

declare -A PID

for arch in $ARCHES; do
    case "$arch" in
        aarch64) cmd="./verify.sh" ;;
        x64)     cmd="./verify_x64.sh" ;;
        armhf)   cmd="./verify_armhf.sh" ;;
    esac
    if [ -n "$QUICK" ]; then
        "$cmd" "$QUICK" > "$LOGDIR/$arch.log" 2>&1 &
    else
        "$cmd" > "$LOGDIR/$arch.log" 2>&1 &
    fi
    PID[$arch]=$!
done

fail=0
for arch in $ARCHES; do
    if wait "${PID[$arch]}"; then
        echo "== $arch: OK"
    else
        echo "== $arch: FAILED"
        fail=1
    fi
done

for arch in $ARCHES; do
    if grep -qE 'FAIL=[1-9]|FAILED|Traceback' "$LOGDIR/$arch.log"; then
        echo "--- $arch のログ末尾（$LOGDIR/$arch.log）"
        tail -n 15 "$LOGDIR/$arch.log"
        fail=1
    fi
done

exit "$fail"
