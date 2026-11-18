#!/bin/bash
# 3アーキの検証を並列で回す（`make verify-all` から呼ぶ）。
#
# 3つは互いに独立（aarch64 ネイティブ / x64 qemu / armhf qemu）なので、直列に並べる理由が
# 無い。ログは .verify-all/<arch>.log に分けて、最後にアーキごとの結果だけ出す。
# 失敗したアーキはログの末尾をその場で表示する（CI のログを掘らずに原因が分かる）。
#
# 使い方（引数はそのまま3つのスクリプトへ渡る）:
#   tools/verify_all.sh                  # フル（確率系は10回）
#   tools/verify_all.sh --quick          # 確率系を省略
#   tools/verify_all.sh --repeat 2       # 全段階を2回ずつ（1発勝負の段階の取りこぼし検出）
set -u

# ログの置き場を相対で持つので、どこから呼ばれてもリポジトリ直下で動くようにする。
cd "$(dirname "$0")/.." || exit 1

# 段階は「落ちること」が期待の場面が多い（SIGSEGV を意図的に起こす）。core を残すと
# 1本あたり 11MB が積み上がる（実測: 782 本 ＝ 7.3GB）ので、このスクリプト配下では切る。
ulimit -c 0

LOGDIR=".verify-all"
RUNDIR="${LOGDIR}/run-$$"
if [ -e "$RUNDIR" ]; then
    mkdir -p "$LOGDIR"
    RUNDIR=$(mktemp -d "$LOGDIR/run.XXXXXX")
else
    mkdir -p "$RUNDIR"
fi
ARCHES="aarch64 x64 armhf"

declare -A PID

for arch in $ARCHES; do
    case "$arch" in
        aarch64) cmd="./verify.sh" ;;
        x64)     cmd="./verify_x64.sh" ;;
        armhf)   cmd="./verify_armhf.sh" ;;
    esac
    LOGDIR="$RUNDIR/logs-$arch" "$cmd" "$@" > "$RUNDIR/$arch.log" 2>&1 &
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
    if grep -qE 'FAIL=[1-9]|FAIL Lv|FAIL あり|FAILED|Traceback' "$RUNDIR/$arch.log"; then
        echo "--- $arch のログ末尾（$RUNDIR/$arch.log）"
        tail -n 15 "$RUNDIR/$arch.log"
        fail=1
    fi
done

exit "$fail"
