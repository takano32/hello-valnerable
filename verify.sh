#!/bin/sh
# aarch64 の全段階を clean build から検証する。
# 各段階の期待結果は exploit_aarch64.py 側に持たせてある（exit 0 = 期待どおり）。
set -u
cd "$(dirname "$0")" || exit 1
PY=/usr/bin/python3
LOGDIR=$(mktemp -d)
fail=0

# --quick（または QUICK=1）: 確率要素のある段階の10回集計を省く。
# push/PR の快速ゲート用。夜間のフルは既定のまま（各10回）。
quick=0
assert_skips=0
for a in "$@"; do
    case "$a" in
    --quick) quick=1 ;;
    --assert-skips) assert_skips=1 ;;
    esac
done
[ "${QUICK:-0}" = "1" ] && quick=1

# SKIP_LEVELS="2 14": この環境では実演できない段階（qemu 越しなど）を明示して飛ばす。
# SKIP_REASON に理由を入れる。理由なしの SKIP を作らないための仕掛け。
SKIP_LEVELS="${SKIP_LEVELS:-}"
SKIP_REASON="${SKIP_REASON:-この環境では実演できない（理由未記入）}"
skip=0

echo "== clean build =="
rm -f hello_aarch64 hello_aarch64_nx hello_aarch64_pie hello_aarch64_prot \
      hello_aarch64_fmt hello_aarch64_fmt_lazy hello_aarch64_pivot hello_aarch64_read \
      hello_aarch64_big hello_aarch64_fork hello_aarch64_safe \
      hello_aarch64_win hello_aarch64_global
if ! make aarch64; then
    echo "build FAIL"
    exit 1
fi

echo "== 段階ごとの検証 =="
for lv in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21; do
    case " $SKIP_LEVELS " in
    *" $lv "*)
        printf 'Lv%s SKIP  (%s)\n' "$lv" "$SKIP_REASON"
        skip=$((skip + 1))
        continue
        ;;
    esac
    if timeout 120 "$PY" exploit_aarch64.py --level "$lv" >"$LOGDIR/lv$lv.log" 2>&1; then
        printf 'Lv%s PASS\n' "$lv"
    else
        printf 'Lv%s FAIL  (%s)\n' "$lv" "$LOGDIR/lv$lv.log"
        tail -15 "$LOGDIR/lv$lv.log" | sed 's/^/    /'
        fail=1
    fi
done

if [ "$quick" -eq 1 ]; then
    echo "== --quick: 確率要素のある段階の10回集計は省略 =="
else
echo "== 確率要素のある段階の成功率（各10回） =="
for lv in 5 6 10 12 13 14 15 17 19; do
    case " $SKIP_LEVELS " in
    *" $lv "*) continue ;;
    esac
    ok=0
    i=0
    while [ "$i" -lt 10 ]; do
        if timeout 120 "$PY" exploit_aarch64.py --level "$lv" >/dev/null 2>&1; then
            ok=$((ok + 1))
        fi
        i=$((i + 1))
    done
    printf 'Lv%s 成功率 %s/10\n' "$lv" "$ok"
    [ "$ok" -eq 10 ] || fail=1
done
fi

# SKIP は「この環境では通らない」という主張なので、毎回その裏を取り直す。
# 通るようになっていたら SKIP を外すべき合図（黙って腐らせない）。
if [ "$assert_skips" -eq 1 ] && [ -n "$SKIP_LEVELS" ]; then
    echo "== SKIP の根拠を確認（通ったら SKIP を外す） =="
    for lv in $SKIP_LEVELS; do
        if timeout 120 "$PY" exploit_aarch64.py --level "$lv" >"$LOGDIR/skip$lv.log" 2>&1; then
            printf 'Lv%s は SKIP 指定なのに通った → SKIP を外せる（理由: %s）\n' "$lv" "$SKIP_REASON"
            fail=1
        else
            printf 'Lv%s は期待どおり失敗（SKIP の根拠）\n' "$lv"
        fi
    done
fi

echo "== 結果 =="
if [ "$fail" -eq 0 ]; then
    echo "ALL PASS (skip=$skip, ログ: $LOGDIR)"
else
    echo "FAIL あり (skip=$skip, ログ: $LOGDIR)"
fi
exit "$fail"
