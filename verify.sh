#!/bin/sh
# aarch64 の全段階を clean build から検証する。
# 各段階の期待結果は exploit_aarch64.py 側に持たせてある（exit 0 = 期待どおり）。
set -u

# ログに出ている marker を、**台帳にある名前の集合**として取り出す。
#   - `grep -F` の部分一致だと `PWNED_ARMHF_LV1` が `PWNED_ARMHF_LV10` に当たる（接頭辞の
#     衝突が11組ある。T57）
#   - 単語境界を要求すると、`b'...\nPWNED_MPROTECT_X64'` のような bytes の repr の中の
#     marker（直前が `n`）に当たらない（実測で Lv17 が偽 FAIL）
# なので「長い名前から順に一致させて取り出し、集合の完全一致で見る」方式にする。
marker_re() {
    "$PY" -c 'from levels_aarch64 import LEVELS; print("|".join(sorted({v["marker"] for v in LEVELS.values() if v["marker"] and not v["marker"].startswith("SKIP_")}, key=len, reverse=True)))' 2>/dev/null
}

has_marker() {                    # has_marker <marker> "$2"
    [ -n "$1" ] || return 1        # 空の marker は常に偽（`grep -F ""` は何にでも一致する）
    [ -n "${MARKER_RE:-}" ] || return 1
    # `-a`: ログにはシェルコードの生バイトが混ざる。付けないと grep が
    # 「binary file matches」と出力して**一致を取り出さない**（実測で Lv12/Lv15 が偽 FAIL）。
    grep -aoE "$MARKER_RE" "$2" | grep -qxF -- "$1"
}

now_ms() {
    ms=$(date +%s%3N 2>/dev/null || true)
    case "$ms" in
    ''|*[!0-9]*) echo "$(($(date +%s) * 1000))" ;;
    *) echo "$ms" ;;
    esac
}

run_locked_build() {
    lock="/tmp/hello-build-$1.lock"
    shift
    if command -v flock >/dev/null 2>&1; then
        flock "$lock" "$@"
    else
        "$@"
    fi
}

cd "$(dirname "$0")" || exit 1

# --quick（または QUICK=1）: 確率要素のある段階の10回集計を省く。
# push/PR の快速ゲート用。夜間のフルは既定のまま（各10回）。
quick=0
assert_skips=0
clean_build=0
repeat=1
usage_msg="usage: $0 [--quick] [--assert-skips] [--clean] [--repeat N]"
while [ "$#" -gt 0 ]; do
    case "$1" in
    --quick) quick=1 ;;
    --assert-skips) assert_skips=1 ;;
    --clean) clean_build=1 ;;
    --repeat)
        if [ "$#" -lt 2 ]; then
            echo "$usage_msg" >&2
            exit 2
        fi
        shift
        repeat="$1"
        case "$repeat" in
        ''|*[!0-9]*|0) echo "$usage_msg" >&2; exit 2 ;;
        esac
        ;;
    *)
        echo "未知の引数: $1" >&2
        echo "$usage_msg" >&2
        exit 2
        ;;
    esac
    shift
done
[ "${QUICK:-0}" = "1" ] && quick=1
[ "$repeat" -gt 1 ] && echo "[repeat] 全段階を $repeat 回ずつ回す"

# 段階は「落ちること」が期待の場面が多い（SIGSEGV を意図的に起こす）。core を残すと
# 1本あたり 11MB が積み上がる（実測: 782 本 ＝ 7.3GB）ので、このスクリプト配下では切る。
# SC3045: dash の ulimit は -c を受けるが、POSIX の仕様には無い（shellcheck の指摘）。
# shellcheck disable=SC3045
ulimit -c 0 2>/dev/null || true
PY=/usr/bin/python3
# 1段階あたりの wall-clock 上限（秒）。最遅段階（Lv13 fork canary: 単体 6〜12s、3アーキ並列負荷時 〜30s）に
# 対して 4 倍以上の余裕度（既定 120s）を採り、遅いランナーでは STAGE_TIMEOUT=N で上書きできる（T414）。
STAGE_TIMEOUT=${STAGE_TIMEOUT:-120}
# CI の失敗時に artifact として拾えるよう、ログは固定パスに置く（mktemp だと /tmp/tmp.XXXX になり
# `/tmp/*.log` の glob に掛からない）。
LOGDIR=${LOGDIR:-/tmp/hello-verify-aarch64}
case "$LOGDIR" in
""|/|"${HOME:-}"|.) echo "不正な LOGDIR: $LOGDIR" >&2; exit 2 ;;
esac
if [ -L "$LOGDIR" ]; then
    echo "危険な symlink の LOGDIR は拒否: $LOGDIR" >&2
    exit 2
fi
# **同時実行の隔離。** ログ先は既定で固定（CI の artifact が `/tmp/hello-verify-*` を見るため）。
# ただし別の verify が同じ場所を使っていたら PID 付きの場所に逃げる。同じディレクトリを
# 取り合うと、片方のログを読んで偽 PASS / 偽 FAIL になる（実測で `make test` と verify の
# 並行実行時に起きた。T54）。
if [ -e "$LOGDIR/.owner" ] && [ ! -L "$LOGDIR/.owner" ] && kill -0 "$(cat "$LOGDIR/.owner" 2>/dev/null)" 2>/dev/null; then
    echo "注意: $LOGDIR は別の verify が使用中。$LOGDIR-$$ に逃げる"
    LOGDIR="$LOGDIR-$$"
    [ -L "$LOGDIR" ] && { echo "危険な symlink の LOGDIR は拒否: $LOGDIR" >&2; exit 2; }
fi
mkdir -p "$LOGDIR"
[ -L "$LOGDIR/.owner" ] && { echo "危険な symlink の .owner は拒否" >&2; exit 2; }
echo $$ > "$LOGDIR/.owner"
rm -f "$LOGDIR"/Lv*.log "$LOGDIR"/lv*.log "$LOGDIR"/r*_*.log "$LOGDIR"/skip*.log "$LOGDIR"/timings.tsv 2>/dev/null || true
fail=0

# SKIP_LEVELS="2 14": この環境では実演できない段階（qemu 越しなど）を明示して飛ばす。
# SKIP_REASON に理由を入れる。理由なしの SKIP を作らないための仕掛け。
SKIP_LEVELS="${SKIP_LEVELS:-}"
SKIP_REASON="${SKIP_REASON:-この環境では実演できない（理由未記入）}"
skip=0
skipped=""            # 実際に SKIP した段階（宣言と突き合わせる。T58）

echo "== build (aarch64) =="
if [ "$clean_build" -eq 1 ]; then
    # --clean 指定時のみ台帳のバイナリと対照用 hello_aarch64_pie を消して再ビルド（T109 / T298）。
    clean_bins=$("$PY" -c 'from levels_aarch64 import LEVELS; print(" ".join(sorted({e["binary"] for e in LEVELS.values()} | {"hello_aarch64_pie"})))')
    # shellcheck disable=SC2086
    if ! run_locked_build aarch64 sh -c 'rm -f "$@" && make aarch64' sh $clean_bins; then
        echo "build FAIL"
        exit 1
    fi
elif ! run_locked_build aarch64 make aarch64; then
    echo "build FAIL"
    exit 1
fi

MARKER_RE=$(marker_re)
[ -n "$MARKER_RE" ] || { echo "台帳から marker の集合を取れない" >&2; exit 1; }
# 段階ごとの Python 起動を省くため、台帳の (段階, marker, binary) を1回で書き出す（T310）。
"$PY" -c 'from levels_aarch64 import LEVELS; print("\n".join(f"{k}\t{v.get("marker") or ""}\t{v.get("binary") or ""}" for k, v in LEVELS.items()))' > "$LOGDIR/.markers.tsv" 2>/dev/null || : > "$LOGDIR/.markers.tsv"
marker_of() {
    awk -F '\t' -v k="$1" '$1 == k { print $2; exit }' "$LOGDIR/.markers.tsv"
}
binary_of() {
    awk -F '\t' -v k="$1" '$1 == k { print $3; exit }' "$LOGDIR/.markers.tsv"
}

echo "== 段階ごとの検証 =="
for lv in $(seq 1 23); do
    case " $SKIP_LEVELS " in
    *" $lv "*)
        printf 'Lv%s SKIP  (%s)\n' "$lv" "$SKIP_REASON"
        skip=$((skip + 1))
        skipped="$skipped $lv"
        continue
        ;;
    esac
    # 期待するマーカー（台帳 registry の marker）を取り出す。exit 0 だけを信じると、
    # 失敗を検出しない段階（攻撃が失敗しても例外を出さないもの）を PASS と誤判定する。
    marker=$(marker_of "Lv$lv")
    # marker が取れないと grep が常に偽になり、rc だけで判定したのと同じになる（台帳が壊れた／
    # import が失敗した／キー名を変えた）。黙って退化させずに FAIL にする。
    if [ -z "$marker" ]; then
        printf 'Lv%s FAIL  (台帳から marker を取れない)\n' "$lv"
        fail=1
        continue
    fi
    i=1
    ok=1
    fail_rc=0
    t0=$(now_ms)
    while [ "$i" -le "$repeat" ]; do
        fail_rc=0
        timeout "$STAGE_TIMEOUT" "$PY" exploit_aarch64.py --level "$lv" >"$LOGDIR/Lv$lv.log" 2>&1 || fail_rc=$?
        if [ "$fail_rc" -eq 0 ] && has_marker "$marker" "$LOGDIR/Lv$lv.log"; then
            :
        else
            [ "$fail_rc" -eq 124 ] && printf '\n[verify] timeout %ss (rc=124)\n' "$STAGE_TIMEOUT" >>"$LOGDIR/Lv$lv.log"
            ok=0
            break
        fi
        i=$((i + 1))
    done
    dt_ms=$(( $(now_ms) - t0 ))
    [ "$dt_ms" -lt 0 ] && dt_ms=0
    printf 'Lv%s\t%d.%03d\n' "$lv" "$((dt_ms / 1000))" "$((dt_ms % 1000))" >> "$LOGDIR/timings.tsv"
    if [ "$ok" -eq 1 ]; then
        if [ "$repeat" -gt 1 ]; then
            printf 'Lv%s PASS (%s 回とも)\n' "$lv" "$repeat"
        else
            printf 'Lv%s PASS\n' "$lv"
        fi
    else
        if [ "$fail_rc" -eq 124 ]; then
            printf 'Lv%s FAIL  (%s 回目, timeout %ss, %s)\n' "$lv" "$i" "$STAGE_TIMEOUT" "$LOGDIR/Lv$lv.log"
        else
            printf 'Lv%s FAIL  (%s 回目, %s)\n' "$lv" "$i" "$LOGDIR/Lv$lv.log"
        fi
        tail -15 "$LOGDIR/Lv$lv.log" | sed 's/^/    /'
        fail=1
    fi
done

if [ "$quick" -eq 1 ]; then
    echo "== --quick: 確率要素のある段階の10回集計は省略 =="
else
# 10回集計の合格線。**0 許容（10/10 必須）は数ヶ月で必ず破れる** —— 1 run の失敗率
# 0.1% でも、22 グループある夜間の緑は 80%（約 5 夜に 1 回赤）になる。既定は 1 回の
# 取りこぼしを許す 9/10。取りこぼしがあったときは失敗回のログ（*_fail_*）が残るので、
# それが続くようなら段階を直す（「フレークを握りつぶす」ではなく「証拠を残して許す」）。
# 夜間で厳しく見たいときは MIN_OK=10 にする。
MIN_OK=${MIN_OK:-9}
echo "== 確率要素のある段階の成功率（各10回、合格線 $MIN_OK/10） =="
# 確率要素のある段階は台帳の `flaky` が正（T55。ここに直書きすると4重管理になる）
_flaky=$("$PY" -c 'from levels_aarch64 import LEVELS; print(" ".join(k[2:] for k, v in LEVELS.items() if v.get("flaky")))')
if [ -z "$_flaky" ]; then
    # 空だとループが0回で回り、**10回集計が黙って消える**（実際に踏んだ。T55）
    echo "FAIL: 台帳から flaky の段階を取れない（10回集計が空になる）"
    fail=1
fi
for lv in $_flaky; do
    case " $SKIP_LEVELS " in
    *" $lv "*) continue ;;
    esac
    marker=$(marker_of "Lv$lv")
    # 本判定と同じく、marker が空なら判定不能。grep -qF -- "" は常に真になる。
    if [ -z "$marker" ]; then
        printf 'FAIL Lv%s (台帳から marker を取れない)\n' "$lv"
        fail=1
        continue
    fi
    ok=0
    i=1
    while [ "$i" -le 10 ]; do
        # 10回集計も本判定と同じ条件（rc と marker）で数える。rc だけだと、何も出力しない
        # 退行（判定を返すが marker を出さない）が 10/10 になってしまう。
        run_rc=0
        timeout "$STAGE_TIMEOUT" "$PY" exploit_aarch64.py --level "$lv" >"$LOGDIR/Lv${lv}_$i.log" 2>&1 || run_rc=$?
        if [ "$run_rc" -eq 0 ] && has_marker "$marker" "$LOGDIR/Lv${lv}_$i.log"; then
            ok=$((ok + 1))
            rm -f "$LOGDIR/Lv${lv}_$i.log"   # 成功分は捨てる（残すのは失敗だけ）
        else
            [ "$run_rc" -eq 124 ] && printf '\n[verify] timeout %ss (rc=124)\n' "$STAGE_TIMEOUT" >>"$LOGDIR/Lv${lv}_$i.log"
            # 失敗した回のログを名前で残す（次の回で上書きされない）。T49 / T181。
            mv "$LOGDIR/Lv${lv}_$i.log" "$LOGDIR/Lv${lv}_fail_$(date +%H%M%S)_$i.log"
        fi
        i=$((i + 1))
    done
    printf 'Lv%s 成功率 %s/10\n' "$lv" "$ok"
    if [ "$ok" -lt "$MIN_OK" ]; then
        echo "   失敗した回のログは $LOGDIR/Lv${lv}_fail_*.log に残してある"
        for f in "$LOGDIR/Lv${lv}_fail_"*; do
            [ -e "$f" ] || continue
            echo "    --- $(basename "$f") の末尾:"
            tail -5 "$f" | sed 's/^/    /'
        done
        fail=1
    fi
done
fi

# SKIP は「この環境では通らない」という主張なので、毎回その裏を取り直す。
# 通るようになっていたら SKIP を外すべき合図（黙って腐らせない）。
if [ "$assert_skips" -eq 1 ] && [ -n "$SKIP_LEVELS" ]; then
    echo "== SKIP の根拠を確認（通ったら SKIP を外す） =="
    for lv in $SKIP_LEVELS; do
        bin=$(binary_of "Lv$lv")
        if [ -z "$bin" ] || [ ! -x "$bin" ]; then
            printf 'Lv%s FAIL: 対象バイナリ (%s) が無い → SKIP の根拠にならない\n' "$lv" "${bin:-不明}"
            fail=1
        elif timeout "$STAGE_TIMEOUT" "$PY" exploit_aarch64.py --level "$lv" >"$LOGDIR/skip$lv.log" 2>&1; then
            printf 'Lv%s は SKIP 指定なのに通った → SKIP を外せる（理由: %s）\n' "$lv" "$SKIP_REASON"
            fail=1
        elif grep -qE 'Traceback|FileNotFoundError|No such file|ModuleNotFoundError|SyntaxError|checksec で確認できない|ビルドオプションが README とずれている' "$LOGDIR/skip$lv.log"; then
            printf 'Lv%s FAIL: 環境制約以外のエラーで落ちた（%s）\n' "$lv" "$LOGDIR/skip$lv.log"
            tail -10 "$LOGDIR/skip$lv.log" | sed 's/^/    /'
            fail=1
        else
            printf 'Lv%s は期待どおり失敗（SKIP の根拠）\n' "$lv"
        fi
    done
fi

# README の実測値（.space / ガジェット / stage / win）が、いまビルドしたバイナリと
# 合っているか。手で直すと次のビルドでまた古くなるので、正はバイナリ側に置く。
# 段階の判定は曲げない（ここは最後に回して fail を立てるだけ）。
if ! "$PY" tools/readme_facts.py --arch aarch64; then
    echo "README の数値がバイナリとずれている（tools/readme_facts.py）"
    fail=1
fi

"$PY" tools/report_timings.py "$LOGDIR/timings.tsv" --warn-sec 60 || true

echo "== 結果 =="
# **SKIP は SKIP_LEVELS で宣言したものだけ。** 宣言と実際が食い違えば FAIL にする
# （未宣言の SKIP が混ざったまま「ALL PASS」にならないように。T58）。
# 未宣言の段階が SKIP になっていたら FAIL（宣言した段階が実際は通った、は失敗ではない。
# 縮んだことに気づくのが目的なので、片方向で見る）。
for _lv in $skipped; do
    case " $SKIP_LEVELS " in
    *" $_lv "*) ;;
    *) echo "FAIL: 宣言していない段階が SKIP した（Lv$_lv）"; fail=1 ;;
    esac
done
if [ "$fail" -eq 0 ]; then
    if [ "$skip" -eq 0 ]; then
        echo "ALL PASS (skip=0, ログ: $LOGDIR)"
    else
        echo "ALL PASS (skip=$skip: SKIP_LEVELS で宣言した段階のみ, ログ: $LOGDIR)"
    fi
else
    echo "FAIL あり (skip=$skip, ログ: $LOGDIR)"
fi
exit "$fail"
