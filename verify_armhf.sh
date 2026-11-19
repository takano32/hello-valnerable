#!/bin/bash
# armhf（32bit ARM）の段階を回す。ネイティブ実行はできない（この箱の CPU は AArch32
# 非対応で rc=127）ので、必ず qemu-arm 越しになる。判定は終了コードと
# `RESULT: LvN PASS` の二重。
#
#   ./verify_armhf.sh            # 本番（Lv1 は10回の再現性も見る）
#   ./verify_armhf.sh --quick    # 10回の再現性を省く
set -uo pipefail

# ログに出ている marker を、**台帳にある名前の集合**として取り出す。
#   - `grep -F` の部分一致だと `PWNED_ARMHF_LV1` が `PWNED_ARMHF_LV10` に当たる（接頭辞の
#     衝突が11組ある。T57）
#   - 単語境界を要求すると、`b'...\nPWNED_MPROTECT_X64'` のような bytes の repr の中の
#     marker（直前が `n`）に当たらない（実測で Lv17 が偽 FAIL）
# なので「長い名前から順に一致させて取り出し、集合の完全一致で見る」方式にする。
marker_re() {
    "$PY" -c 'from levels_armhf import LEVELS; print("|".join(sorted({v["marker"] for v in LEVELS.values() if v["marker"] and not v["marker"].startswith("SKIP_")}, key=len, reverse=True)))' 2>/dev/null
}

has_marker_str() {                # has_marker_str <marker>   （stdin を探す）
    [ -n "$1" ] || return 1        # 空の marker は常に偽（`grep -F ""` は何にでも一致する）
    [ -n "${MARKER_RE:-}" ] || return 1
    # `-a`: ログにはシェルコードの生バイトが混ざる。付けないと grep が
    # 「binary file matches」と出力して**一致を取り出さない**（実測で Lv12/Lv15 が偽 FAIL）。
    grep -aoE "$MARKER_RE" | grep -qxF -- "$1"
}

now_ms() {
    local ms
    ms=$(date +%s%3N 2>/dev/null || true)
    case "$ms" in
    ''|*[!0-9]*) echo "$(($(date +%s) * 1000))" ;;
    *) echo "$ms" ;;
    esac
}

run_locked_build() {
    local lock="/tmp/hello-build-$1.lock"
    shift
    if command -v flock >/dev/null 2>&1; then
        flock "$lock" "$@"
    else
        "$@"
    fi
}

cd "$(dirname "$0")" || exit 1

# 段階は「落ちること」が期待の場面が多い（SIGSEGV を意図的に起こす）。core を残すと
# 1本あたり 11MB が積み上がる（実測: 782 本 ＝ 7.3GB）ので、このスクリプト配下では切る。
ulimit -c 0

PY=/usr/bin/python3
# 1段階あたりの wall-clock 上限（秒）。最遅段階に対して 4 倍以上の余裕度（既定 120s）を採り、
# 以前は _flaky_small だけ根拠なく 180s だったものも STAGE_TIMEOUT に統一する（T414）。
STAGE_TIMEOUT=${STAGE_TIMEOUT:-120}
quick=0
assert_skips=0
clean_build=0
repeat=1
usage_msg="usage: $0 [--quick] [--assert-skips] [--clean] [--repeat N]（N は 1 以上の整数）"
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
# 失敗時に artifact として拾えるよう、段階の出力を固定パスに残す。
LOGDIR=${LOGDIR:-/tmp/hello-verify-armhf}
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
rm -f "$LOGDIR"/Lv*.log "$LOGDIR"/timings.tsv 2>/dev/null || true
[ "$repeat" -gt 1 ] && echo "[repeat] 全段階を $repeat 回ずつ回す"
[ "$quick" -eq 1 ] && echo "[quick] 10回の再現性は省略"

echo "== ビルド =="
# armhf の全 18 レシピは Makefile 自身も前提に含む（T56/T205）。
# 以前は `make clean armhf` を呼んでいたが、`make clean` は aarch64 / x64 / `.verify-all` まで
# 消すため `tools/verify_all.sh` の並列実行中に他アーキのバイナリとログを破壊する。
# `--clean` 指定時のみ armhf の生成物だけを消して再ビルドする（verify.sh と同じ形）。
if [ "$clean_build" -eq 1 ]; then
    clean_bins=$("$PY" -c 'from levels_armhf import LEVELS; print(" ".join(sorted({e["binary"] for e in LEVELS.values()} | {"hello_armhf_fmt_full"})))')
    # shellcheck disable=SC2086
    if ! run_locked_build armhf sh -c 'rm -f "$@" && make armhf' sh $clean_bins; then
        echo "ビルドに失敗した（arm-linux-gnueabihf-gcc は入っている？）"
        exit 1
    fi
elif ! run_locked_build armhf make armhf; then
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
skipped=""            # 実際に SKIP した段階（宣言と突き合わせる。T58）
LEVELS="1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20 21 22 23"

MARKER_RE=$(marker_re)
[ -n "$MARKER_RE" ] || { echo "台帳から marker の集合を取れない" >&2; exit 1; }
# 段階ごとの Python 起動を省くため、台帳の (段階, marker, binary, flaky) を1回で書き出す（T310）。
"$PY" -c 'from levels_armhf import LEVELS; print("\n".join(f"{k}\t{v.get("marker") or ""}\t{v.get("binary") or ""}\t{v.get("flaky") or ""}" for k, v in LEVELS.items()))' > "$LOGDIR/.markers.tsv" 2>/dev/null || : > "$LOGDIR/.markers.tsv"
marker_of() {
    awk -F '\t' -v k="$1" '$1 == k { print $2; exit }' "$LOGDIR/.markers.tsv"
}
binary_of() {
    awk -F '\t' -v k="$1" '$1 == k { print $3; exit }' "$LOGDIR/.markers.tsv"
}
flaky_of() {
    awk -F '\t' -v k="$1" '$1 == k { print $4; exit }' "$LOGDIR/.markers.tsv"
}

for lv in $LEVELS; do
    # 判定マーカーは台帳（levels_armhf/registry.py）が正。`RESULT:` 行だけで判定すると、
    # 題材が入力を echo する段階で偽陽性になり得るので、台帳の marker も要求する。
    # SKIP_ で始まる marker は「実演できないことの確認」なので出力には出ない（要求しない）。
    marker=$(marker_of "Lv$lv")
    # marker が空だと grep が常に偽になり、RESULT 行だけで判定したのと同じになる。
    # 台帳から何も取れないのは異常なので FAIL（SKIP_ の除外より先に見る）。
    if [ -z "$marker" ]; then
        printf 'FAIL Lv%s (台帳から marker を取れない)\n' "$lv"
        fail=$((fail + 1))
        continue
    fi
    # `SKIP_` で始まる marker は「この環境では実演できないことを確かめる段階」。出力には
    # 出ないので、判定は **RESULT 行が SKIP であること**にする（PASS で通ってはいけない）。
    # 以前は marker を空にして `grep -F ""`（何にでも一致）に頼っていたので、
    # 空 marker ガードを入れた瞬間に SKIP 段階が FAIL になった（実測）。
    case "$marker" in
    SKIP_*) need_skip=1; marker="" ;;
    *)      need_skip=0 ;;
    esac
    i=1
    ok=1
    t0=$(now_ms)
    while [ "$i" -le "$repeat" ]; do
        rc=0
        out=$(timeout "$STAGE_TIMEOUT" "$PY" exploit_armhf.py --level="Lv$lv" 2>&1) || rc=$?
        printf '%s\n' "$out" > "$LOGDIR/Lv$lv.log"
        [ "$rc" -eq 124 ] && printf '\n[verify] timeout %ss (rc=124)\n' "$STAGE_TIMEOUT" >> "$LOGDIR/Lv$lv.log"
        if [ "$need_skip" -eq 1 ]; then
            # 実演できない段階: `RESULT: LvN SKIP` が出ていること
            if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qE "RESULT: Lv$lv SKIP"; then
                :
            else
                ok=0
                break
            fi
        else
            # 通常の段階: `RESULT: LvN PASS` と台帳の marker の両方
            if [ "$rc" -eq 0 ] && printf '%s' "$out" | grep -qE "RESULT: Lv$lv PASS" &&
               printf '%s' "$out" | has_marker_str "$marker"; then
                :
            else
                ok=0
                break
            fi
        fi
        i=$((i + 1))
    done
    dt_ms=$(( $(now_ms) - t0 ))
    [ "$dt_ms" -lt 0 ] && dt_ms=0
    printf 'Lv%s\t%d.%03d\n' "$lv" "$((dt_ms / 1000))" "$((dt_ms % 1000))" >> "$LOGDIR/timings.tsv"
    if [ "$ok" -eq 1 ]; then
        if printf '%s' "$out" | grep -q "RESULT: Lv$lv SKIP"; then
            printf 'SKIP Lv%s  %s\n' "$lv" "$(printf '%s' "$out" | grep -o 'SKIP  (.*)' | head -1)"
            skip=$((skip + 1))
            skipped="$skipped $lv" 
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
    # 確率要素のある段階は台帳の `flaky` が正（T55）。
    _flaky10=$("$PY" -c 'from levels_armhf import LEVELS; print(" ".join(k[2:] for k, v in LEVELS.items() if v.get("flaky") == 10))')
    if [ -z "$_flaky10" ]; then
        echo "FAIL: 台帳から flaky==10 の段階を取れない（10回集計が空になる）"
        fail=$((fail + 1))
    fi
    for lv in $_flaky10; do
        marker=$(marker_of "Lv$lv")
        if [ -z "$marker" ]; then
            printf 'FAIL Lv%s (台帳から marker を取れない)\n' "$lv"
            fail=$((fail + 1))
            continue
        fi
        ok=0
        n=0
        for _ in $(seq 1 10); do
            n=$((n + 1))
            rc=0
            out=$(timeout "$STAGE_TIMEOUT" "$PY" exploit_armhf.py --level="Lv$lv" 2>&1) || rc=$?
            printf '%s\n' "$out" > "$LOGDIR/Lv${lv}_$n.log"
            # 本判定と同じ条件（rc と marker）。/dev/null に捨てていた頃は
            # marker を出さない退行でも 10/10 になっていた。
            if [ "$rc" -eq 0 ] && printf '%s' "$out" | has_marker_str "$marker"; then
                ok=$((ok + 1))
                rm -f "$LOGDIR/Lv${lv}_$n.log"
            else
                [ "$rc" -eq 124 ] && printf '\n[verify] timeout %ss (rc=124)\n' "$STAGE_TIMEOUT" >> "$LOGDIR/Lv${lv}_$n.log"
                # 失敗した回のログを残す（T49。次の回で上書きされないように名前を分ける）
                mv "$LOGDIR/Lv${lv}_$n.log" "$LOGDIR/Lv${lv}_fail_$(date +%H%M%S)_$n.log"
            fi
        done
        printf 'Lv%s 10回: %d/10\n' "$lv" "$ok"
        if [ "$ok" -lt "${MIN_OK:-9}" ]; then
            echo "   失敗した回のログは $LOGDIR/Lv${lv}_fail_*.log に残してある"
            for f in "$LOGDIR/Lv${lv}_fail_"*; do
                [ -e "$f" ] || continue
                echo "    --- $(basename "$f") の末尾:"
                tail -5 "$f" | sed 's/^/    /'
            done
            fail=$((fail + 1))
        fi
    done
    # 確率要素のある段階のうち、`flaky` が 10 未満のもの（現在は Lv8 の 3 回）は
    # ここで回数を合わせて回す（台帳が正。T55）。
    _flaky_small=$("$PY" -c 'from levels_armhf import LEVELS; print(" ".join(k[2:] for k, v in LEVELS.items() if v.get("flaky") and v["flaky"] < 10))')
    if [ -z "$_flaky_small" ]; then
        echo "FAIL: 台帳から flaky<10 の段階を取れない（少数回の集計が空になる）"
        fail=$((fail + 1))
    fi
    for lv in $_flaky_small; do
        marker=$(marker_of "Lv$lv")
        if [ -z "$marker" ]; then
            printf 'FAIL Lv%s (台帳から marker を取れない)\n' "$lv"
            fail=$((fail + 1))
            continue
        fi
        want=$(flaky_of "Lv$lv")
        ok=0
        for _ in $(seq 1 "$want"); do
            out=$(timeout "$STAGE_TIMEOUT" "$PY" exploit_armhf.py --level="Lv$lv" 2>&1); rc=$?
            if [ "$rc" -eq 0 ] && printf '%s' "$out" | has_marker_str "$marker"; then
                ok=$((ok + 1))
            fi
        done
        printf 'Lv%s %s回: %d/%s\n' "$lv" "$want" "$ok" "$want"
        if [ "$ok" -lt "$want" ]; then
            fail=$((fail + 1))
        fi
    done
fi

# **SKIP は宣言したものだけ。** armhf は「qemu-arm では実演できない」3段階だけが SKIP になる
# はずなので、実際の SKIP と突き合わせる（未宣言の SKIP で緑にならないように。T58）。
EXPECTED_SKIPS=${EXPECTED_SKIPS:-"14 18 21"}
# 宣言していない段階が SKIP したら FAIL（宣言した段階が実際は通った、は失敗ではない）
for _lv in $skipped; do
    case " $EXPECTED_SKIPS " in
    *" $_lv "*) ;;
    *) echo "FAIL: 宣言していない段階が SKIP した（Lv$_lv / 宣言: $EXPECTED_SKIPS）"
       fail=$((fail + 1)) ;;
    esac
done

if [ "$assert_skips" -eq 1 ]; then
    echo "== SKIP の根拠を確認（EXPECTED_SKIPS: $EXPECTED_SKIPS） =="
    for _lv in $EXPECTED_SKIPS; do
        bin=$(binary_of "Lv$_lv")
        if [ -z "$bin" ] || [ ! -x "$bin" ]; then
            echo "FAIL Lv$_lv: 対象バイナリ (${bin:-不明}) が無い → SKIP の根拠にならない"
            fail=$((fail + 1))
            continue
        fi
        case " $skipped " in
        *" $_lv "*)
            if grep -qE 'Traceback|FileNotFoundError|No such file|ModuleNotFoundError|SyntaxError|checksec で確認できない|ビルドオプションが README とずれている' "$LOGDIR/Lv$_lv.log" 2>/dev/null; then
                echo "FAIL Lv$_lv: 環境制約以外のエラーで落ちた ($LOGDIR/Lv$_lv.log)"
                fail=$((fail + 1))
            else
                printf 'Lv%s は実測で SKIP の根拠を確認済み\n' "$_lv"
            fi
            ;;
        *)
            echo "FAIL: Lv$_lv は EXPECTED_SKIPS なのに SKIP として確認できなかった"
            fail=$((fail + 1))
            ;;
        esac
    done
fi

if ! "$PY" tools/readme_facts.py --arch armhf; then
    echo "FAIL: README の数値がバイナリとずれている（tools/readme_facts.py --arch armhf）"
    fail=$((fail + 1))
fi

"$PY" tools/report_timings.py "$LOGDIR/timings.tsv" --warn-sec 60 || true

echo "PASS=$pass FAIL=$fail SKIP=$skip"
exit "$fail"
