#!/bin/bash
# x86_64 版の段階を検証する。実装は `levels_x64/`、入口は `exploit_x64.py`。
#
# 前提: qemu-user / x86_64-linux-gnu-gcc / libc6-dev-amd64-cross が入っていること
#      （x86_64 ホストならホストの cc でもよい）。バイナリは `x64/` に作るので、
#      ホストの aarch64 版は壊さない。先に `make x64` を実行しておくこと。
set -u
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
CLI=exploit_x64.py
# 1段階あたりの wall-clock 上限（秒）。最遅段階（Lv13 fork canary: 単体 6〜12s、並列負荷時 〜30s）に
# 対して 4 倍以上の余裕度（既定 120s）を採り、STAGE_TIMEOUT=N で上書きできる（T414）。
STAGE_TIMEOUT=${STAGE_TIMEOUT:-120}

# --quick（または QUICK=1）: 確率要素のある段階の10回集計を省く（push/PR 用）。
# 夜間は各10回。aarch64 側（verify.sh）と同じ扱いに揃えてある。
# --repeat N: **全段階を N 回ずつ**回す（既定 1）。1発勝負の段階に残る
#   タイミング依存の取りこぼしを炙り出すためのもので、夜間は 2 を渡す。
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

# `x64` は phony なので make -q では判定できない。ソースがバイナリより新しければ作り直す。
# これをしないと、C を壊しても古い x64/ のバイナリで全段階が緑になる。
if [ "$clean_build" -eq 1 ] || [ ! -x x64/hello_vuln ] ||
   [ -n "$(find . -maxdepth 1 \( -name '*.c' -o -name '*.S' -o -name 'Makefile' \) -newer x64/hello_vuln 2>/dev/null | head -1)" ]; then
    echo "== ビルド =="
    if [ "$clean_build" -eq 1 ]; then
        run_locked_build x64 sh -c 'rm -rf x64 && make x64' || {
            echo "FAIL x64 のビルド（x86_64-linux-gnu-gcc は入っている？）"
            exit 1
        }
    elif ! run_locked_build x64 make x64; then
        echo "FAIL x64 のビルド（x86_64-linux-gnu-gcc は入っている？）"
        exit 1
    fi
fi
# 失敗時に artifact として拾えるよう、ログは固定パスに置く。
LOGDIR=${LOGDIR:-/tmp/hello-verify-x64}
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

# 判定マーカーは台帳（levels_x64/registry.py）が唯一の正。ここに直書きすると
# 台帳と二重管理になり、片方だけ直したときに静かにずれる（aarch64 の verify.sh と同じ形）。
# ログに出ている marker を、**台帳にある名前の集合**として取り出す。
#   - `grep -F` の部分一致だと `PWNED_ARMHF_LV1` が `PWNED_ARMHF_LV10` に当たる（接頭辞の
#     衝突が11組ある。T57）
#   - 単語境界を要求すると、`b'...\nPWNED_MPROTECT_X64'` のような bytes の repr の中の
#     marker（直前が `n`）に当たらない（実測で Lv17 が偽 FAIL）
# なので「長い名前から順に一致させて取り出し、集合の完全一致で見る」方式にする。
marker_re() {
    "$PY" -c 'from levels_x64 import LEVELS; print("|".join(sorted({v["marker"] for v in LEVELS.values() if v["marker"] and not v["marker"].startswith("SKIP_")}, key=len, reverse=True)))' 2>/dev/null
}

has_marker() {                    # has_marker <marker> "$2"
    [ -n "$1" ] || return 1        # 空の marker は常に偽（`grep -F ""` は何にでも一致する）
    [ -n "${MARKER_RE:-}" ] || return 1
    # `-a`: ログにはシェルコードの生バイトが混ざる。付けないと grep が
    # 「binary file matches」と出力して**一致を取り出さない**（実測で Lv12/Lv15 が偽 FAIL）。
    grep -aoE "$MARKER_RE" "$2" | grep -qxF -- "$1"
}

# 段階ごとの Python 起動を省くため、台帳の (段階, marker, binary) を1回で書き出す（T310）。
"$PY" -c 'from levels_x64 import LEVELS; print("\n".join(f"{k}\t{v.get("marker") or ""}\t{v.get("binary") or ""}" for k, v in LEVELS.items()))' > "$LOGDIR/.markers.tsv" 2>/dev/null || : > "$LOGDIR/.markers.tsv"

marker_of() {
    awk -F '\t' -v k="$1" '$1 == k { print $2; exit }' "$LOGDIR/.markers.tsv"
}

binary_of() {
    awk -F '\t' -v k="$1" '$1 == k { print $3; exit }' "$LOGDIR/.markers.tsv"
}

[ "$quick" -eq 1 ] && echo "[quick] 確率要素のある段階の10回集計は省略"
[ "$repeat" -gt 1 ] && echo "[repeat] 全段階を $repeat 回ずつ回す（1発勝負の段階の取りこぼし検出用）"

pass=0; fail=0; skip=0
skipped=""            # 実際に SKIP した段階（宣言と突き合わせる。T58）

# 1段階を回して、終了コードと判定マーカーの両方を見る。
run() {
    local name="$1" marker log="$LOGDIR/$1.log" i=1 ok=1
    marker=$(marker_of "$name")
    # marker が空だと `grep -q ""` が常に一致し、rc だけで判定したのと同じになる。
    if [ -z "$marker" ]; then
        echo "FAIL $name  (台帳から marker を取れない)"
        fail=$((fail + 1))
        return
    fi
    # --repeat N のときは N 回とも通ることを要求する（1 回でも落ちたら FAIL）。
    local rc=0 t0 dt_ms
    t0=$(now_ms)
    while [ "$i" -le "$repeat" ]; do
        rc=0
        timeout "$STAGE_TIMEOUT" "$PY" "$CLI" --level="$name" > "$log" 2>&1 || rc=$?
        if [ "$rc" -eq 0 ] && has_marker "$marker" "$log"; then
            :
        else
            [ "$rc" -eq 124 ] && printf '\n[verify] timeout %ss (rc=124)\n' "$STAGE_TIMEOUT" >> "$log"
            ok=0
            break
        fi
        i=$((i + 1))
    done
    dt_ms=$(( $(now_ms) - t0 ))
    [ "$dt_ms" -lt 0 ] && dt_ms=0
    printf '%s\t%d.%03d\n' "$name" "$((dt_ms / 1000))" "$((dt_ms % 1000))" >> "$LOGDIR/timings.tsv"
    if [ "$ok" -eq 1 ]; then
        if [ "$repeat" -gt 1 ]; then
            echo "PASS $name ($repeat 回とも)"
        else
            echo "PASS $name"
        fi
        pass=$((pass + 1))
    else
        if [ "$rc" -eq 124 ]; then
            echo "FAIL $name  ($i 回目で落ちた, timeout ${STAGE_TIMEOUT}s)  ログ: $log"
        else
            echo "FAIL $name  ($i 回目で落ちた)  ログ: $log"
        fi
        # CI のログだけで原因が分かるように、失敗した段階のログ末尾をここに出す
        tail -15 "$log" 2>/dev/null | sed 's/^/    /'
        fail=$((fail + 1))
    fi
}

MARKER_RE=$(marker_re)
[ -n "$MARKER_RE" ] || { echo "台帳から marker の集合を取れない" >&2; exit 1; }

echo "== x86_64 の段階（ネイティブ、または qemu-user 越し）=="

# Lv1 は -z execstack でスタックのシェルコードを走らせる段階。qemu-user はゲストの
# スタックを常に rw- でマップし、PT_GNU_STACK の exec ビットを見ないので実演できない
# （実測: ゲストのスタックは rw-p、実行すると SIGSEGV）。判定は "uid=" で見る
# （ペイロード自身の echo に拾われると偽陽性になるため）。
# **marker が空のときは判定しない。** `grep -F ""` は非空のログに必ず一致するので、
# 台帳から marker が消えると Lv1 が無条件 PASS になる（T50。他の段階と同じガード）。
lv1_marker=$(marker_of Lv1)
t0=$(now_ms)
if [ -z "$lv1_marker" ]; then
    echo "FAIL Lv1  (台帳から marker を取れない)"
    fail=$((fail + 1))
elif timeout "$STAGE_TIMEOUT" "$PY" "$CLI" --level=Lv1 > "$LOGDIR/Lv1.log" 2>&1 && has_marker "$lv1_marker" "$LOGDIR/Lv1.log"; then
    echo "PASS Lv1"
    pass=$((pass + 1))
elif [ "$(uname -m)" = "x86_64" ] || [ "$(uname -m)" = "amd64" ]; then
    # ネイティブ x86_64 では -z execstack が効くので、通らないのは本物の失敗。
    # 以前は何でも SKIP に落としていたので、Lv1 が壊れても緑のままだった。
    echo "FAIL Lv1  (ネイティブ x86_64 なのに通らない)  ログ: $LOGDIR/Lv1.log"
    tail -15 "$LOGDIR/Lv1.log" 2>/dev/null | sed 's/^/    /'
    fail=$((fail + 1))
elif grep -q "Traceback" "$LOGDIR/Lv1.log" 2>/dev/null; then
    # **別の理由で落ちている場合は SKIP にしない。** 以前は失敗理由を問わず SKIP だったので、
    # スクリプトが例外で死んでも「SKIP / ALL PASS / exit 0」で緑になった（実演済み。T51）。
    echo "FAIL Lv1  (Traceback が出ている。qemu の制約ではなくスクリプトの異常)"
    tail -15 "$LOGDIR/Lv1.log" | sed 's/^/    /'
    fail=$((fail + 1))
else
    echo "SKIP Lv1: qemu-user はゲストのスタックを rw- でマップするため、-z execstack の段階は実演できない"
    skip=$((skip + 1))
    skipped="$skipped 1"
fi
dt_ms=$(( $(now_ms) - t0 ))
[ "$dt_ms" -lt 0 ] && dt_ms=0
printf 'Lv1\t%d.%03d\n' "$((dt_ms / 1000))" "$((dt_ms % 1000))" >> "$LOGDIR/timings.tsv"

run "Lv2"
run "Lv3"
run "Lv4"
run "Lv5"
run "Lv6"
run "Lv7"
# Lv1 の代替: NX を残したまま mprotect でスタックを実行可能にする段階（qemu でも見える）
run "Lv17"
# Lv14 (SROP): 自作の sigframe で全レジスタを復元する。成功は終了コード 42（exit(42) が走った証拠）
run "Lv14"
# Lv15: 部分 RELRO の printf@got を system に差し替える（aarch64 の Lv15 と対）
run "Lv15"
# Lv19: %s で GOT を読み、libc の先頭が ELF であることまで確かめる（任意読み出し）
run "Lv19"
# Lv8 / Lv9: 番外（正しい書き方 / グローバル変数）。aarch64 の Lv8 / Lv9 と対
run "Lv8"
run "Lv9"
run "Lv11"
# Lv12: 書式文字列の書き込み側。Full RELRO で GOT は不可 → アプリのデータ(g_flag)を %hn で書く
run "Lv12"
# Lv20: 静的リンク（libc.so 無し）で execve を syscall 直叩き。判定はシェルの id 出力
run "Lv20"
# Lv16: 保存 rbp を壊して leave; ret で .bss へピボット（保存 RIP には届かない）
run "Lv16"
# Lv21: ret2dlresolve（libc を1つも漏らさずに system を解決させる）
run "Lv21"
# Lv13: fork サーバで canary を1バイトずつ総当たり（平均 900 fork ほど）
run "Lv13"
# Lv18: PIE の下位 2 バイトだけ書き換えて win へ（リーク無し）
run "Lv18"
# Lv22: FORTIFY は %n と位置指定 %N$ を止めるが、素の %p 連打は通る
run "Lv22"
# Lv23: 範囲検査の無い添字（CWE-129）。相対インデックスで未解決 GOT を書く。
# ベースは /proc から読むので毎回同じ結果になる（10回集計は不要）。
run "Lv23"

# 確率要素のある段階は各10回回して成功率を出す（canary/ASLR/ベースが毎回変わるため、
# 1回の成功は根拠にならない）。--quick では省略する。
if [ "$quick" -eq 0 ]; then
    echo
    # 合格線は 10/10 ではなく MIN_OK（既定 9/10）。0 許容は数ヶ月で必ず破れる（T412）。
    # 取りこぼしがあった回のログは *_fail_*.log に残る。夜間で厳しく見るときは MIN_OK=10。
    echo "== 確率要素のある段階の成功率（各10回、合格線 ${MIN_OK:-9}/10） =="

    run10() {
        local name="$1" marker ok=0 i=1
        marker=$(marker_of "$name")
        if [ -z "$marker" ]; then
            echo "FAIL $name  (台帳から marker を取れない)"
            fail=$((fail + 1))
            return
        fi
        while [ "$i" -le 10 ]; do
            if timeout "$STAGE_TIMEOUT" "$PY" "$CLI" --level="$name" > "$LOGDIR/${name}_$i.log" 2>&1 &&
               has_marker "$marker" "$LOGDIR/${name}_$i.log"; then
                ok=$((ok + 1))
                rm -f "$LOGDIR/${name}_$i.log"   # 成功分は捨てる（残すのは失敗だけ）
            else
                # 失敗した回のログを名前で残す（次の回で上書きされない）。T49。
                mv "$LOGDIR/${name}_$i.log" "$LOGDIR/${name}_fail_$(date +%H%M%S)_$i.log"
            fi
            i=$((i + 1))
        done
        printf '%s 成功率 %s/10\n' "$name" "$ok"
        if [ "$ok" -lt "${MIN_OK:-9}" ]; then
            echo "FAIL $name: 10 回中 $ok 回しか通らなかった"
            # 失敗した回のログ（*_fail_*）があれば、その末尾を出す。常に _1.log を
            # tail する方式だと、_1 が成功していたときに失敗の原因が出ない（T49）。
            for f in "$LOGDIR/${name}_fail_"*; do
                [ -e "$f" ] || continue
                echo "    --- $(basename "$f") の末尾:"
                tail -5 "$f" | sed 's/^/    /'
            done
            fail=$((fail + 1))
        fi
    }
    # 確率要素のある段階は台帳の `flaky` が正（T55）。ここに直書きすると
    # 台帳・verify・README で4重管理になり、外れ方がバラバラだった。
    _flaky=$("$PY" -c 'from levels_x64 import LEVELS, ORDER; print(" ".join(k for k in ORDER if LEVELS[k].get("flaky")))')
    if [ -z "$_flaky" ]; then
        # 空だとループが0回で回り、**10回集計が黙って消える**（実際に踏んだ。T55）
        echo "FAIL: 台帳から flaky の段階を取れない（10回集計が空になる）"
        fail=$((fail + 1))
    fi
    for _name in $_flaky; do
        run10 "$_name"
    done
fi

echo
# **SKIP は宣言したものだけ。** 宣言と実際が食い違えば FAIL にする（未宣言の SKIP で
# 「ALL PASS」にならないように。T58）。
if [ "$(uname -m)" = "x86_64" ] || [ "$(uname -m)" = "amd64" ]; then
    expected_skips=""
else
    expected_skips="1"
fi
# 宣言していない段階が SKIP したら FAIL（宣言した段階が実際は通った、は失敗ではない）
for _lv in $skipped; do
    case " $expected_skips " in
    *" $_lv "*) ;;
    *) echo "FAIL: 宣言していない段階が SKIP した（Lv$_lv / 宣言: ${expected_skips:-なし}）"
       fail=$((fail + 1)) ;;
    esac
done

if [ "$assert_skips" -eq 1 ]; then
    echo "== SKIP の根拠を確認 =="
    for _lv in $expected_skips; do
        bin=$(binary_of "Lv$_lv")
        bin_path=${bin:+x64/$bin}
        if [ -z "$bin_path" ] || [ ! -x "$bin_path" ]; then
            echo "FAIL Lv$_lv: 対象バイナリ (${bin_path:-不明}) が無い → SKIP の根拠にならない"
            fail=$((fail + 1))
            continue
        fi
        case " $skipped " in
        *" $_lv "*)
            if grep -qE 'Traceback|FileNotFoundError|No such file|ModuleNotFoundError|SyntaxError|checksec で確認できない' "$LOGDIR/Lv$_lv.log" 2>/dev/null; then
                echo "FAIL Lv$_lv: 環境制約以外のエラーで落ちた ($LOGDIR/Lv$_lv.log)"
                fail=$((fail + 1))
            else
                echo "Lv$_lv は期待どおり失敗（SKIP の根拠）"
            fi
            ;;
        *)
            echo "FAIL: Lv$_lv は SKIP 予定だったのに SKIP しなかった（通るなら期待リストを更新）"
            fail=$((fail + 1))
            ;;
        esac
    done
fi

if ! "$PY" tools/readme_facts.py --arch x64; then
    echo "FAIL: README の数値がバイナリとずれている（tools/readme_facts.py --arch x64）"
    fail=$((fail + 1))
fi

"$PY" tools/report_timings.py "$LOGDIR/timings.tsv" --warn-sec 60 || true

echo "PASS=$pass FAIL=$fail SKIP=$skip"
# ネイティブ（x86_64 ホスト）では Lv1 も実際に通るので SKIP=0 になる。
# qemu 越しのときだけ SKIP=1（理由は上で出している）。
[ "$fail" -eq 0 ] && echo "ALL PASS (PASS=$pass SKIP=$skip)" || echo "FAIL あり (PASS=$pass FAIL=$fail SKIP=$skip)"
# ここを忘れると、失敗してもスクリプトが 0 で終わって CI が緑になる（実際に踏んだ）
exit "$fail"
