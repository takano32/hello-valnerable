#!/bin/bash
# x86_64 版の段階を、aarch64 ホストで qemu-user 越しに回す。
#
# 前提: qemu-user / x86_64-linux-gnu-gcc / libc6-dev-amd64-cross が入っていること。
# バイナリは `x64/` にクロスビルドしたものを使う（ホストの aarch64 版は壊さない）。
# 先に `make x64` を実行しておくこと。
set -u
cd "$(dirname "$0")" || exit 1

# --quick（または QUICK=1）: 確率要素のある段階の10回集計を省く（push/PR 用）。
# 夜間は各10回。aarch64 側（verify.sh）と同じ扱いに揃えてある。
quick=0
for a in "$@"; do
    [ "$a" = "--quick" ] && quick=1
done
[ "${QUICK:-0}" = "1" ] && quick=1
[ "$quick" -eq 1 ] && echo "[quick] 確率要素のある段階の10回集計は省略"

pass=0; fail=0; skip=0
run() {
    local name="$1" file="$2" marker="$3"
    if timeout 120 /usr/bin/python3 "$file" > /tmp/x64_$name.log 2>&1 && grep -q "$marker" /tmp/x64_$name.log; then
        echo "PASS $name ($file)"
        pass=$((pass+1))
    else
        echo "FAIL $name ($file)  ログ: /tmp/x64_$name.log"
        # CI のログだけで原因が分かるように、失敗した段階のログ末尾をここに出す
        tail -15 "/tmp/x64_$name.log" 2>/dev/null | sed 's/^/    /'
        fail=$((fail+1))
    fi
}

echo "== x86_64 の段階（qemu-user 越し）=="
# Lv1 は -z execstack でスタックのシェルコードを走らせる段階。qemu-user はゲストの
# スタックを常に rw- でマップし、PT_GNU_STACK の exec ビットを見ないので実演できない
# （実測: ゲストのスタックは rw-p、実行すると SIGSEGV）。判定を "PWNED" にすると
# ペイロード自身の echo に拾われて偽陽性になるため、シェルの出力である "uid=" で見る。
if timeout 120 /usr/bin/python3 exploit.py > /tmp/x64_Lv1.log 2>&1 && grep -q "uid=" /tmp/x64_Lv1.log; then
    echo "PASS Lv1 (exploit.py)"
    pass=$((pass+1))
else
    echo "SKIP Lv1 (exploit.py): qemu-user はゲストのスタックを rw- でマップするため、-z execstack の段階は実演できない"
    skip=$((skip+1))
fi
run "Lv2"  exploit_aslr.py    "PWNED_WITH_ASLR_ON"
run "Lv3"  exploit_aslr.py    "PWNED"     || true
run "Lv4"  exploit_default.py "シェルには到達できない"
run "Lv5"  exploit_fmt.py     "PWNED_FULL_MITIGATION"
run "Lv6"  exploit_read.py    "PWNED_READ_NOFMT"
run "Lv7"  exploit_win.py     "SHELL_VIA_RET2WIN"
# Lv1 の代替: NX を残したまま mprotect でスタックを実行可能にする段階（qemu でも見える）
run "Lv1b" exploit_mprotect.py "PWNED_MPROTECT_X64"
# SROP: 自作の sigframe で全レジスタを復元する。成功は終了コード 42（exit(42) が走った証拠）
run "SROP" exploit_srop.py    "SROP_EXIT_42"
# Lv15: 部分 RELRO の printf@got を system に差し替える（aarch64 の Lv15 と対）
run "Lv15" exploit_fmt_lazy.py "GOT_OVERWRITE_LV15"
# Lv19: %s で GOT を読み、libc の先頭が ELF であることまで確かめる（任意読み出し）
run "Lv19" exploit_fmt_read.py "ARBITRARY_READ_LV19"
# Lv20: 静的リンク（libc.so 無し）で execve を syscall 直叩き。判定はシェルの id 出力
run "Lv20" exploit_static.py  "STATIC_SYSCALL_LV20"
# Lv16: 保存 rbp を壊して leave; ret で .bss へピボット（保存 RIP には届かない）
run "Lv16" exploit_pivot.py   "PIVOT_LV16"
# Lv21: ret2dlresolve（libc を1つも漏らさずに system を解決させる）
run "Lv21" exploit_dl.py      "DLRESOLVE_LV21"
# Lv13: fork サーバで canary を1バイトずつ総当たり（平均 900 fork ほど）
run "Lv13" exploit_fork.py    "FORK_CANARY_LV13"
# Lv18: PIE の下位 2 バイトだけ書き換えて win へ（リーク無し）
run "Lv18" exploit_pie.py     "PIE_PARTIAL_LV18"

# 確率要素のある段階は各10回回して成功率を出す（canary/ASLR/ベースが毎回変わるため、
# 1回の成功は根拠にならない）。--quick では省略する。
if [ "$quick" -eq 0 ]; then
    echo
    echo "== 確率要素のある段階の成功率（各10回） =="
    run10() {
        local name="$1" file="$2" marker="$3" ok=0 i=1
        while [ "$i" -le 10 ]; do
            if timeout 120 /usr/bin/python3 "$file" > "/tmp/x64_${name}_$i.log" 2>&1 &&
               grep -q "$marker" "/tmp/x64_${name}_$i.log"; then
                ok=$((ok + 1))
            fi
            i=$((i + 1))
        done
        printf '%s 成功率 %s/10\n' "$name" "$ok"
        if [ "$ok" -ne 10 ]; then
            echo "FAIL $name ($file): 10 回中 $ok 回しか通らなかった"
            tail -5 "/tmp/x64_${name}_1.log" 2>/dev/null | sed 's/^/    /'
            fail=$((fail + 1))
        fi
    }
    run10 "Lv5"  exploit_fmt.py      "PWNED_FULL_MITIGATION"
    run10 "Lv6"  exploit_read.py     "PWNED_READ_NOFMT"
    run10 "Lv15" exploit_fmt_lazy.py "GOT_OVERWRITE_LV15"
    run10 "Lv19" exploit_fmt_read.py "ARBITRARY_READ_LV19"
    run10 "Lv18" exploit_pie.py      "PIE_PARTIAL_LV18"
    run10 "Lv13" exploit_fork.py     "FORK_CANARY_LV13"
fi

echo
echo "PASS=$pass FAIL=$fail SKIP=$skip"
# ネイティブ（x86_64 ホスト）では Lv1 も実際に通るので SKIP=0 になる。
# qemu 越しのときだけ SKIP=1（理由は上で出している）。
[ "$fail" -eq 0 ] && echo "ALL PASS (PASS=$pass SKIP=$skip)" || echo "FAIL あり (PASS=$pass FAIL=$fail SKIP=$skip)"
# ここを忘れると、失敗してもスクリプトが 0 で終わって CI が緑になる（実際に踏んだ）
exit "$fail"
