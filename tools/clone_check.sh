#!/bin/bash
# まっさらな clone で「読者の初回体験」が通るかを確かめる（`make clone-check`）。
#
# git に入れ忘れたファイル、.gitignore が効きすぎて生成物しか無い、といった事故は
# **手元の作業ツリーでは絶対に出ない**（手元にはファイルがあるため）。ここでは
# 一時ディレクトリに clone し直して、ビルド → 3アーキの quick 検証 → lint → test まで通す。
#
# 使い方: tools/clone_check.sh [--keep]
#   --keep を付けると、確認に使ったディレクトリを残して場所を表示する。
set -u

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
REPO="${CLONE_CHECK_REPO:-git@github.com:takano32/hello-exploit.git}"
BASE_TMP="${CLONE_CHECK_TMPDIR:-}"
if [ -z "$BASE_TMP" ]; then
    case "${TMPDIR:-}" in
        ""|/tmp|/tmp/*|/var|/var/*) BASE_TMP="$REPO_ROOT/.tmp" ;;
        *) BASE_TMP="$TMPDIR" ;;
    esac
fi
mkdir -p "$BASE_TMP"
DIR="$(mktemp -d "$BASE_TMP/clone-check.XXXXXX")"
KEEP="${1:-}"

cleanup() {
    if [ "$KEEP" != "--keep" ] && [ -n "$DIR" ] && [ -d "$DIR" ]; then
        cd / && rm -rf -- "$DIR"
    fi
}
trap cleanup EXIT

echo "== clone: $REPO → $DIR"
if ! git clone -q "$REPO" "$DIR"; then
    echo "clone に失敗した（SSH_AUTH_SOCK を確認: ls -t ~/.ssh/agent/*.agent.*）" >&2
    # 失敗時も一時ディレクトリを残さない（前は 146MB の clone が残った）
    # 変数が空のまま rm -rf に渡ると事故になるので、cleanup trap に任せる。
    exit 1
fi
mkdir -p "$DIR/.tmp"
export TMPDIR="$DIR/.tmp"
cd "$DIR" || exit 1
echo "   HEAD: $(git log --oneline -1)"

fail=0
LOG_TMP="$DIR/.clone-check.out"
run() {
    local label="$1"; shift
    if "$@" > "$LOG_TMP" 2>&1; then
        echo "OK   $label"
    else
        echo "FAIL $label"
        tail -10 "$LOG_TMP" | sed 's/^/     /'
        fail=1
    fi
}

run "make hello"                make
run "echo hello | ./hello"    bash -c 'printf "hello\n" | ./hello | grep -qx "hello"'
run "make aarch64"            make aarch64
run "make x64"                make x64
run "make armhf"              make armhf
run "verify.sh --quick"       ./verify.sh --quick
run "verify_x64.sh --quick"   ./verify_x64.sh --quick
run "verify_armhf.sh --quick" ./verify_armhf.sh --quick
run "make lint"               make lint
run "make test"               make test
run "make list"               make list
run "exploit_aarch64 --list"  /usr/bin/python3 exploit_aarch64.py --list
run "exploit_x64 --list"      /usr/bin/python3 exploit_x64.py --list
run "exploit_armhf --list"    /usr/bin/python3 exploit_armhf.py --list

if [ "$KEEP" = "--keep" ]; then
    echo "== 残した: $DIR"
fi
exit "$fail"
