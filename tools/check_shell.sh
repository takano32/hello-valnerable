#!/bin/sh
# シェルスクリプトを shellcheck で検査する。
#
# **shellcheck が無ければ失敗する。** 以前は「無いのでスキップ」と出して成功扱い
# （fail-open）だったので、入っていない環境では検査が丸ごと消えていた。CI のランナー
# イメージには入っていたが、版は固定されておらず（実測: ランナー 0.9.0 / 手元 0.11.0）、
# 「lint が緑」の意味が環境で変わっていた。いまは workflow の apt で明示的に入れる。
set -eu

cd "$(dirname "$0")/.."

if ! command -v shellcheck >/dev/null 2>&1; then
    echo "shellcheck が無い。検査を飛ばさずに失敗する（apt install shellcheck）" >&2
    exit 1
fi

# 警告以上で落とす（info/style は出さない）。
shellcheck -S warning verify.sh verify_x64.sh verify_armhf.sh tools/*.sh

# `#!/bin/sh` のスクリプトは POSIX sh として構文・シェル方言も確認する（T150）。
for sh_script in verify.sh tools/check_shell.sh; do
    sh -n "$sh_script"
    shellcheck -s sh -S warning "$sh_script"
    if command -v dash >/dev/null 2>&1; then
        dash -n "$sh_script"
    fi
done

# 契約行: 「検査が実際に走って 0 件だった」ことを出力に残す（版つき）。
echo "shellcheck: 0 件（$(shellcheck --version | awk '/^version:/{print $2}')）"
