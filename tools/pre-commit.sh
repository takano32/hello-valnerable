#!/bin/sh
# git pre-commit フック（T238 / T243）。
# 有効化: ln -sf ../../tools/pre-commit.sh .git/hooks/pre-commit
# バイナリ・core ダンプの混入防止（test_no_binaries.py）、シェルスクリプト構文（check_shell.sh）、
# README リンク・段階数整合（check_readme.py）をコミット前に高速検査する。
set -eu

cd "$(git rev-parse --show-toplevel)" || exit 1

./tools/check_shell.sh
/usr/bin/python3 tools/check_readme.py
/usr/bin/python3 -m pytest -q tests/test_no_binaries.py
