# -*- coding: utf-8 -*-
"""ビルド生成物（ELF）が git に入っていないことを見る。

`hello_aarch64_global` と `hello_armhf_global` を、段階を足したときに一緒にコミットして
しまった（.gitignore の漏れ）。生成物を追跡すると、リビルドのたびに差分が出て、
clone しただけで古いバイナリが付いてくる。拡張子ではなく中身（ELF マジック）で見る。
"""
import os
import re
import subprocess

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _tracked():
    cp = subprocess.run(["git", "-C", ROOT, "ls-files"], capture_output=True, text=True)
    if cp.returncode != 0:
        return []
    return [p for p in cp.stdout.splitlines() if p]


def test_no_tracked_elf_binaries():
    bad = []
    for rel in _tracked():
        path = os.path.join(ROOT, rel)
        try:
            with open(path, "rb") as fh:
                if fh.read(4) == b"\x7fELF":
                    bad.append(rel)
        except OSError:
            continue
    assert not bad, f"ビルド生成物が追跡されている: {bad}"


def _makefile():
    return open(os.path.join(ROOT, "Makefile"), encoding="utf-8").read()


def _assignments(text: str) -> dict:
    """`NAME = value` / `NAME = a b \\` + 行継続 を辞書にする（`:=' は除く）。"""
    # 行継続を1行に畳む
    flat = re.sub(r"\\\n\s*", " ", text)
    out = {}
    for m in re.finditer(r"^([A-Z][A-Z0-9_]*)\s*[:?]?=\s*([^#\n]*)$", flat, re.M):
        out[m.group(1)] = m.group(2).strip()
    return out


def _expand(value: str, vars_: dict, depth: int = 6) -> str:
    """`$(NAME)` を再帰的に展開する（Makefile の変数を素朴に追う）。"""
    for _ in range(depth):
        new = re.sub(r"\$\(([A-Z][A-Z0-9_]*)\)",
                     lambda m: vars_.get(m.group(1), ""), value)
        if new == value:
            break
        value = new
    return value


def _built_names() -> set:
    """Makefile が作る `hello*` の名前を、変数展開して全部集める。

    以前は `-o hello_xxx` の形を拾っていたが、Makefile は `-o $@` なので **0 件**しか
    取れず、`missing` が常に空でこのテストは原理的に落ちなかった（T52）。
    """
    text = _makefile()
    vars_ = _assignments(text)
    names = set()

    # (a) 変数の値そのもの（`VULN = hello_vuln`、`TARGET = hello`）
    for value in vars_.values():
        for token in _expand(value, vars_).split():
            if re.fullmatch(r"hello[A-Za-z0-9_]*", token):
                names.add(token)

    # (b) 規則のターゲット（`$(VULN): hello.c`）と `-o` の引数（将来 $@ をやめた場合）
    for target in re.findall(r"^\$?\(?([A-Z][A-Z0-9_]*)\)?:\s", text, re.M):
        for token in _expand(vars_.get(target, ""), vars_).split():
            if re.fullmatch(r"hello[A-Za-z0-9_]*", token):
                names.add(token)
    for token in re.findall(r"-o\s+([A-Za-z0-9_$()]+)", text):
        for word in _expand(token, vars_).split():
            if re.fullmatch(r"hello[A-Za-z0-9_]*", word):
                names.add(word)

    # (c) `$(MAKE) -C .x64build variants` のように、変数を経由して作られる一覧
    for key in ("X64BINS", "AARCH64_BINS", "ARMHF_BINS", "VARIANTS"):
        for token in _expand(vars_.get(key, ""), vars_).split():
            if re.fullmatch(r"hello[A-Za-z0-9_]*", token):
                names.add(token)
    return names


def test_built_names_are_discoverable():
    """名前を1つも拾えていなければ、このテストは何も守っていない（T52 の再発防止）。"""
    names = _built_names()
    assert len(names) >= 30, f"Makefile から生成物の名前を拾えていない: {sorted(names)}"
    assert {"hello", "hello_vuln", "hello_aarch64_idx", "hello_armhf_idx"} <= names


def test_gitignore_covers_built_binaries():
    """Makefile が作る名前（hello*）が .gitignore に入っているか。"""
    entries = {l.strip() for l in
               open(os.path.join(ROOT, ".gitignore"), encoding="utf-8").read().splitlines()}
    names = _built_names()
    missing = sorted(n for n in names if f"/{n}" not in entries)
    assert not missing, f".gitignore に無い生成物: {missing}"
