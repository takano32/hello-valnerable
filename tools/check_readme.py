#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""README の自己点検。`make lint` から呼ぶ。

見るもの:
  1. 内部リンク（`](#slug)`）が、実在する見出しの slug に解決するか
  2. 目次（`## 目次` の節）に載っている章が、実際の `## ` 見出しと一致するか
  3. 目次から漏れている `## ` 見出し（警告のみ）

slug の作り方は GitHub 風（小文字化・記号除去・空白をハイフンに）。完全な再現では
ないが、この README で使っている範囲（英数字・日本語・括弧・ピリオド）は合う。
"""
import re
import sys

README = "README.md"


def slug(text: str) -> str:
    """GitHub の見出しアンカーに寄せた slug。"""
    s = text.strip().lower()
    # 記号を落とす（バッククォート・括弧・コロン・スラッシュ・ピリオドなど）
    s = re.sub(r"[^\w\u3040-\u30ff\u4e00-\u9fff \-]", "", s)
    s = s.replace(" ", "-")
    return s


def main() -> int:
    src = open(README, encoding="utf-8").read()

    headings = [(len(m.group(1)), m.group(2)) for m in
                re.finditer(r"^(#{1,4}) (.+)$", src, re.M)]
    slugs = {slug(t) for _, t in headings}

    bad = []
    for m in re.finditer(r"\]\(#([^)]+)\)", src):
        if m.group(1) not in slugs:
            bad.append(m.group(1))

    # 目次の節（## 目次 〜 次の ## ）
    toc_body = ""
    m = re.search(r"^## 目次\n(.*?)(?=^## )", src, re.M | re.S)
    if m:
        toc_body = m.group(1)
    toc_links = set(re.findall(r"\]\(#([^)]+)\)", toc_body))

    chapters = [t for lv, t in headings if lv == 2 and t != "目次"]
    missing = [t for t in chapters if slug(t) not in toc_links]

    if bad:
        print(f"内部リンク切れ {len(bad)} 件:")
        for b in bad:
            print("  -", b)
    else:
        print(f"内部リンク: {len(slugs)} 見出しすべて解決")

    if missing:
        print(f"目次に無い章 {len(missing)} 件（警告）:")
        for t in missing:
            print("  -", t)

    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
