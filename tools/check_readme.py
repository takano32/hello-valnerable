#!/usr/bin/python3
# -*- coding: utf-8 -*-
"""README の自己点検。`make lint` から呼ぶ。

見るもの:
  1. 内部リンク（`](#slug)`）が、実在する見出しの slug に解決するか
  2. 相対パスのリンク（`](./file.py)`）が、実在するファイルを指しているか
  3. 目次（`## 目次` の節）に載っている章が、実際の `## ` 見出しと一致するか
  4. 目次から漏れている `## ` 見出し（警告のみ）
  5. 本文に出てくる段階数（`Lv1〜LvN` / `N段階`）が、registry の実数と一致するか

5 は「段階を足したのに README の数字が古い」を捕まえるためにある。実際に aarch64 が
20 段階のまま/22 段階に統一し忘れ、x64 の PASS 数が 16 のまま、といった食い違いが何度も出た。

2 は「モジュールを分割・改名したのに README のリンクが古い」を捕まえるためにある
（実際に `levels/` → `levels_aarch64/` の改名で見落としが出た）。

slug の作り方は GitHub 風（小文字化・記号除去・空白をハイフンに）。完全な再現では
ないが、この README で使っている範囲（英数字・日本語・括弧・ピリオド）は合う。
"""
import os
import re
import sys

README = "README.md"
_COUNTS = None
# `python3 tools/check_readme.py` で走らせると sys.path が tools/ になるので、
# リポジトリ直下（registry のある場所）を足しておく。
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def slug(text: str) -> str:
    """GitHub の見出しアンカーに寄せた slug。"""
    s = text.strip().lower()
    # 記号を落とす（バッククォート・括弧・コロン・スラッシュ・ピリオドなど）
    # GitHub の slugger が落とす文字: U+30FB（・）と U+2460〜U+24FF（①②③ などの囲み英数字、
    # Unicode の category No）。Python の \w はこれらを通すので、明示的に除外する。
    s = re.sub(r"[\u2460-\u24ff]", "", s)
    s = re.sub(r"[^\w\u3040-\u30fa\u30fc-\u30ff\u4e00-\u9fff \-]", "", s)
    s = s.replace(" ", "-")
    return s


def arch_counts() -> dict:
    """registry から各アーキの段階数を取る（pwntools が無い環境では空を返して検査を飛ばす）。"""
    global _COUNTS
    if _COUNTS is not None:
        return _COUNTS
    try:
        from levels_aarch64 import LEVELS as A
        from levels_x64 import LEVELS as X
        from levels_armhf import LEVELS as H
    except Exception as e:                      # noqa: BLE001
        print(f"段階数の検査: 飛ばした（registry を読めない: {e.__class__.__name__}）")
        return {}
    _COUNTS = {"aarch64": len(A), "x64": len(X), "armhf": len(H)}
    return _COUNTS


def check_stage_counts(src: str) -> list:
    """README の段階数が registry と合っているか。食い違いの一覧を返す。

    本文には「Lv1〜Lv6 と番外」のような部分的な言及も多いので、**段階数を名乗っている
    決まった文型だけ**を見る（曖昧な正規表現にすると誤検出で埋もれる）。
    """
    counts = arch_counts()
    if not counts:
        return []
    # 段階番号を講義番号（1〜22）に振り直したので、armhf のように**欠番のある**アーキがある。
    # 「Lv1〜LvN」は最大 ID と、「N段階」は段階数と比べる。
    max_ids = {}
    try:
        for arch, mod in (("aarch64", "levels_aarch64"), ("x64", "levels_x64"), ("armhf", "levels_armhf")):
            reg = __import__(f"{mod}.registry", fromlist=["LEVELS"])
            max_ids[arch] = max(int(k[2:]) for k in reg.LEVELS)
    except Exception:                            # noqa: BLE001
        max_ids = dict(counts)
    patterns = [
        (r"第5章に Lv1〜Lv(\d+) を置いています", "aarch64"),
        (r"Lv1〜Lv(\d+) の\d+段階が ALL PASS", "aarch64"),
        (r"AArch64（ARM64）を攻略する（Lv1〜Lv(\d+)）", "aarch64"),
        (r"\*\*armhf[^*]*Lv1〜Lv(\d+)", "armhf"),
        (r"\*\*Lv1〜Lv(\d+) を移植してある\*\*", "armhf"),
        (r"いまは Lv(\d+) だけ", "armhf"),
        (r"clean build してから (\d+) 段階", "aarch64"),
        (r"armhf の(\d+)段階をまとめて", "armhf"),
        (r"`levels_armhf/`[^。]*\*\*Lv1〜Lv(\d+)\*\*", "armhf"),
    ]
    bad = []
    total = sum(counts.values())
    for line in src.splitlines():
        # 「3アーキの全N段階」「合計N段階」は3アーキの合計と比べる
        for m in re.finditer(r"(?:3アーキの全|合計)(\d+)段階", line):
            if int(m.group(1)) != total:
                bad.append(f"全体: `{m.group(0)}` だが合計は {total} 段階 → {line.strip()[:60]}")
        # 「21 段階 PASS + SKIP 1」は合計が、「21/22」は分母が全段階数と合うことを見る
        # （逆向きの実測が 20/21 や 20 段階 PASS のまま古くなっていた）。
        want = counts["aarch64"]
        m = re.search(r"(\d+) 段階 PASS \+ SKIP (\d+)", line)
        if m:
            if int(m.group(1)) + int(m.group(2)) != want:
                bad.append(f"aarch64: `{m.group(0)}` の合計が {want} でない → {line.strip()[:60]}")
        m = re.search(r"逆向き.*?(\d+)/(\d+)", line)
        if m and int(m.group(2)) != want:
            bad.append(f"aarch64: `{m.group(1)}/{m.group(2)}` の分母が {want} でない → {line.strip()[:60]}")
        for pat, arch in patterns:
            m = re.search(pat, line)
            if not m:
                continue
            # 「Lv1〜LvN」は最大 ID、「N段階」は段階数と比べる
            want = max_ids[arch] if "Lv1〜" in m.group(0) else counts[arch]
            if int(m.group(1)) != want:
                bad.append(f"{arch}: `{m.group(0)}` だが registry は最大 Lv{max_ids[arch]} / {counts[arch]} 段階 → {line.strip()[:60]}")
    return bad


def headings_of(src: str) -> list[tuple[int, str]]:
    """フェンス（``` / ~~~）の中の `#` 行を除いた見出し一覧 `(レベル, 見出し)`。

    素の `re.finditer(r"^(#{1,4}) (.+)$", src, re.M)` だと、コードブロックの中の
    シェルコメント（`# 22段階を1回ずつ` など）を見出しと数えてしまう。実測では
    幻の見出しが 5 件あり、死んだリンクがその幻の slug に当たって偽 PASS し得た。
    """
    out: list[tuple[int, str]] = []
    fence = None
    for line in src.splitlines():
        m = re.match(r"^\s*(```+|~~~+)", line)
        if m:
            token = m.group(1)[0]
            fence = None if fence == token else (token if fence is None else fence)
            continue
        if fence:
            continue
        m = re.match(r"^(#{1,4}) (.+)$", line)
        if m:
            out.append((len(m.group(1)), m.group(2)))
    return out


def main(readme: str | None = None, root: str | None = None) -> int:
    """README を検査して、問題があれば 1 を返す。

    `readme` / `root` はテスト用に差し替えられる（メタテストが「わざと壊した
    コピー」を渡す）。既定はこのリポジトリの README と、その置いてあるディレクトリ。
    """
    readme = readme or README
    root = root or os.path.dirname(os.path.abspath(readme))
    src = open(readme, encoding="utf-8").read()

    headings = headings_of(src)
    slugs = {slug(t) for _, t in headings}

    # 1) 見出しアンカー
    bad = [m.group(1) for m in re.finditer(r"\]\(#([^)]+)\)", src)
           if m.group(1) not in slugs]

    # 2) 相対パスのファイルリンク（http/https/アンカーは対象外）
    missing_files = []
    for m in re.finditer(r"\]\(([^)#:]+)\)", src):
        target = m.group(1).strip()
        if target.startswith(("http", "//", "mailto:")):
            continue
        path = os.path.normpath(os.path.join(root, target.split("#")[0]))
        if not os.path.exists(path):
            missing_files.append(target)

    # 3) 目次
    toc_body = ""
    m = re.search(r"^## 目次\n(.*?)(?=^## )", src, re.M | re.S)
    if m:
        toc_body = m.group(1)
    toc_links = set(re.findall(r"\]\(#([^)]+)\)", toc_body))
    chapters = [t for lv, t in headings if lv == 2 and t != "目次"]
    missing = [t for t in chapters if slug(t) not in toc_links]

    if bad:
        print(f"見出しアンカーの切れ {len(bad)} 件:")
        for b in bad:
            print("  -", b)
    else:
        print(f"内部リンク: {len(slugs)} 見出しすべて解決")

    if missing_files:
        print(f"ファイルリンクの切れ {len(missing_files)} 件:")
        for f in sorted(set(missing_files)):
            print("  -", f)
    else:
        print("ファイルリンク: すべて実在")

    if missing:
        print(f"目次に無い章 {len(missing)} 件:")
        for t in missing:
            print("  -", t)

    stage_bad = check_stage_counts(src)
    if stage_bad:
        print(f"段階数の食い違い {len(stage_bad)} 件:")
        for b in stage_bad:
            print("  -", b)
    else:
        counts = arch_counts()
        if counts:
            print("段階数: " + " / ".join(f"{k}={v}" for k, v in counts.items()) + " で README と一致")

    # 目次の欠落も失敗にする（警告だけだと、章を1つ落としても終了コードは 0 のまま
    # になり、CI では検出できない。実測でそうなっていた）。
    return 1 if (bad or missing_files or missing or stage_bad) else 0


if __name__ == "__main__":
    sys.exit(main())
