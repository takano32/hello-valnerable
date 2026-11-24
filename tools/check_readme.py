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
import argparse
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

TOOLS_DIR = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(TOOLS_DIR)
for _p in (ROOT, TOOLS_DIR):
    if _p not in sys.path:
        sys.path.insert(0, _p)
from doc_files import doc_paths  # noqa: E402

README = os.path.join(ROOT, "README.md")


_COUNTS = None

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
    """registry から各アーキの段階数を取る（registry は純 Python で外部依存なし）。"""
    global _COUNTS
    if _COUNTS is not None:
        return _COUNTS
    from levels_aarch64 import LEVELS as A
    from levels_armhf import LEVELS as H
    from levels_x64 import LEVELS as X
    _COUNTS = {"aarch64": len(A), "x64": len(X), "armhf": len(H)}
    return _COUNTS


def check_stage_counts(src: str) -> list:
    """README の段階数が registry と合っているか。食い違いの一覧を返す。

    本文には「Lv1〜Lv6 と番外」のような部分的な言及も多いので、**段階数を名乗っている
    決まった文型だけ**を見る（曖昧な正規表現にすると誤検出で埋もれる）。
    """
    counts = arch_counts()
    # 段階番号を講義番号（1〜22）に振り直したので、armhf のように**欠番のある**アーキがある。
    # 「Lv1〜LvN」は最大 ID と、「N段階」は段階数と比べる。
    max_ids = {}
    for arch, mod in (("aarch64", "levels_aarch64"), ("x64", "levels_x64"), ("armhf", "levels_armhf")):
        reg = __import__(f"{mod}.registry", fromlist=["LEVELS"])
        max_ids[arch] = max(int(k[2:]) for k in reg.LEVELS)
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
        if m and int(m.group(1)) + int(m.group(2)) != want:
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


def explicit_anchors_of(src: str) -> set[str]:
    """フェンス外の明示 HTML アンカー `<a id="...">` / `<a name="...">` を抽出する（T383）。"""
    out: set[str] = set()
    fence = None
    for line in src.splitlines():
        m = re.match(r"^\s*(```+|~~~+)", line)
        if m:
            token = m.group(1)[0]
            fence = None if fence == token else (token if fence is None else fence)
            continue
        if fence:
            continue
        for am in re.finditer(r'<a\s+(?:id|name)=["\']([^"\']+)["\']', line):
            out.add(am.group(1).strip())
    return out


def check_external_urls(src: str, live: bool = False, timeout: float = 10.0) -> list[str]:
    """外部 http(s) リンクの構文（および `live=True` 時は HTTP 到達性）を検査する（T268）。"""
    urls = sorted({m.group(1).strip() for m in re.finditer(r"\]\((https?://[^)\s]+)\)", src)})
    bad: list[str] = []
    for url in urls:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc or "." not in parsed.netloc:
            bad.append(f"不正な外部 URL 構文: {url}")
            continue
        if not live:
            continue
        req = urllib.request.Request(url, headers={"User-Agent": "hello-exploit-linkcheck/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                if resp.status >= 400:
                    bad.append(f"HTTP {resp.status}: {url}")
        except urllib.error.URLError as exc:
            bad.append(f"接続失敗 ({exc}): {url}")
    return bad


def _slugs_for_file(path: str, cache: dict[str, set[str]]) -> set[str]:
    """Markdown ファイルの見出し slug と明示アンカー集合をキャッシュ付きで返す。"""
    ap = os.path.abspath(path)
    if ap not in cache:
        with open(ap, encoding="utf-8") as fp:
            src = fp.read()
        cache[ap] = {slug(t) for _, t in headings_of(src)} | explicit_anchors_of(src)
    return cache[ap]


def _check_doc_links(
    src: str,
    doc_dir: str,
    own_slugs: set[str],
    slug_cache: dict[str, set[str]],
    label: str | None = None,
) -> tuple[list[str], list[str]]:
    """単一ドキュメント内の `#anchor`・`file.md#anchor`・相対ファイルリンクを検証する。"""
    bad_anchors: list[str] = []
    missing_files: list[str] = []
    prefix = f"{label}: " if label else ""
    for m in re.finditer(r"\]\(([^)]+)\)", src):
        target = m.group(1).strip()
        if not target or target.startswith(("http://", "https://", "//", "mailto:")):
            continue
        if target.startswith("#"):
            anc = target[1:]
            if anc not in own_slugs:
                bad_anchors.append(f"{prefix}{anc}")
            continue
        if "#" in target:
            file_part, anc = target.split("#", 1)
            resolved = os.path.normpath(os.path.join(doc_dir, file_part))
            if not os.path.exists(resolved):
                missing_files.append(f"{prefix}{target}")
            elif resolved.lower().endswith(".md") and anc not in _slugs_for_file(resolved, slug_cache):
                bad_anchors.append(f"{prefix}{target}")
            continue
        resolved = os.path.normpath(os.path.join(doc_dir, target))
        if not os.path.exists(resolved):
            missing_files.append(f"{prefix}{target}")
    return bad_anchors, missing_files


def _missing_toc_chapters(
    src: str,
    headings: list[tuple[int, str]],
    expected_doc_rels: list[str] | None = None,
) -> list[str]:
    """第 2 階層見出しや分割ドキュメントのうち、`## 目次` からリンクされていないものを返す。"""
    m = re.search(r"^## 目次\n(.*?)(?=^## )", src, re.M | re.S)
    toc_block = m.group(1) if m else ""
    toc_links = set(re.findall(r"\]\((?:\./README\.md)?#([^)]+)\)", toc_block))
    chapters = [t for lv, t in headings if lv == 2 and t != "目次"]
    missing = [t for t in chapters if slug(t) not in toc_links]
    if expected_doc_rels:
        toc_files = {
            os.path.normpath(p.split("#", 1)[0])
            for p in re.findall(r"\]\(([^)#]+\.md(?:#[^)]*)?)\)", toc_block)
        }
        for rel in expected_doc_rels:
            if os.path.normpath(rel) not in toc_files:
                missing.append(rel)
    return missing


def _validate_files(
    targets: list[tuple[str, str]],
    root: str,
    check_external: bool,
    expected_doc_rels: list[str] | None,
) -> int:
    """対象ドキュメント群 `(path, doc_dir)` を検証して終了コードを返す。"""
    bad: list[str] = []
    missing_files: list[str] = []
    missing_toc: list[str] = []
    ext_bad: list[str] = []
    stage_bad: list[str] = []
    slug_cache: dict[str, set[str]] = {}
    contents: dict[str, str] = {}
    multi = len(targets) > 1
    total_slugs = 0

    for path, _doc_dir in targets:
        with open(path, encoding="utf-8") as fp:
            src = fp.read()
        contents[path] = src
        headings = headings_of(src)
        own_slugs = {slug(t) for _, t in headings} | explicit_anchors_of(src)
        slug_cache[os.path.abspath(path)] = own_slugs
        if os.path.basename(path) == "README.md":
            slug_cache[os.path.abspath(os.path.join(root, "README.md"))] = own_slugs
        total_slugs += len(own_slugs)

    for idx, (path, doc_dir) in enumerate(targets):
        src = contents[path]
        own_slugs = slug_cache[os.path.abspath(path)]
        label = os.path.relpath(path, root) if multi else None
        b, mf = _check_doc_links(src, doc_dir, own_slugs, slug_cache, label=label)
        bad.extend(b)
        missing_files.extend(mf)
        ext_bad.extend(check_external_urls(src, live=check_external))
        stage_bad.extend(check_stage_counts(src))
        if idx == 0:
            missing_toc.extend(_missing_toc_chapters(src, headings_of(src), expected_doc_rels))

    if bad:
        print(f"見出しアンカーの切れ {len(bad)} 件:")
        for item in bad:
            print("  -", item)
    else:
        print(f"内部リンク: {total_slugs} 見出しすべて解決")

    if missing_files:
        print(f"ファイルリンクの切れ {len(missing_files)} 件:")
        for f in sorted(set(missing_files)):
            print("  -", f)
    else:
        print("ファイルリンク: すべて実在")

    if ext_bad:
        print(f"外部リンクの異常 {len(ext_bad)} 件:")
        for u in ext_bad:
            print("  -", u)

    if missing_toc:
        print(f"目次に無い章 {len(missing_toc)} 件:")
        for t in missing_toc:
            print("  -", t)

    if stage_bad:
        print(f"段階数の食い違い {len(stage_bad)} 件:")
        for item in stage_bad:
            print("  -", item)
    else:
        counts = arch_counts()
        if counts:
            print("段階数: " + " / ".join(f"{k}={v}" for k, v in counts.items()) + " で README と一致")

    # 目次の欠落も失敗にする（警告だけだと、章を1つ落としても終了コードは 0 のまま
    # になり、CI では検出できない。実測でそうなっていた）。
    return 1 if (bad or missing_files or missing_toc or stage_bad or ext_bad) else 0


def main(readme: str | None = None, root: str | None = None, check_external: bool = False) -> int:
    """README と分割ドキュメントを検査して、問題があれば 1 を返す。

    `readme` / `root` はテスト用に差し替えられる（メタテストが「わざと壊した
    コピー」を渡す）。既定はこのリポジトリの README.md と docs/*.md。
    """
    if readme is not None:
        root_dir = root or os.path.dirname(os.path.abspath(readme))
        abs_root = os.path.abspath(root_dir)
        docs_subdir = os.path.abspath(os.path.join(abs_root, "docs"))
        abs_readme = os.path.abspath(readme)
        doc_dir = docs_subdir if os.path.dirname(abs_readme) == docs_subdir else root_dir
        return _validate_files([(readme, doc_dir)], root_dir, check_external, expected_doc_rels=None)

    root_dir = root or ROOT
    docs = [str(p) for p in doc_paths(Path(root_dir))]
    targets = [(p, os.path.dirname(os.path.abspath(p))) for p in docs]
    extra_rels = [os.path.relpath(p, root_dir) for p in docs[1:]]
    return _validate_files(targets, root_dir, check_external, expected_doc_rels=extra_rels)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="README の内部リンク・ファイルリンク・段階数を検証する")
    ap.add_argument("--readme", default=None, help="検査対象の README.md パス")
    ap.add_argument("--check-external", action="store_true", help="外部 http(s) URL に実際に接続して HTTP 到達性も確認する（T268）")
    cli_args = ap.parse_args()
    sys.exit(main(readme=cli_args.readme, check_external=cli_args.check_external))
