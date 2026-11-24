"""`tools/check_readme.py` 自身のメタテスト。

README をわざと壊したコピーを渡して、`main()` が **1 を返すこと**を固定する。
以前はこの検査が無く、アンカーや目次を壊しても終了コードが 0 のまま（＝CI では
検出できない）状態が残っていた。verify 側は `tests/test_verify_*.py` が
同じ役割を負っているので、lint の入口もここで対にする。
"""
import shutil
import subprocess
from pathlib import Path

import check_readme
import pytest
from doc_files import doc_paths

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def broken(tmp_path):
    """README のコピーを1枚作り、`break_it` で壊して `main()` を回す。"""
    def run(break_it=None):
        """README の複製を書き換えて `check_readme.main()` の終了コードを返す。"""
        copy = tmp_path / "README.md"
        shutil.copyfile(ROOT / "README.md", copy)
        if break_it:
            text = copy.read_text(encoding="utf-8")
            new = break_it(text)
            assert new != text, "壊し方が効いていない（置換対象が見つからない）"
            copy.write_text(new, encoding="utf-8")
        # root は本物のリポジトリを指す（ファイルリンクの検査を素通しさせない）
        return check_readme.main(str(copy), str(ROOT))
    return run


def test_healthy_readme_passes(broken):
    """手を加えていない実 README が検査を通過すること。"""
    assert broken() == 0


def test_healthy_all_docs_pass():
    """README.md と docs/*.md の横断リンク・目次検査がすべて通過すること。"""
    assert check_readme.main(None, str(ROOT)) == 0


def test_dead_anchor_fails(broken):
    """目次の1本を存在しないアンカーに差し替える。"""
    def break_it(text):
        """存在する章リンクを存在しないアンカーへ改変する。"""
        return text.replace("](#3-環境を準備する)", "](#存在しないアンカー)", 1)

    assert broken(break_it) == 1


def test_broken_cross_doc_anchor_fails(broken):
    """他ドキュメントのアンカー切れも検出すること。"""
    def break_it(text):
        """存在する docs/aarch64.md へのアンカーを存在しないものへ改変する。"""
        return text.replace(
            "](./docs/aarch64.md#5-aarch64arm64版を攻略する)",
            "](./docs/aarch64.md#存在しないアンカー)",
            1,
        )

    assert broken(break_it) == 1


def test_missing_file_link_fails(broken):
    """ファイルリンクを存在しないパスに差し替える。"""
    def break_it(text):
        """存在する `./lessons.py` リンクを存在しないファイルパスへ改変する。"""
        return text.replace("](./lessons.py)", "](./no-such-file-here)", 1)

    assert broken(break_it) == 1


def test_chapter_dropped_from_toc_fails(broken):
    """目次から章を1つ落とす（以前は警告だけで終了コードは 0 だった）。"""
    def break_it(text):
        """目次セクションから最初の内部リンク行を 1 行削除する。"""
        lines = text.splitlines(keepends=True)
        start = next(i for i, line in enumerate(lines) if line.startswith("## 目次"))
        for i in range(start + 1, len(lines)):
            if lines[i].startswith("## "):
                break
            if "(#" in lines[i]:
                del lines[i]
                break
        return "".join(lines)

    assert broken(break_it) == 1


def test_stage_count_mismatch_fails(broken):
    """段階数を1つずらす（registry と食い違わせる）。"""
    def break_it(text):
        """記載されている aarch64 段階数を実際より 1 少なく改変する。"""
        return text.replace("Lv1〜Lv23 の23段階が ALL PASS", "Lv1〜Lv22 の22段階が ALL PASS", 1)

    assert broken(break_it) == 1


def test_every_check_reports_where(broken, capsys):
    """壊した箇所が出力に出る（どの行を直すか分かる）。"""
    def break_it(text):
        """目次リンクの 1 つを存在しないアンカーへ改変する。"""
        return text.replace("](#3-環境を準備する)", "](#存在しないアンカー)", 1)

    broken(break_it)
    out = capsys.readouterr().out
    assert "見出しアンカーの切れ" in out and "存在しないアンカー" in out


def test_missing_chapter_is_not_a_warning_only(broken, capsys):
    """目次の欠落が「（警告）」ではなく失敗として出る。"""
    def break_it(text):
        """目次内の最初の章リンク行を削除して目次漏れ状態を作る。"""
        lines = text.splitlines(keepends=True)
        start = next(i for i, line in enumerate(lines) if line.startswith("## 目次"))
        for i in range(start + 1, len(lines)):
            if lines[i].startswith("## "):
                break
            if "(#" in lines[i]:
                del lines[i]
                break
        return "".join(lines)

    broken(break_it)
    out = capsys.readouterr().out
    assert "目次に無い章" in out
    assert "（警告）" not in out


# --- T392: slug() が GitHub の slugger と一致するか（golden fixture）
#
# 期待値は **GitHub の実レンダリングから取った**（`gh api repos/.../readme -H
# "Accept: application/vnd.github.html+json"` の `id="user-content-…"`）。手元の
# slug() と GitHub がずれると、目次のリンクが無反応になるのに lint は緑のままになる
# （実際に ・ と ①②③ の2件で起きた）。
GOLDEN = [
    # 見出し文字列, GitHub が付ける id（実測）
    ("① gdb で「オフセット」を特定する", "-gdb-でオフセットを特定する"),
    ("4. x86_64 を攻略する（Lv1〜Lv22・Lv10 は欠番＋番外）",
     "4-x86_64-を攻略するlv1lv22lv10-は欠番番外"),
    ("5.30. Lv23: 範囲検査の無い添字（CWE-129）", "530-lv23-範囲検査の無い添字cwe-129"),
    ("5.13. Lv2 の対照実験: 固定アドレスを殺しているのは PIE（ASLR ではない）",
     "513-lv2-の対照実験-固定アドレスを殺しているのは-pieaslr-ではない"),
    ("レベル 17: 範囲検査の無い添字で未解決 GOT を書き換える（aarch64 の Lv23 と対）",
     "レベル-17-範囲検査の無い添字で未解決-got-を書き換えるaarch64-の-lv23-と対"),
    ("5.14. Lv8: 「溢れない」を長さで示す", "514-lv8-溢れないを長さで示す"),
    ("付録C. 失敗集（踏んだ罠とその正体）", "付録c-失敗集踏んだ罠とその正体"),
    ("D.3. 32bit ARM（armhf）", "d3-32bit-armarmhf"),
    ("レベル 1: 緩和策なし → 一撃で `/bin/sh`", "レベル-1-緩和策なし--一撃で-binsh"),
    ("5.7. Lv5（書式文字列）は x86_64 と同じ流れで通る", "57-lv5書式文字列は-x86_64-と同じ流れで通る"),
]


@pytest.mark.parametrize("heading,want", GOLDEN)
def test_slug_matches_github(heading, want):
    """`slug()` が GitHub の実 id と一致すること（丸数字・中黒・括弧・空白の扱い）。"""
    assert check_readme.slug(heading) == want


def test_every_heading_id_is_unique():
    """見出しの id が各ファイル内で重複しないこと（重複すると anchor が後勝ちで壊れる）。"""
    for doc in doc_paths(ROOT):
        src = doc.read_text(encoding="utf-8")
        slugs = [check_readme.slug(t) for _, t in check_readme.headings_of(src)]
        dup = {s for s in slugs if slugs.count(s) > 1}
        assert not dup, f"{doc.name}: id が重複: {sorted(dup)}"


# --- T380: フェンスの中の `#` を見出しと数えない
def _write(tmp_path, body: str) -> str:
    """テスト用一時 README.md を書き出しそのパス文字列を返す。"""
    path = tmp_path / "README.md"
    path.write_text(body, encoding="utf-8")
    return str(path)


def test_heading_inside_code_fence_is_not_a_heading(tmp_path):
    """コードブロック内の `# コメント` を幻の見出しとして数えていた。"""
    body = """## 目次
- [本物](#本物の見出し)
- [幻](#幻の見出し)

## 本物の見出し

```console
$ echo hi
# 幻の見出し
```
"""
    # 幻の見出しは実在しないので、そこへのリンクは切れている＝ 1 になる
    assert check_readme.main(_write(tmp_path, body), str(ROOT)) == 1
    # 幻へのリンクを外すと 0（＝幻は見出しとして数えられていない）
    assert check_readme.main(_write(tmp_path, body.replace("- [幻](#幻の見出し)\n", "")), str(ROOT)) == 0


def test_headings_of_skips_fences(tmp_path):
    """コードフェンス（``` / ~~~）内の `#` 行が見出しとして数えられないこと。"""
    body = "# T\n\n```\n# not a heading\n```\n\n## real\n\n~~~\n## also not\n~~~\n"
    got = check_readme.headings_of(body)
    assert got == [(1, "T"), (2, "real")]


# --- T396: shellcheck が無いときに黙って飛ばさない（fail-open の禁止）
def test_shellcheck_missing_fails(tmp_path):
    """PATH から shellcheck を外すと、検査は成功せず失敗する。"""
    empty = tmp_path / "empty"
    empty.mkdir()
    r = subprocess.run([str(ROOT / "tools" / "check_shell.sh")],
                       env={"PATH": str(empty)}, capture_output=True, text=True)
    assert r.returncode != 0, "shellcheck が無いのに成功した（fail-open に戻っている）"
    assert "shellcheck" in (r.stderr + r.stdout)


def test_shellcheck_reports_contract():
    """走ったときは「0 件（版）」を出力に残す（検査の存在を証拠にする）。"""
    if not shutil.which("shellcheck"):
        pytest.skip("この環境に shellcheck が無い")
    r = subprocess.run([str(ROOT / "tools" / "check_shell.sh")],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    assert "shellcheck: 0 件" in r.stdout and "version" not in r.stdout


def test_lint_recipe_calls_the_script():
    """make lint が shellcheck を直接持たず、失敗する側のスクリプトを呼ぶこと。"""
    src = (ROOT / "Makefile").read_text(encoding="utf-8")
    lint = src[src.index("\nlint:"):]
    lint = lint[:lint.index("\n\n")]
    assert "tools/check_shell.sh" in lint
    assert "スキップ" not in lint
    assert "verify.yaml" in lint


def test_warncheck_target_covers_all_arches():
    """make warncheck が3アーキを -j1 -B でビルドし、失敗と warning を両方落とすこと（T456）。"""
    src = (ROOT / "Makefile").read_text(encoding="utf-8")
    wc = src[src.index("\nwarncheck:"):]
    wc = wc[:wc.index("\n\n")]
    for arch in ("aarch64", "x64", "armhf"):
        assert arch in wc, f"warncheck に {arch} が無い"
    assert "-j1" in wc and "-B" in wc and "warning:" in wc
