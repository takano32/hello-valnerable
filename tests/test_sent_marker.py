"""攻撃側が送る文字列に、判定用のマーカーを「裸」で入れていないか。

題材（hello*.c）は scanf で読んだ入力をそのまま printf("%s") で返す。つまり
**送った文字列はそのまま出力に出る**ので、送信ペイロードに台帳のマーカーを
裸で入れると、シェルが取れていなくても verify の判定が満たされ得る。

2026-10-31 のレビューでこの形を1件見つけた（x64 Lv2 の `CMD`）。文字列を
`stage_marker(n)` で組み立てていたため、マーカーを直書きしていないかを見る
`test_marker_source.py` をすり抜けていた。ここでは「送る側」に注目して、
送信文字列中のマーカーが必ず `${IFS}` 区切り＋`OK` 付きになっていることを固定する。

規約:
  echo${IFS}<marker>${IFS}OK   （シェルが動けば "<marker> OK" に展開される）
  → 題材が echo した場合は "${IFS}" が残るので "<marker> OK" にはならない
"""
import ast
import pathlib

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
PACKAGES = ("levels_aarch64", "levels_x64", "levels_armhf")

# 攻撃側が「送る」関数。書き込み・送信系を全部拾う
SEND_ATTRS = {
    "write", "send", "sendline", "sendafter", "sendlineafter",
    "sendafterline", "writeline",
}


def _modules():
    for pkg in PACKAGES:
        for path in sorted((ROOT / pkg).glob("lv*.py")):
            yield pkg, path


def _segment(source, node):
    seg = ast.get_source_segment(source, node)
    return seg or ""


def _sends(tree, source):
    """(説明, ソース断片) を返す。送信呼び出しと、CMD という名前の定数。"""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in SEND_ATTRS:
                yield f"{node.lineno} 行目の {node.func.attr}()", _segment(source, node)
        elif isinstance(node, ast.Assign):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name) and tgt.id.upper().startswith("CMD"):
                    yield f"{node.lineno} 行目の {tgt.id}", _segment(source, node.value)


def _has_ifs(seg: str) -> bool:
    """f-string の中では `${{IFS}}`、素の bytes では `${IFS}` と書く。どちらも受ける。"""
    return "${IFS}" in seg or "${{IFS}}" in seg


@pytest.mark.parametrize("pkg,path", list(_modules()), ids=lambda v: str(v))
def test_sent_strings_do_not_carry_bare_marker(pkg, path):
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    bad = []
    for where, seg in _sends(tree, source):
        if "stage_marker(" not in seg and "MARKER" not in seg:
            continue
        # 送信文字列がマーカーに触れているなら、必ず展開後の形で判定できるようにする
        if not _has_ifs(seg) or "OK" not in seg:
            bad.append(f"{where}: {seg.strip()[:120]}")
    assert not bad, (
        "送信文字列にマーカーを裸で入れている（シェル未起動でも echo で一致し得る）。"
        "echo${IFS}<marker>${IFS}OK の形にして、判定は '<marker> OK' で行う:\n  "
        + "\n  ".join(bad)
    )


def _bare_marker_judges(tree, source):
    """「マーカーが出たか」だけを見ている判定（`in` 比較で、`OK` を伴わないもの）。"""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Compare):
            continue
        if not any(isinstance(op, ast.In) for op in node.ops):
            continue
        seg = _segment(source, node)
        if ("stage_marker(" in seg or "MARKER" in seg) and "OK" not in seg:
            yield node.lineno, seg


@pytest.mark.parametrize("pkg,path", list(_modules()), ids=lambda v: str(v))
def test_bare_marker_judge_and_marker_carrying_send_do_not_mix(pkg, path):
    """裸の marker 判定と、marker を載せた送信を同じ段階で併用しない。

    `${IFS}` 区切りにしても、送った文字列そのものが echo されれば
    `<marker>` は部分文字列として現れる。だから「OK を伴わない判定」を使う段階は、
    送信側にマーカーを一切載せない（マーカーはシェルや題材が出す）。
    """
    source = path.read_text(encoding="utf-8")
    tree = ast.parse(source)
    judges = list(_bare_marker_judges(tree, source))
    if not judges:
        return
    sends = [(w, s) for w, s in _sends(tree, source)
             if "stage_marker(" in s or "MARKER" in s]
    assert not sends, (
        "裸の marker 判定（`marker in out`）と、marker を載せた送信が同居している。"
        "判定を '<marker> OK' に変えるか、送信側からマーカーを外す:\n"
        f"  判定: {judges[0][0]} 行目 {judges[0][1].strip()[:100]}\n"
        "  送信: " + "; ".join(f"{w}: {s.strip()[:80]}" for w, s in sends)
    )


def test_the_rule_catches_the_known_pattern():
    """規約そのものが効いているか（検出器の自己テスト）。"""
    old = 'os.write(m, f"id;echo${{IFS}}{stage_marker(2)}")'
    assert _has_ifs(old) and "OK" not in old          # 旧 Lv2 の形（これを通してはいけない）
    new = 'os.write(m, f"id;echo${{IFS}}{stage_marker(2)}${{IFS}}OK")'
    assert _has_ifs(new) and "OK" in new
