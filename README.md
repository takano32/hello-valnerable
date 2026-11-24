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
必要なパッケージは Ubuntu 26.04 なら `build-essential gdb python3-pwntools checksec python3-ropgadget qemu-user` とアーキ別のクロス gcc（詳細・root 無しの手順は [§3](#3-環境を準備する) と [付録D](./docs/cross_qemu.md#付録d-実行環境をまたぐクロスビルドqemu)）。

---

## このリポジトリで学べること

1 つの出発点（`buf` のバッファオーバーフロー）でも、**防御の強さや入出力の作り方次第で、結果は「一撃で乗っ取り」から「そもそも乗っ取れない」まで連続的に変わります。**
なお途中からは題材のバグ自体も差し替わります（書式文字列 → `read()` → グローバル配列 → …）。**「緩和策だけを変えた対比」と「バグの種類を変えた対比」は混ざらないように**読んでください。
本教材は、その全域を**やさしい順**に体験していく構成です。

> 📌 **最初に押さえる凡例（アーキ表記と用語の入口）**
> - **アーキ略称**: `x86_64` / `x64`（64bit Intel・AMD）、`AArch64` / `aarch64`（64bit ARM）、`armhf` / `ARM32`（32bit ARM hard-float）。
> - **番号の使い分け**: `Lv1`〜`Lv23` は CLI（`--level`）が取る**段階 ID**（[3アーキ対応表](#3アーキの対応表同じ講義を同じ順で)／[`lessons.py`](./lessons.py) の講義順）、第4章の「レベル N」は講義節順、第5章の `5.x` は節番号です。
> - **主な防御**: **カナリア**（溢れを返す前に検知）・**NX**（データ領域の実行禁止）・**PIE**（本体コードの位置独立化）・**ASLR**（配置アドレスのランダム化）・**RELRO**（GOT の読み取り専用化）。図解と全略語は [0. 前提知識](#0-前提知識スタックオーバーフローと用語) にまとめてあります。
> - **対応表の使い分け**: 冒頭のはしご（x64 の学習順）／[第5章 5.27](./docs/aarch64.md#527-段階の対応表aarch64)（aarch64⇔x64 対照）／[第6章 3アーキ表](#3アーキの対応表同じ講義を同じ順で)（全3アーキ横断）／[付録D.3](./docs/cross_qemu.md#d3-32bit-armarmhf)（armhf の解説本編）。

### 難易度のはしご（全体像）

| Lv | 状況 | 有効な防御 | 難易度 | 結果 | 使うもの |
| :---: | --- | --- | :---: | --- | --- |
| [1](./docs/x64.md#レベル-1-緩和策なし--一撃で-binsh) | 緩和策を全部外す | なし | 易しい | シェルコードで一撃 | `levels_x64/lv01_shellcode.py` |
| [2](./docs/x64.md#レベル-2-aslr-を有効化--突破口-a) | ASLR を有効化（NX は無効のまま） | ASLR | 普通 | 固定 `jmp rsp` で回避 | `levels_x64/lv02_aslr.py` |
| [3](./docs/x64.md#レベル-3-nx-も有効化--リークして-ret2libc) | NX も有効化 | NX・ASLR | 難しい | libc をリーク → ret2libc | `exploit_x64.py --level Lv3` |
| [4](./docs/x64.md#レベル-4-デフォルト防御フル--リーク口が無いと詰む) | デフォルト防御フル（素の `hello`） | Canary・NX・PIE・ASLR | 到達不可 | **リーク口が無く乗っ取れない** | `levels_x64/lv04_default_prot.py` |
| [5](./docs/x64.md#レベル-5-リーク口が-1-つあると陥落書式文字列バグ) | 防御フル ＋ 書式文字列バグ | Canary・NX・PIE・ASLR | 普通〜難 | リーク → ret2libc で陥落 | `levels_x64/lv05_fmt_leak.py` |
| [6](./docs/x64.md#レベル-6-入力-api-を-read-にしただけでも陥落) | 防御フル ＋ 入力が `read()` | Canary・NX・PIE・ASLR | 普通〜難 | 書式バグ無しでも陥落 | `levels_x64/lv06_read_leak.py` |
| [7](./docs/x64.md#レベル-7-部分-relro-の-got-を書き換えるaarch64-の-lv15-と対) | 防御フル ＋ **部分 RELRO** | Canary・NX・PIE・ASLR・RELRO=partial | 難しい | `printf@got` を `system` に | `levels_x64/lv15_got_overwrite.py` |
| [8](./docs/x64.md#レベル-8-s-で任意の場所を読むaarch64-の-lv19-と対) | 防御フル ＋ 書式文字列バグ（読み出し側） | Canary・NX・PIE・ASLR・Full RELRO | 難しい | GOT を読んで libc を特定 | `levels_x64/lv19_fmt_read.py` |
| [9](./docs/x64.md#レベル-9-静的リンクlibc-無しで-syscall-を直に組むaarch64-の-lv20-と対) | **静的リンク**（libc.so が無い） | NX・No PIE（libc リーク不可） | 難しい | syscall を直に組んで execve | `levels_x64/lv20_static_syscall.py` |
| [10](./docs/x64.md#レベル-10-保存-rbp-を壊して-leave-ret-でピボットaarch64-の-lv16-と対) | 保存 RIP に届かない（`read` が 72 バイト） | NX・No PIE | 難しい | rbp を壊して .bss へピボット | `levels_x64/lv16_pivot.py` |
| [11](./docs/x64.md#レベル-11-ret2dlresolve-で-libc-を漏らさず-system-を呼ぶaarch64-の-lv21-と対) | 部分 RELRO ＋ リーク一切なし | NX・No PIE・Partial RELRO | 最難 | 動的リンカに `system` を解決させる | `levels_x64/lv21_dlresolve.py` |
| [12](./docs/x64.md#レベル-12-fork-サーバで-canary-を1バイトずつ総当たりaarch64-の-lv13-と対) | 防御フル ＋ fork サーバ | Canary・NX・PIE・ASLR | 普通 | 落ちる/落ちないの1ビットで総当たり | `levels_x64/lv13_fork_canary.py` |
| [13](./docs/x64.md#レベル-13-pie-の下位2バイトだけ書き換えるaarch64-の-lv18-と対) | PIE 有効（canary なし） | NX・PIE・ASLR | 難しい | 戻り先の下位2バイトだけ書き換え | `levels_x64/lv18_pie_partial.py` |
| [14](./docs/x64.md#レベル-14-fortify_source-が止めるものaarch64-の-lv22-と対) | 防御フル ＋ FORTIFY_SOURCE（`-O1` 以上） | Canary・NX・PIE・RELRO=full ＋ FORTIFY | 難しい | `%p` 連打は通るが、位置指定 `%N$` と `%hn` の**書き込みは abort** | `levels_x64/lv22_fortify.py` |
| [15](./docs/x64.md#レベル-15-書式文字列の書き込みでアプリのデータを書き換えるaarch64-の-lv12-と対) | 防御フル ＋ 書式文字列バグ（書き込み側） | Canary・NX・PIE、GOT は RELRO=full で不可 | 難しい | **アプリのデータ**（`g_flag`）を `%hn` で書いて `win` に届く | `levels_x64/lv12_fmt_write.py` |
| [16](./docs/x64.md#レベル-16-引数を積んでから-libc-の関数を呼ぶ-rop-チェーンaarch64-の-lv11-と対) | NX 有効・No PIE（ROP で引数を積む） | NX のみ | 普通 | `pop rdi; msg; puts@plt; main` のチェーンで `puts` を呼んで main に戻る | `levels_x64/lv11_rop_chain.py` |
| [17](./docs/x64.md#レベル-17-範囲検査の無い添字で未解決-got-を書き換えるaarch64-の-lv23-と対) | 防御フル ＋ **範囲検査の無い添字**（`grid[i]`） | Canary・NX・PIE・ASLR・RELRO=partial | 難しい | 相対インデックスで未解決 GOT を書き換えて `win` へ | `levels_x64/lv23_int_index.py` |
| [番外](./docs/x64.md#番外編その他のパターン) | ret2win / 正しい修正 / グローバル変数 / `gets` | さまざま | — | さまざま | `levels_x64/lv07_ret2win.py` ほか |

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
- qemu 越しの検証をどこまで信用するかは [付録D.5](./docs/cross_qemu.md#d5-qemu-越しの検証をどこまで信用するか) に実測つきでまとめた

## 目次

- [5分で試す](#5分で試す)
- [このリポジトリで学べること](#このリポジトリで学べること)
- [いまの状態（aarch64 / x64 / armhf）](#いまの状態aarch64--x64--armhf)
- [0. 前提知識：スタックオーバーフローと用語](#0-前提知識スタックオーバーフローと用語)
- [1. 題材の `hello.c` とバグ](#1-題材の-helloc-とバグ)
- [2. 「本当に」脆弱？ ― 緩和策という綱引き](#2-本当に脆弱--緩和策という綱引き)
- [3. 環境を準備する](#3-環境を準備する)
- [攻略編・付録ドキュメント（docs/）](#攻略編付録ドキュメントdocs)
- [4. x86_64 を攻略する（Lv1〜Lv22・Lv10 は欠番＋番外）](./docs/x64.md#4-x86_64-を攻略するlv1lv22lv10-は欠番番外)
- [5. AArch64（ARM64）を攻略する（Lv1〜Lv23）](./docs/aarch64.md#5-aarch64arm64版を攻略する)
- [6. まとめ：危険度は文脈次第](#6-まとめ危険度は文脈次第)
- [検証（`make verify`）](#検証make-verify)
- [付録A. ビルドと実行コマンド一覧](./docs/appendix.md#付録a-ビルドと実行コマンド一覧)
- [付録B. ファイル一覧](./docs/appendix.md#付録b-ファイル一覧)
- [付録C. 失敗集（踏んだ罠と、その正体）](./docs/appendix.md#付録c-失敗集踏んだ罠とその正体)
- [付録D. 実行環境をまたぐ（クロスビルド＋qemu）](./docs/cross_qemu.md#付録d-実行環境をまたぐクロスビルドqemu)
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
| **SROP（Sigreturn-oriented Programming）** | シグナル復帰 `rt_sigreturn` を使い、偽の `rt_sigframe` から全レジスタを 1 回の syscall で一括復元する手法（Lv14 / [5.19](./docs/aarch64.md#519-lv14-sroprt_sigreturn) / [付録D.6](./docs/cross_qemu.md#d6-x64-の-srop-段階qemu-越しに通した)） |
| **ret2dlresolve** | 動的リンカのシンボル解決機構 `_dl_runtime_resolve` に偽のシンボル表・再配置表を食わせ、libc リーク無しで `system` 等を解決させる手法（Lv21） |
| **`qemu-user` / `pwntools`** | `qemu-user` は異種アーキバイナリを Linux 上で動かすユーザー空間エミュレータ（[付録D](./docs/cross_qemu.md#付録d-実行環境をまたぐクロスビルドqemu)）。`pwntools` は `ELF`/`ROP`/`process` を担う Python ライブラリ |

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
（この修正版は [`hello_safe.c`](./hello_safe.c) として実際に「溢れない」ことを確かめます → [番外編](./docs/x64.md#番外編その他のパターン)）。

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
- `gets()` のような**境界チェック皆無の API** が標準ライブラリに普通にあった（`gets` は C11 で標準から削除。現在のコンパイラも受け付けない → [番外編](./docs/x64.md#番外編その他のパターン)）。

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
| x86_64 をクロスで試す | `make x64 && ./verify_x64.sh --quick` | 要 `qemu-user` + `gcc-x86-64-linux-gnu`（[付録D.1](./docs/cross_qemu.md#d1-この箱aarch64で-x86_64-を動かす)） |
| 32bit ARM (armhf) を試す | `make armhf && ./verify_armhf.sh --quick` | 要 `qemu-arm` + `gcc-arm-linux-gnueabihf`（[付録D.3](./docs/cross_qemu.md#d3-32bit-armarmhf)） |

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

## 攻略編・付録ドキュメント（docs/）

各アーキの攻略本編・コマンド一覧・クロス環境の手順は [`docs/`](./docs/) に分割してあります。

| ドキュメント | 内容 | 対象 |
| --- | --- | --- |
| [4. x86_64 を攻略する](./docs/x64.md#4-x86_64-を攻略するlv1lv22lv10-は欠番番外) | レベル1〜17・番外編（Lv1〜Lv23、Lv10 欠番・計 22 段階）の解説 | x86_64 |
| [5. AArch64（ARM64）版を攻略する](./docs/aarch64.md#5-aarch64arm64版を攻略する) | 5.1〜5.30（Lv1〜Lv23 の本編・5.27 対応表） | AArch64 |
| [付録D. 実行環境をまたぐ（クロスビルド＋qemu）](./docs/cross_qemu.md#付録d-実行環境をまたぐクロスビルドqemu) | クロスコンパイル・qemu-user・32bit ARM（armhf）5フェーズ学習ガイド | x64 / AArch64 / armhf |
| [付録A〜C. コマンド一覧・ファイル一覧・失敗集](./docs/appendix.md#付録a-ビルドと実行コマンド一覧) | CLI 早見表・ファイル構成・過去踏んだ罠の記録 | 全体 |

## 6. まとめ：危険度は文脈次第

### 3アーキの対応表（同じ講義を、同じ順で）

aarch64 が本編、x86_64 は同じ話をなぞる移植編、armhf は ARM32 の制約（Thumb・`lr`・qemu の限界）を
足した版です（armhf の解説本編は [付録D.3](./docs/cross_qemu.md#d3-32bit-armarmhf)）。**同じ「緩和策 → 破り方」の組（講義番号 1〜23）を、3アーキで並べるとこうなります。**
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

qemu-arm と題材のリンカ配置の都合で、この箱では実演できません（qemu 側の制約の一覧は[付録D.5](./docs/cross_qemu.md#d5-qemu-越しの検証をどこまで信用するか)）。ただ「できない」と書くだけでは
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
数字は同じではない（[付録Dの実測](./docs/cross_qemu.md#付録d-実行環境をまたぐクロスビルドqemu)と `make list` を見ること）。ネイティブでは **Lv1
（`-z execstack`）も通る**（SKIP が消える）ので、qemu の SKIP は段階の欠陥ではなく
*qemu の制約*だと、この2ジョブの数字で言い切れる。逆向き（x86_64 ホストで aarch64 を
qemu 越し）は 22/23 で、SKIP は Lv14（SROP）の1つだけ（Lv23 追加後。数字は次の CI run で更新する）。

**期待値には環境依存の定数が残っている**（libc の戻り先オフセット、フレームのオフセット、`-fcf-protection` の有無で変わる PLT0）。イメージが違えば落ちうるので、落ちた段階は「定数を実行時に導出する」か「イメージごとの期待値表に分ける」で直す。実際、x64 の libc 戻り先オフセットは定数（cross の libc 用の `0x2a601`）をやめて、実行時に1回だけ較正する形（`x64qemu.libc_ret_offset()`）に変えた。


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
