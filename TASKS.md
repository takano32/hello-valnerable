# タスク台帳（hello-exploit）

未完了のタスクと参照一覧をここに置く。終わったタスクは本文を [`tasks/Txx.md`](./tasks/) に分割保存し、本ファイルには参照リンクだけを残す（番号は使い回さない）。
review で見つかった穴（2026-10-31 の2周目）を T1〜 として起票したもの。

| 番号 | 件名 | 状態 | 依存 |
|---|---|---|---|
| [x] [T1](./tasks/T1.md) | aarch64 のマーカーを段階ごとに固有にする | **済み** | — |
| [x] [T2](./tasks/T2.md) | verify スクリプトのメタテスト（わざと壊して FAIL することを固定） | **済み** | — |
| [x] [T3](./tasks/T3.md) | aarch64 章の不足節（Lv4 / Lv7 / Lv9）を書く | **済み** | — |
| [x] [T4](./tasks/T4.md) | モジュールの成否判定を `MARKER` 定数に統一 | **済み** | T1 |
| [x] [T5](./tasks/T5.md) | qemu 依存の注意を付録D.5 に集約し、各節から参照 | **済み** | — |
| [x] [T6](./tasks/T6.md) | 夜間 cron（`--repeat 2` 経路）の初回観測 | **済み** | — |
| [x] [T7](./tasks/T7.md) | x64 / armhf の判定文字列も台帳から引く（verify 側の直書きも含む） | **済み** | T4 |
| [x] [T8](./tasks/T8.md) | 送信文字列の echo と「None は成功」で隠れていた偽陽性を潰す | **済み** | T7 |
| [x] [T9](./tasks/T9.md) | 残り11モジュールの 「None は成功」を bool に揃える（Lv4 の無条件 marker も） | **済み** | T8 |
| [x] [T10](./tasks/T10.md) | 攻撃側が送る文字列にマーカーを裸で入れている経路（x64 Lv2）を潰す | **済み** | T7 |
| [x] [T11](./tasks/T11.md) | x64 の pty 設定の二重管理を解消し、死んだ `main()` を消す | **済み** | T8 |
| [x] [T12](./tasks/T12.md) | 検証で溜まった core（782 本 7.3GB）の掃除と、再発防止 | **済み** | — |
| [x] [T13](./tasks/T13.md) | 夜間 CI の aarch64 が `--quick` のまま回っている（`QUICK=0` が効かない） | **済み** | — |
| [x] [T14](./tasks/T14.md) | `make warncheck` がビルド失敗を「警告0件」と誤認する | **済み** | — |
| [x] [T15](./tasks/T15.md) | `verify.sh` の clean build が 17 本中 13 本しか消していない | **済み** | — |
| [x] [T16](./tasks/T16.md) | aarch64 / armhf の10回集計が終了コードだけで marker を見ていない | **済み** | — |
| [x] [T17](./tasks/T17.md) | marker が取れないと判定が「終了コードだけ」に退化する（x64 は空 grep で全一致） | **済み** | — |
| [x] [T18](./tasks/T18.md) | x64 Lv1 の失敗が SKIP に降格される（ネイティブでも） | **済み** | — |
| [x] [T19](./tasks/T19.md) | 段階側の細かい判定穴（aarch64 Lv22 の None 成功、armhf Lv22 の rc 未確認、対照段階の `st == -11` だけ） | **済み** | — |
| [x] [T20](./tasks/T20.md) | 付録D.3 の armhf 対応表が振り直し前の番号のまま | **済み** | — |
| [x] [T21](./tasks/T21.md) | 第4章の「レベル N」と CLI の `LvN` の対応が章内に無い | **済み** | — |
| [x] [T22](./tasks/T22.md) | `hello_armhf_fmt_full` の対照が誰にも実行されていない | **済み** | — |
| [x] [T23](./tasks/T23.md) | 付録・本文の小粒の文書ズレ（D.2 の `Lv1b`、付録A の SIGSEGV、付録B の `--leak` 等） | **済み** | — |
| [x] [T24](./tasks/T24.md) | Makefile の `fmt_fortify` 二重レシピと、`make clean` が `.verify-all` / `*.core` を消さない | **済み** | — |
| [x] [T25](./tasks/T25.md) | aarch64 の台帳に `ORDER` と `skip` が無く、`exploit_aarch64.py` の skip 処理が死んでいる | **済み** | — |
| [x] [T26](./tasks/T26.md) | verify スクリプトの段階リストと台帳を突き合わせるテストが無い（1段階消しても緑） | **済み** | — |
| [x] [T27](./tasks/T27.md) | CI の観測性（ログの置き場所・所要時間・pwntools の版・timeout / concurrency） | **済み** | — |
| [x] [T28](./tasks/T28.md) | ruff 由来の掃除（F401 14 件・F841 5 件・RUF100 78 件） | **済み** | — |

## T1〜T12（済み → `tasks/`）

- [x] **T1【済み】** aarch64 のマーカーを段階ごとに固有にする → [tasks/T1.md](./tasks/T1.md)
- [x] **T2【済み】** verify スクリプトのメタテスト → [tasks/T2.md](./tasks/T2.md)
- [x] **T3【済み】** aarch64 章の不足節（Lv4 / Lv7 / Lv9） → [tasks/T3.md](./tasks/T3.md)
- [x] **T4【済み】** モジュールの成否判定を `MARKER` 定数に統一 → [tasks/T4.md](./tasks/T4.md)
- [x] **T5【済み】** qemu 依存の注意を付録D.5 に集約 → [tasks/T5.md](./tasks/T5.md)
- [x] **T6【済み】** 夜間 cron（`--repeat 2` 経路）の初回観測 → [tasks/T6.md](./tasks/T6.md)
- [x] **T7【済み】** x64 / armhf の判定文字列も台帳から引く → [tasks/T7.md](./tasks/T7.md)
- [x] **T8【済み】** 送信文字列の echo と「None は成功」で隠れていた偽陽性を潰す → [tasks/T8.md](./tasks/T8.md)
- [x] **T9【済み】** 「None は成功」の後始末 → [tasks/T9.md](./tasks/T9.md)
- [x] **T10【済み】** 攻撃側が送る文字列にマーカーを裸で入れている経路 → [tasks/T10.md](./tasks/T10.md)
- [x] **T11【済み】** x64 の pty 設定の二重管理を解消 → [tasks/T11.md](./tasks/T11.md)
- [x] **T12【済み】** core だまりの掃除と再発防止 → [tasks/T12.md](./tasks/T12.md)

## 2026-11-06 の4者レビューで出た候補（完了アーカイブ）

読み取り専門の4人（判定の穴 / 教材の完成度 / 検証基盤とCI / コード構造）に別々の観点で調べさせ、
重複を落として番号を振ったもの。**番号は T1〜T12 が使用済みなので T13 から**（使い回さない決まり）。
T13〜T15 は私も手元で実測して確認済み。T16 以降はレビュー側の報告で、着手時にまず再現を取る。

- [x] **T13【済み】** 夜間 CI の aarch64 が quick のまま → [tasks/T13.md](./tasks/T13.md)
- [x] **T14【済み】** `make warncheck` がビルド失敗を「警告0件」と誤認 → [tasks/T14.md](./tasks/T14.md)
- [x] **T15【済み】** `verify.sh` の clean build が 17 本中 13 本しか消さない → [tasks/T15.md](./tasks/T15.md)
- [x] **T16【済み】** 10回集計が終了コードだけ → [tasks/T16.md](./tasks/T16.md)
- [x] **T17【済み】** marker が取れないと判定が退化する → [tasks/T17.md](./tasks/T17.md)
- [x] **T18【済み】** x64 Lv1 の失敗が SKIP に降格 → [tasks/T18.md](./tasks/T18.md)
- [x] **T19【済み】** 段階側の細かい判定穴 → [tasks/T19.md](./tasks/T19.md)
- [x] **T20【済み】** 付録D.3 の armhf 対応表が古い → [tasks/T20.md](./tasks/T20.md)
- [x] **T21【済み】** 第4章の「レベル N」と `LvN` の対応 → [tasks/T21.md](./tasks/T21.md)
- [x] **T22【済み】** `hello_armhf_fmt_full` の対照が未実行 → [tasks/T22.md](./tasks/T22.md)
- [x] **T23【済み】** 付録・本文の小粒の文書ズレ → [tasks/T23.md](./tasks/T23.md)
- [x] **T24【済み】** Makefile の二重レシピと `make clean` の穴 → [tasks/T24.md](./tasks/T24.md)
- [x] **T25【済み】** aarch64 の台帳に `ORDER` と `skip` が無い → [tasks/T25.md](./tasks/T25.md)
- [x] **T26【済み】** verify の段階リストと台帳の突き合わせ → [tasks/T26.md](./tasks/T26.md)
- [x] **T27【済み】** CI の観測性 → [tasks/T27.md](./tasks/T27.md)
- [x] **T28【済み】** ruff 由来の掃除 → [tasks/T28.md](./tasks/T28.md)
- [x] **T29【済み】** x64 の ASLR 前提が spawn の既定で無効になっていた → [tasks/T29.md](./tasks/T29.md)
- [x] **T30【済み】** armhf の SKIP 3本の docstring が旧番号 → [tasks/T30.md](./tasks/T30.md)
- [x] **T31【済み】** aarch64 の `gadget_set_x0` の説明が実装と違う → [tasks/T31.md](./tasks/T31.md)
- [x] **T32【済み】** aarch64 Lv20 の canary 説明 → [tasks/T32.md](./tasks/T32.md)
- [x] **T33【済み】** aarch64 Lv15 の `LIBC_OFF` の二重管理 → [tasks/T33.md](./tasks/T33.md)
- [x] **T34【済み】** `exploit_aarch64.py` の shebang が PATH 依存 → [tasks/T34.md](./tasks/T34.md)
- [x] **T35【済み】** `verify_all.sh` が FAIL 行を見逃して緑になり得た → [tasks/T35.md](./tasks/T35.md)
- [x] **T36【済み】** 10回集計に marker 空のガードが無かった → [tasks/T36.md](./tasks/T36.md)
- [x] **T37【済み】** `verify_x64.sh` がビルドしないので古いバイナリで緑になり得た → [tasks/T37.md](./tasks/T37.md)
- [x] **T38【済み】** 端末層と判定の穴 → [tasks/T38.md](./tasks/T38.md)
- [x] **T39【済み】** fork サーバの時間切れを「外れ」と混ぜていた → [tasks/T39.md](./tasks/T39.md)
- [x] **T40【済み】** libc ベースの取得とリーク検算 → [tasks/T40.md](./tasks/T40.md)
- [x] **T41【済み】** Lv9 を ASLR 有効にしたら CI（x86_64 ネイティブ）で落ちた → [tasks/T41.md](./tasks/T41.md)
- [x] **T42【済み】** README 第1〜4章・付録A・`Makefile` の手順整合 → [tasks/T42.md](./tasks/T42.md)

- [x] **T43【済み】** README 第5章の実測値が軒並み古い → [tasks/T43.md](./tasks/T43.md)
- [x] **T44【済み】** CI の concurrency が夜間フルを殺していた → [tasks/T44.md](./tasks/T44.md)
- [x] **T45【済み】** 第4波で見つかった手順・安全性の穴 → [tasks/T45.md](./tasks/T45.md)
- [x] **T46【済み】** 第4波の残件（コード・文書は済み。LICENSE は持ち主判断として別枠） → [tasks/T46.md](./tasks/T46.md)
- [x] **T47【済み】** CI の 30 分上限を apt の遅さが食っていた → [tasks/T47.md](./tasks/T47.md)

## 済み（このレビューで直したもの）

- aarch64 の `verify.sh` が終了コードだけで判定していた → 台帳の marker も条件に追加（`e8167c4`）
- `levels_x64/lv02_aslr.py` の成功判定が常に True だった → 出力のマーカーで判定（同上）
- armhf Lv15 が入力の echo で偽陽性になり得た → 展開後の形（`MARKER OK`）で判定
- 旧 x64 Lv10（ret2plt）は出力の切り分けが取れず偽陽性だったため**段階ごと撤回**（講義10 は Lv3 が兼ねる）
- x64 Lv1 は qemu で動かないのに `--all` が PASS と出ていた → 台帳の `skip` にして CLI も SKIP 表示
- aarch64 の Lv4/Lv8/Lv9/Lv13 に marker を設定し、成功時に 1 行出すように（verify の判定が全段階で効く）
- **攻撃側が送る文字列にマーカーが入っている段階を洗い出した**（echo による偽陽性の監査）。
  aarch64 は Lv10 が既に `uid=` で判定していて安全、Lv21 が危なかったので
  `echo${IFS}PWNED_DLRESOLVE_AARCH64${IFS}OK` を送って `... OK` で判定する形に直した。
  他アーキで攻撃側がマーカーを送る段階は無し（gadgets.S/rodata 側の文字列は入力に乗らない）


## 優先度の付け方（2026-11-18 更新）

`〔P1〕` と `〔P3〕` は**すべて解消済み（0 件）**。今回さらに Arch Linux ARM 実機上で完結・検証可能な `〔P2〕` 72 件（計 **78 件**）を完了し [`tasks/`](./tasks/) へアーカイブ済み。残件は **59 件（`P1=0` / `P2=59` / `P3=0`）** で、大きく以下の 3 群のみ:

- **〔B. x86_64 / armhf クロスツールチェーン・`checksec`・Ubuntu 26.04 実機待ち（CI / Ubuntu 環境で検証）〕**
  - `T61`, `T63`（実装済み・クロスビルド + `checksec` 環境での完走待ち）, `T82`〜`T84`（`readme_facts` の armhf 拡張・無条件ゲート化）, `T116`, `T117`, `T119`（3アーキ台帳整合）, `T148`, `T155`, `T157`〜`T164`（クロス/別 glibc/qemu 実機定数）, `T181`（verify ログ命名統一。既存メタテスト整合と合わせて再実行確認が必要）, `T300`, `T301`, `T303`, `T305`〜`T308`, `T310`（x64/armhf タイミング・プロセス起動集約。クロス実行確認が必要）, `T347`, `T349`, `T351`, `T353`, `T359`, `T414`, `T415`（実クロス ELF / ドリフト検知）
- **〔C. 教材拡張・アーキテクチャ設計判断〕**
  - `T152`（演習用穴埋め版）, `T153`（armhf 単独本編チャプター化）, `T219` / `T224` / `T267` / `T271`（CI ランナー / uv lock / action pin 方針）, `T266`（BSD make 対応可否）, `T268`（外部 URL チェック方針）, `T286`（薄いラッパ構造の教育設計）, `T337` / `T338`（`send_and_collect` 導入済み。全 47 箇所一斉置換は未了）, `T383`（明示アンカー vs 日本語見出し依存方針）, `T403`（`lessons.py` `gaps()==0` 制約の緩和方針）
- **〔D. git 履歴・リポジトリ運用／持ち主判断〕**
  - `T236`〜`T238`, `T240`〜`T246`（git 履歴書き換え・GC・ブランチ名・タグ・コミット規約）, `T257`（リポジトリ外スキル文書）

## 48人レビュー（4人×12波）で出た候補 — 第1波・第2波

master `7c5ea3c` 時点。完了済みは [`tasks/Txx.md`](./tasks/) へ分割保存し、本ファイルには参照リンクと未完了項目を残している。

### 最優先: CI・検証が「緑のまま壊れる」経路

- [x] **T48【済み】** 〔P1〕 `.github/workflows/verify.yaml:68-72,79-82` → [tasks/T48.md](./tasks/T48.md)
- [x] **T49【済み】** 〔P1〕 夜間 run `42308096825`（schedule, `dd390ad`）が **failure** → [tasks/T49.md](./tasks/T49.md)
- [x] **T50【済み】** 〔P1〕 `verify_x64.sh:101` → [tasks/T50.md](./tasks/T50.md)
- [x] **T51【済み】** 〔P2〕 `verify_x64.sh:104-113` → [tasks/T51.md](./tasks/T51.md)
- [x] **T52【済み】** 〔P1〕 `tests/test_no_binaries.py:41-43` → [tasks/T52.md](./tasks/T52.md)
- [x] **T53【済み】** 〔P2〕 `tests/test_verify_coverage.py` → [tasks/T53.md](./tasks/T53.md)
- [x] **T54【済み】** 〔P2〕 `verify.sh:15-17` / `verify_x64.sh:28-29` / `verify_armhf.sh:17-18` → [tasks/T54.md](./tasks/T54.md)
- [x] **T55【済み】** 〔P2〕 「確率要素のある段階」の一覧が台帳に無く**四重管理** → [tasks/T55.md](./tasks/T55.md)
- [x] **T56【済み】** 〔P2〕 `verify_armhf.sh:33-37` → [tasks/T56.md](./tasks/T56.md)
- [x] **T57【済み】** 〔P2〕 marker の**部分文字列衝突が11組**（`PWNED_ARMHF_LV1` ⊂ Lv10/11/… → [tasks/T57.md](./tasks/T57.md)
- [x] **T58【済み】** 〔P2〕 `verify.sh:160-165` → [tasks/T58.md](./tasks/T58.md)
- [x] **T59【済み】** 〔P2〕 `.github/workflows/verify.yaml:110-139` → [tasks/T59.md](./tasks/T59.md)
- [x] **T60【済み】** 〔P2〕 `verify.yaml:158-167` → [tasks/T60.md](./tasks/T60.md)

### 検証・テストの穴（緑だが守っていない）

- [ ] **T61**〔P2〕 `tests/test_verify_aarch64_modes.py`（旧 `test_verify_metatests.py` から分割）に `--quick` 無しの 10回集計 / `--repeat` / `--assert-skips` / `SKIP_LEVELS` のメタテストを追加済み — **[実装済み・Arch環境は checksec/Ubuntu gcc 数値差/cross gcc 不足により一部メタテスト未完走]**
- [x] **T62【済み】** 〔P2〕 `verify.sh:140-149` の `--assert-skips` が rc しか見ない → [tasks/T62.md](./tasks/T62.md)
- [ ] **T63**〔P2〕 `verify_armhf.sh` に `--assert-skips` 相当が無い。Lv14/18/21 の「qemu では成立しない」を毎回 `RESULT: SKIP` で出すだけで、通るようになっても気づけない — **[スクリプト実装済み・armhf cross gcc 不足によりメタテスト実行未確認]**
- [x] **T64【済み】** 〔P2〕 `tools/verify_all.sh --assert-skips` が x64/armhf に届か… → [tasks/T64.md](./tasks/T64.md)
- [x] **T65【済み】** 〔P1〕 `preflight()` が3アーキとも fail-open（`levels_*/common.py`） → [tasks/T65.md](./tasks/T65.md)
- [x] **T66【済み】** 〔P2〕 `tests/test_levels_wiring.py:63-66` / `test_levels_x… → [tasks/T66.md](./tasks/T66.md)
- [x] **T67【済み】** 〔P2〕 x64 registry の `aslr` が実行に結びつく保証が無い（`spawn` の既定は `no… → [tasks/T67.md](./tasks/T67.md)
- [x] **T68【済み】** 〔P2〕 C の題材が出す証拠文字列とモジュールの判定が結合していない（`lv12_fmt_write.py:66… → [tasks/T68.md](./tasks/T68.md)
- [x] **T69【済み】** 〔P2〕 台帳に無い判定文字列が残っている（`lv18_pie_partial.py:27` の `PWNED_P… → [tasks/T69.md](./tasks/T69.md)
- [x] **T70【済み】** 〔P2〕 `tests/test_sent_marker.py` の走査範囲が狭い → [tasks/T70.md](./tasks/T70.md)

### 段階・コードの不整合

- [x] **T71【済み】** 〔P2〕 `levels_aarch64/registry.py:97` と `lv18_pie_partial.py:18` → [tasks/T71.md](./tasks/T71.md)
- [x] **T72【済み】** 〔P2〕 `levels_aarch64/lv13_fork_canary.py:21,23-25,39` → [tasks/T72.md](./tasks/T72.md)
- [x] **T73【済み】** 〔P2〕 `levels_aarch64/lv14_srop.py:38` → [tasks/T73.md](./tasks/T73.md)
- [x] **T74【済み】** 〔P2〕 `levels_aarch64/registry.py:52` / `expect.py:50-59` → [tasks/T74.md](./tasks/T74.md)
- [x] **T75【済み】** 〔P2〕 `x64qemu.py:76-90` → [tasks/T75.md](./tasks/T75.md)
- [x] **T76【済み】** 〔P2〕 `levels_x64/lv06_read_leak.py:70-78` → [tasks/T76.md](./tasks/T76.md)
- [x] **T77【済み】** 〔P2〕 `levels_x64/lv02_aslr.py:109-137` → [tasks/T77.md](./tasks/T77.md)
- [x] **T78【済み】** 〔P2〕 `levels_x64/lv17_mprotect.py:52` → [tasks/T78.md](./tasks/T78.md)
- [x] **T79【済み】** 〔P2〕 死んだコード・未使用 import の掃除（T28 の続き）: `lv10_ret2libc.py:5,… → [tasks/T79.md](./tasks/T79.md)
- [x] **T80【済み】** 〔P2〕 docstring と実装のずれ: `lv05_fmt_leak.py:19` / `lv06:25`… → [tasks/T80.md](./tasks/T80.md)
- [x] **T81【済み】** 〔P2〕 C 側コメントの Lv 番号が台帳とずれ（`hello_armhf_global.c:5` / `piv… → [tasks/T81.md](./tasks/T81.md)

### 文書・ツール

- [ ] **T82**〔P2〕 `README.md:1987` の `plt0（0x10354）` が実測と違う（要対象バイナリの特定: `hello_armhf_pivot` の `.plt` は `readelf` で 0x103c4）。**armhf が `readme_facts` の対象外だから残った実例**
- [ ] **T83**〔P2〕 `tools/readme_facts.py` が armhf を一切見ていない（`README.md:1923` の `win`、`:1954` の `bx sp 0x10488`、`printf@got` など nm/readelf で照合できる値を含む）。`verify_x64.sh` / `verify_armhf.sh` から facts を呼んでいないので x64 側の値（`:857` `stage=0x4040b0` など）も未検査
- [ ] **T84**〔P2〕 `Makefile:362` の `lint` が `readme_facts` を呼ぶが lint にビルド依存が無く、CI は `lint` → `warncheck` の順なので **facts が常に全項目スキップで exit 0**（実測ログ「未ビルドなので…スキップ」）。`readme_facts.py:157-161` は全スキップでも 0 を返し、`guarded()` は部分スキップも成功扱い
- [x] **T85【済み】** 〔P2〕 `README.md:68` の x86_64 状態行が一部 Lv の列挙で、`verify_x64.s… → [tasks/T85.md](./tasks/T85.md)
- [x] **T86【済み】** 〔P2〕 `tools/check_readme.py:117,133-134` が CWD 依存（repo 外か… → [tasks/T86.md](./tasks/T86.md)
- [x] **T87【済み】** 〔P2〕 `tools/` の重複と死んだコード: アーキ列挙が4箇所（`readme_facts.py:28-3… → [tasks/T87.md](./tasks/T87.md)
- [x] **T88【済み】** 〔P2〕 `Makefile` → [tasks/T88.md](./tasks/T88.md)
- [x] **T89【済み】** 〔P2〕 リポジトリ衛生 → [tasks/T89.md](./tasks/T89.md)
- [x] **T90【済み】** 〔P2〕 CI の細部 → [tasks/T90.md](./tasks/T90.md)


## 48人レビュー — 第3波（学習者視点 / 安全性 / 3アーキ横断 / 付録・失敗集）

第1〜2波の T48〜T90 に続く分。**実測で再現したもの**には「実測」と書いた。まだ着手していない。

### 初回で必ず踏む（README の手順が動かない）

- [x] **T91【済み】** 〔P1〕 `README.md:424,509` → [tasks/T91.md](./tasks/T91.md)
- [x] **T92【済み】** 〔P1〕 `README.md:421-430` → [tasks/T92.md](./tasks/T92.md)
- [x] **T93【済み】** 〔P1〕 `README.md:439-447` → [tasks/T93.md](./tasks/T93.md)
- [x] **T94【済み】** 〔P1〕 `README.md:439,446,941` → [tasks/T94.md](./tasks/T94.md)
- [x] **T95【済み】** 〔P1〕 `README.md:509-517` → [tasks/T95.md](./tasks/T95.md)
- [x] **T96【済み】** 〔P1〕 `README.md:998-1000,1645` → [tasks/T96.md](./tasks/T96.md)
- [x] **T97【済み】** 〔P1〕 `README.md:1647-1648` → [tasks/T97.md](./tasks/T97.md)
- [x] **T98【済み】** 〔P2〕 `README.md:1832` → [tasks/T98.md](./tasks/T98.md)
- [x] **T99【済み】** 〔P2〕 `README.md:2051`（D.6）— `qemu-x86_64 ./x64/hello_srop… → [tasks/T99.md](./tasks/T99.md)
- [x] **T100【済み】** 〔P2〕 `README.md:1797`（付録C）— `--level=SROP` / `--level=sro… → [tasks/T100.md](./tasks/T100.md)
- [x] **T101【済み】** 〔P2〕 `README.md:1634` → [tasks/T101.md](./tasks/T101.md)
- [x] **T102【済み】** 〔P2〕 `README.md:955-984` → [tasks/T102.md](./tasks/T102.md)
- [x] **T103【済み】** 〔P2〕 `README.md:1016` → [tasks/T103.md](./tasks/T103.md)
- [x] **T104【済み】** 〔P2〕 `README.md:1018,1070` → [tasks/T104.md](./tasks/T104.md)
- [x] **T105【済み】** 〔P2〕 `README.md:610,710,740` → [tasks/T105.md](./tasks/T105.md)
- [x] **T106【済み】** 〔P2〕 `--level 9` が章の「レベル9（静的リンク＝Lv20）」ではなく Lv9（global）を走らせる（実測 `RESULT: Lv9 PASS`）。数字を受ける以上、解決した段階名を目立たせるか警告する → [tasks/T106.md](./tasks/T106.md)

### 安全性

- [x] **T107【済み】** 〔P2〕 `verify.sh:15-17,84` / `verify_x64.sh:28-29,62,101` / `verify_armhf.sh:17-18,66` → [tasks/T107.md](./tasks/T107.md)
- [x] **T108【済み】** 〔P2〕 `verify.sh:17` → [tasks/T108.md](./tasks/T108.md)
- [x] **T109【済み】** 〔P2〕 `verify.sh:52-54` → [tasks/T109.md](./tasks/T109.md)
- [x] **T110【済み】** 〔P2〕 `README.md:1829,1835,1894` → [tasks/T110.md](./tasks/T110.md)
- [x] **T111【済み】** 〔P2〕 `.github/workflows/verify.yaml:15,62` → [tasks/T111.md](./tasks/T111.md)
- [x] **T112【済み】** 〔P2〕 `levels_aarch64/common.py:28-33` → [tasks/T112.md](./tasks/T112.md)
- [x] **T113【済み】** 〔P2〕 `tools/clone_check.sh:30` の `/tmp/clone-check.out` 固定名（T107 と同クラス）、`:17` の `HOME=/home/takano32` と `Makefile:393` の `SSH_AUTH_SOCK=$(ls -t /home/takano32/.ssh/agent/*)` → [tasks/T113.md](./tasks/T113.md)
- [x] **T114【済み】** 〔P2〕 `x64qemu.py:45-47` / `aarch64qemu.py:65-67` / `armhfqemu.py:29-30` → [tasks/T114.md](./tasks/T114.md)

### 3アーキの横断一貫性

- [x] **T115【済み】** 〔P2〕 `levels_aarch64/registry.py:84` と `levels_x64/registry.py:15` → [tasks/T115.md](./tasks/T115.md)
- [ ] **T116**〔P2〕 `levels_x64/registry.py:33` — Lv4 の marker が日本語文 `'シェルには到達できない'`。他アーキの `NO_PWN_*` 規則と不一致
- [ ] **T117**〔P2〕 `levels_armhf/registry.py:90,96` — Lv8/Lv9 が成功系 `PWNED_ARMHF_LV8/LV9` だが、aarch64/x64 は `SAFE_INPUT_*` / `GLOBAL_NO_CANARY_*` で意味が逆
- [x] **T118【済み】** 〔P2〕 `exploit_aarch64.py:54-75` → [tasks/T118.md](./tasks/T118.md)
- [ ] **T119**〔P2〕 registry の `expect` が同じ講義でずれている: `levels_aarch64/registry.py:63` Lv11 が `nx: no`（x64/armhf は `yes`）、`levels_armhf/registry.py:10` Lv2 が `pie: yes`（他は `no`）、`levels_armhf/registry.py:96` Lv9 が `canary: yes`（他は `no`）
- [x] **T120【済み】** 〔P2〕 `levels_x64/registry.py` → [tasks/T120.md](./tasks/T120.md)

### 付録・失敗集

- [x] **T121【済み】** 〔P2〕 `README.md:1807` → [tasks/T121.md](./tasks/T121.md)
- [x] **T122【済み】** 〔P2〕 `README.md:1958`（D.3）— `mov r2,#15` が `0x20`・`pop {r… → [tasks/T122.md](./tasks/T122.md)
- [x] **T123【済み】** 〔P2〕 `README.md:1647-1648` → [tasks/T123.md](./tasks/T123.md)
- [x] **T124【済み】** 〔P2〕 `tools/clone_check.sh:33-41` が README のコマンド列を検証していない（make/verify/lint/ → [tasks/T124.md](./tasks/T124.md)
- [x] **T125** 〔P2〕 `README.md` §3 の venv 説明が誤り（**今回の自分の誤り**）— 「`checkse… → [tasks/T125.md](./tasks/T125.md)


## 48人レビュー — 第4波（技術的正確性 / コード品質 / 移植性 / 教材設計）

第1〜3波の T48〜T125 に続く分。第4波は4人。**まだ着手していない**。

### README の技術的説明が実測と食い違う（第5章）

- [x] **T126【済み】** 〔P2〕 `README.md:1149,1244`（5.10/5.12）— `buf = x29 - 280` と書いているが、Lv10 が使うのは → [tasks/T126.md](./tasks/T126.md)
- [x] **T127【済み】** 〔P2〕 `README.md:1031`（5.1）— 「300/600/5000 バイトで正常終了」と書いているが、subagent は「300 バ → [tasks/T127.md](./tasks/T127.md)
- [x] **T128【済み】** 〔P2〕 `README.md:1265-1311`（5.19）— 前半は SROP 成功ログ、後半は「現状は通っ… → [tasks/T128.md](./tasks/T128.md)
- [x] **T129【済み】** 〔P2〕 `README.md:1027`（5.1）— `stp x29, x30, [sp, #-272]!`… → [tasks/T129.md](./tasks/T129.md)
- [x] **T130【済み】** 〔P2〕 `README.md:1303`（5.19）— 「make verify の段階には入れていない」とある… → [tasks/T130.md](./tasks/T130.md)

### コード品質（Python/C/asm）

- [x] **T131【済み】** 〔P2〕 `levels_x64/lv17_mprotect.py:50-55` → [tasks/T131.md](./tasks/T131.md)
- [x] **T132【済み】** 〔P2〕 `levels_armhf/common.py:132` の preflight だけ `checksec` 失敗で `False`、`levels_aarch64/common.py:36` / `levels_x64/common.py:116` は `True`（スキップ）。契約が不一致 → [tasks/T132.md](./tasks/T132.md)
- [x] **T133【済み】** 〔P2〕 `levels_armhf/common.py` 末尾の `libc_base` は失敗時に `Runt… → [tasks/T133.md](./tasks/T133.md)
- [x] **T134【済み】** 〔P2〕 `entropy.py` — aarch64 で `spec["spawn"] = q.process`、x64 は `q.spawn`、arm → [tasks/T134.md](./tasks/T134.md)
- [x] **T135【済み】** 〔P2〕 `levels_x64/lv05_fmt_leak.py:61` / `levels_aarch64/lv06_read_leak.py:47` → [tasks/T135.md](./tasks/T135.md)
- [x] **T136【済み】** 〔P2〕 ruff 設定ファイルが存在しない（`pyproject.toml`/`ruff.toml` なし） → [tasks/T136.md](./tasks/T136.md)
- [x] **T137【済み】** 〔P2〕 qemu ラッパの `base_of`/`libc_base`/`_mapping_base` が `/proc/<pid>/maps` 走 → [tasks/T137.md](./tasks/T137.md)
- [x] **T138【済み】** 〔P2〕 `preflight` シグネチャが `preflight(binary, expect)` / `preflight(binary_nam → [tasks/T138.md](./tasks/T138.md)
- [x] **T139【済み】** 〔P2〕 巨大/複雑: `tools/check_readme.py:check_stage_counts`（C901 13）、`tools/read → [tasks/T139.md](./tasks/T139.md)
- [x] **T140【済み】** 〔P2〕 エラーメッセージの一貫性: ビルド指示が `make aarch64 で作り直すこと` / `make x64 で作り直すこと` / `make armhf した？` と表記揺れ。`tools/check_readme.py:52/75` の広い `except` は `e.__class__.__name__` しか出さない → [tasks/T140.md](./tasks/T140.md)

### 移植性・再現性

- [x] **T141【済み】** 〔P2〕 `levels_aarch64/common.py:22` `LIBC_RET_OFF = 0x22f1… → [tasks/T141.md](./tasks/T141.md)
- [x] **T142【済み】** 〔P2〕 `armhfqemu.py:17-19,29-30,49` → [tasks/T142.md](./tasks/T142.md)
- [x] **T143【済み】** 〔P2〕 `Makefile:20,22` → [tasks/T143.md](./tasks/T143.md)
- [x] **T144【済み】** 〔P2〕 `Makefile:392-393` / `tools/clone_check.sh:17,30` → [tasks/T144.md](./tasks/T144.md)
- [x] **T145【済み】** 〔P2〕 `levels_aarch64/*.py`（lv02:16, lv03:18, …）と `levels_… → [tasks/T145.md](./tasks/T145.md)
- [x] **T146【済み】** 〔P2〕 `levels_aarch64/lv21_dlresolve.py:64-65` → [tasks/T146.md](./tasks/T146.md)
- [x] **T147【済み】** 〔P2〕 `aarch64qemu.py:23` / `x64qemu.py:19` / `armhfqemu.py:18` → [tasks/T147.md](./tasks/T147.md)
- [ ] **T148**〔P2〕 `levels_armhf/common.py:23` `GADGET_JUMP_SP = 0x00010488` / `lv05_fmt_leak.py:21` `RET_OFF = 0x7A3` — ビルドのコード生成に依存。gcc/binutils が変わると静かにずれる
- [x] **T149【済み】** 〔P2〕 `armhfqemu.py:17-19` → [tasks/T149.md](./tasks/T149.md)
- [x] **T150【済み】** 〔P2〕 `verify.sh:1,12` / `verify_x64.sh:1` / `verify_armhf.sh:1` → [tasks/T150.md](./tasks/T150.md)

### 教材としての設計

- [x] **T151【済み】** 〔P2〕 `README.md:398` / `:1011` — x64/aarch64 の全レベルに「学習目標」「前提知識」「理解度確認/発展課題」の枠 → [tasks/T151.md](./tasks/T151.md)
- [ ] **T152**〔P2〕 `levels_*/lv*.py` — 完全解法のみで、穴埋め/演習用の未完成版がない。写経になりやすい
- [ ] **T153**〔P2〕 `README.md:1900` — armhf は付録 D.3 のみで、Lv1〜Lv22 の本編ナラティブがなく、単独では学習できない
- [x] **T154【済み】** 〔P2〕 `README.md:819,847,977,1213,1265,1330,1384` → [tasks/T154.md](./tasks/T154.md)


## 48人レビュー — 第5波（依存・並行性・観測性・テスト保守性）

第1〜4波の T48〜T154 に続く分。**まだ着手していない**。

### 依存・ツールチェーン固定

- [ ] **T155**〔P2〕 `levels_aarch64/common.py:89` — `%41$p.%43$p` の位置指定インデックスが glibc 2.43 / gcc 15.2 のスタックフレーム配置に固定。別 glibc では canary/libc ret の位置がずれ、検算が黙って失敗する
- [x] **T156【済み】** 〔P2〕 `levels_x64/common.py:21-22` — `from pwn import *` と pwntools 4.15.0 API → [tasks/T156.md](./tasks/T156.md)
- [ ] **T157**〔P2〕 `levels_aarch64/lv14_srop.py:27-28` — `fpsimd_context.magic=0x46508001` / size=528 などカーネル sigframe レイアウトと qemu 10.2.1 の synthetic frame を焼き込み
- [ ] **T158**〔P2〕 `levels_x64/lv14_srop.py:13-17` — MCONTEXT=48 / RAX/RDI/RIP/SEL オフセットと `cs=0x33`/`ss=0x2b` が x86_64 Linux/qemu 10.2.1 の sigframe に固定
- [ ] **T159**〔P2〕 `entropy.py:28,34` — `canary_idx=41/39` が glibc/gcc のスタックレイアウトに固定（※ entropy.py の実在は要確認）
- [ ] **T160**〔P2〕 `levels_armhf/common.py:179-184` — `find_gadget` が glibc の固定バイト列 `pop {r0,r4,pc}` を libc バイナリから検索。glibc ビルドが変わると `RuntimeError` で全 armhf ret2libc が失敗
- [ ] **T161**〔P2〕 `levels_aarch64/lv21_dlresolve.py:55` — `stage+0x300` / `0x402000`/`0x2000` の mmap 用決め打ちがリンカレイアウト依存（T146 の隣接）
- [ ] **T162**〔P2〕 `levels_armhf/common.py:187-189` — `clean_addr` が 4 バイト little-endian 前提
- [ ] **T163**〔P2〕 `levels_aarch64/lv17_mprotect.py:49` / `levels_x64/lv17_mprotect.py:70-71` — ページサイズ `0x1000` と `0x3000` 長の決め打ち。4KB ページ前提
- [ ] **T164**〔P2〕 `levels_aarch64/lv14_srop_blocked.py:29-30` — `qemu-arm -strace` の出力文字列 `rt_sigreturn((nil)) = -1 errno=513` に依存。qemu 10.2.1 の strace 表記が変わると SKIP 判定の根拠が崩れる
- [x] **T165【済み】** 〔P2〕 `tools/readme_facts.py` / `levels_armhf/common.py:69-77` → [tasks/T165.md](./tasks/T165.md)

### 並行性・レース

- [x] **T166【済み】** 〔P2〕 `Makefile:190-197` → [tasks/T166.md](./tasks/T166.md)
- [x] **T167【済み】** 〔P2〕 `Makefile:190-197` → [tasks/T167.md](./tasks/T167.md)
- [x] **T168【済み】** 〔P2〕 `Makefile:258-264` — `clean` が `rm -rf x64` と `find … -exec rm -rf {} +` → [tasks/T168.md](./tasks/T168.md)
- [x] **T169【済み】** 〔P2〕 `Makefile:433` — `verify-all` の依存 `aarch64 x64 armhf` が `-j` で並列ビルド。x64  → [tasks/T169.md](./tasks/T169.md)
- [x] **T170【済み】** 〔P2〕 `Makefile:342-351` → [tasks/T170.md](./tasks/T170.md)
- [x] **T171【済み】** 〔P2〕 `tools/verify_all.sh:34` — 3アーキをバックグラウンド並列実行。`.verify-all/<arch>.log` を  → [tasks/T171.md](./tasks/T171.md)
- [x] **T172【済み】** 〔P2〕 `verify.sh:52-55` — `for f in hello_aarch64*` の glob + `rm -f`。並列 verify → [tasks/T172.md](./tasks/T172.md)
- [ ] **T173**〔P2〕 `levels_x64/lv13_fork_canary.py:33` — fork サーバ起動、`MAX_FORKS=4000`。並列で 2 つの Lv13 が走ると 8000 fork → プロセス上限到達の可能性
- [x] **T174【済み】** 〔P2〕 `levels_x64/common.py:84-98` `base_of` — `/proc/<pid>/maps` を `tries=50` → [tasks/T174.md](./tasks/T174.md)
- [x] **T175【済み】** 〔P2〕 `.github/workflows/verify.yaml:68-74` — 並列 matrix ジョブが同じ cache key を使うと保 → [tasks/T175.md](./tasks/T175.md)
- [x] **T176【済み】** 〔P2〕 `Makefile:405-412` → [tasks/T176.md](./tasks/T176.md)

### ログ・観測性

- [x] **T177【済み】** 〔P2〕 `verify_armhf.sh:112-137` → [tasks/T177.md](./tasks/T177.md)
- [x] **T178【済み】** 〔P2〕 `levels_x64/lv01_shellcode.py:42,63` / `lv02_aslr.py:59` → [tasks/T178.md](./tasks/T178.md)
- [x] **T179【済み】** 〔P2〕 `verify.sh:122-135` → [tasks/T179.md](./tasks/T179.md)
- [x] **T180【済み】** 〔P2〕 `.github/workflows/verify.yaml:163-167` — artifact path の `/tmp/*.log` が → [tasks/T180.md](./tasks/T180.md)
- [ ] **T181**〔P2〕 `verify.sh:84` / `verify_x64.sh:62` / `verify_armhf.sh:66` — ログ名が `lvN.log` vs `LvN.log`、10回集計も `rN_i.log`(0始まり) vs `LvN_i.log`(1始まり) で不統一。artifact 横断トリアージがしづらい
- [x] **T182【済み】** 〔P2〕 `verify.sh:83-92` / `verify_x64.sh:71-79` / `verify_armhf.sh:63-75` → [tasks/T182.md](./tasks/T182.md)
- [x] **T183【済み】** 〔P2〕 `Makefile` clean — `.verify-all` は消すが `/tmp/hello-verify-*` は消さない。古い ver → [tasks/T183.md](./tasks/T183.md)
- [x] **T184【済み】** 〔P2〕 `levels_x64/common.py:84-100` `base_of` → [tasks/T184.md](./tasks/T184.md)

### テストの可読性・保守性

- [x] **T185【済み】** 〔P2〕 `tests/test_pty_slave_close.py:60-62` → [tasks/T185.md](./tasks/T185.md)
- [x] **T186【済み】** 〔P2〕 `tests/test_verify_{aarch64,x64,armhf}_meta.py`（旧 `test_verify_metatests.py`） → [tasks/T186.md](./tasks/T186.md)
- [x] **T187【済み】** 〔P2〕 `tests/test_armhf_table.py:25-27` → [tasks/T187.md](./tasks/T187.md)
- [x] **T188【済み】** 〔P2〕 `tests/test_readme_facts.py:48-50,62-63` → [tasks/T188.md](./tasks/T188.md)
- [x] **T189【済み】** 〔P2〕 `tests/test_relro_control.py:15` → [tasks/T189.md](./tasks/T189.md)
- [x] **T190【済み】** 〔P2〕 `tests/test_pty_slave_close.py:32` → [tasks/T190.md](./tasks/T190.md)
- [x] **T191【済み】** 〔P2〕 `tests/test_verify_metatests.py:45` / `tests/test_no_binaries.py:15` → [tasks/T191.md](./tasks/T191.md)
- [x] **T192【済み】** 〔P2〕 `tests/test_fmtpayload.py:17-71` → [tasks/T192.md](./tasks/T192.md)
- [x] **T193【済み】** 〔P2〕 `tests/test_levels_armhf_wiring.py:71` / `test_levels_*_wiring.py:16` → [tasks/T193.md](./tasks/T193.md)
- [x] **T194【済み】** 〔P2〕 `tests/test_sent_marker.py:59` → [tasks/T194.md](./tasks/T194.md)
- [x] **T195【済み】** 〔P2〕 `tests/test_elf_facts.py:34-42` / `tests/test_levels_armhf_wiring.py:83-96` → [tasks/T195.md](./tasks/T195.md)
- [x] **T196【済み】** 〔P2〕 `tests/test_readme_arch_matrix.py:21,36` → [tasks/T196.md](./tasks/T196.md)
- [x] **T197【済み】** 〔P2〕 `tests/test_lessons.py:14-16` → [tasks/T197.md](./tasks/T197.md)
- [x] **T198【済み】** 〔P2〕 shebang 付きだが実行ビットが無い 6 ファイル（`tests/test_*.py` の先頭）、`# -*- coding` 宣言も UP009 で不要 → [tasks/T198.md](./tasks/T198.md)
- [x] **T199【済み】** 〔P2〕 `tests/test_elf_facts.py:27,31` / `tests/test_verify_metatests.py:59` → [tasks/T199.md](./tasks/T199.md)
- [x] **T200【済み】** 〔P2〕 `tests/test_pty_slave_close.py:41,55` → [tasks/T200.md](./tasks/T200.md)
- [x] **T201【済み】** 〔P2〕 多数の helper/test 関数に docstring が無い（モジュール docstring は充実しているが関数単位の意図が欠ける） → [tasks/T201.md](./tasks/T201.md)
- [x] **T202【済み】** 〔P2〕 `conftest.py` が無く、`ROOT`/`sys.path.insert` のボイラープレート… → [tasks/T202.md](./tasks/T202.md)


## 48人レビュー — 第6波（Makefile / CI設計 / README入門者視点 / git履歴）

第1〜5波の T48〜T202 に続く分。**まだ着手していない**。

### Makefile

- [x] **T203【済み】** 〔P2〕 `Makefile:195` → [tasks/T203.md](./tasks/T203.md)
- [x] **T204【済み】** 〔P2〕 `Makefile:191` → [tasks/T204.md](./tasks/T204.md)
- [x] **T205【済み】** 〔P2〕 `Makefile:201-316` — バイナリ規則が `Makefile` を前提にしていない。T56 は armhf のみ指摘だが、x86 → [tasks/T205.md](./tasks/T205.md)
- [x] **T206【済み】** 〔P2〕 `Makefile:258-264` → [tasks/T206.md](./tasks/T206.md)
- [x] **T207【済み】** 〔P2〕 `Makefile:260,414-429` → [tasks/T207.md](./tasks/T207.md)
- [x] **T208【済み】** 〔P2〕 暗黙ルール → [tasks/T208.md](./tasks/T208.md)
- [x] **T209【済み】** 〔P2〕 `Makefile:328-335` → [tasks/T209.md](./tasks/T209.md)
- [x] **T210【済み】** 〔P2〕 `Makefile:1-2` → [tasks/T210.md](./tasks/T210.md)
- [x] **T211【済み】** 〔P2〕 `Makefile:293-294` → [tasks/T211.md](./tasks/T211.md)
- [x] **T212【済み】** 〔P2〕 `Makefile:264` → [tasks/T212.md](./tasks/T212.md)

### CI 設計

- [x] **T213【済み】** 〔P2〕 `.github/workflows/verify.yaml:99-155` — lint/test/native/cross/CET が 1  → [tasks/T213.md](./tasks/T213.md)
- [x] **T214【済み】** 〔P2〕 `.github/workflows/verify.yaml:75-86` — 両 runner が x86_64/aarch64/armhf  → [tasks/T214.md](./tasks/T214.md)
- [x] **T215【済み】** 〔P2〕 `.github/workflows/verify.yaml:67-73` — apt cache key が workflow hash だけ → [tasks/T215.md](./tasks/T215.md)
- [x] **T216【済み】** 〔P2〕 `.github/workflows/verify.yaml:158-167` → [tasks/T216.md](./tasks/T216.md)
- [x] **T217【済み】** 〔P2〕 `.github/workflows/verify.yaml:88` — apt に pwntools が無い場合の `pip install  → [tasks/T217.md](./tasks/T217.md)
- [x] **T218【済み】** 〔P2〕 `.github/workflows/verify.yaml:32-34` — concurrency group が `workflow_di → [tasks/T218.md](./tasks/T218.md)
- [ ] **T219**〔P2〕 `.github/workflows/verify.yaml:48-53` — `runs-on` が GitHub-hosted 固定で self-hosted runner の前提が未整理。runner 選択を入力/環境で切り替えられるようにする
- [x] **T220【済み】** 〔P2〕 `.github/workflows/verify.yaml:12-23` — docs-only 変更でも全 push/PR で heavy  → [tasks/T220.md](./tasks/T220.md)
- [x] **T221【済み】** 〔P2〕 `.github/workflows/verify.yaml:47` — `fail-fast: false` により一方 arch が落ちても → [tasks/T221.md](./tasks/T221.md)
- [x] **T222【済み】** 〔P2〕 `.github/workflows/verify.yaml:144-155` — CET 計測ステップが `continue-on-error → [tasks/T222.md](./tasks/T222.md)
- [x] **T223【済み】** 〔P2〕 `.github/workflows/verify.yaml:160-167` — artifact 名が arch のみで step/test → [tasks/T223.md](./tasks/T223.md)
- [ ] **T224**〔P2〕 `.github/workflows/verify.yaml:75-89` — Python 依存が apt/pip の固定版に依存し、uv lock がない。再現性と速度の観点で依存固定を検討

### README 入門者視点

- [x] **T225【済み】** 〔P2〕 `README.md:34-55` — 難易度のはしごが「0. 前提知識」より前にあり、Canary/NX/PIE/ASLR/RELRO/GOT → [tasks/T225.md](./tasks/T225.md)
- [x] **T226【済み】** 〔P2〕 `README.md:65-71` — 「いまの状態」も同様に Lv/アーキ略称が定義前に出る。最低限の凡例/短い用語集を冒頭に置くか、§0 を → [tasks/T226.md](./tasks/T226.md)
- [x] **T227【済み】** 〔P2〕 `README.md:77,80,82,83` — 目次アンカーが見出し実体と不一致/表記揺れ（括弧・スラッシュ・「版」vs「を」・Lv範囲）。 → [tasks/T227.md](./tasks/T227.md)
- [x] **T228【済み】** 〔P2〕 `README.md:191,2054` → [tasks/T228.md](./tasks/T228.md)
- [x] **T229【済み】** 〔P2〕 `README.md:60,289,1472,1618` — 1段落 400+ 字が4箇所。表/箇条書きに分割した方が読める → [tasks/T229.md](./tasks/T229.md)
- [x] **T230【済み】** 〔P2〕 `README.md:92` — 用語表はあるが独立した用語集/略語索引がない。GOT/PLT/ROP/SROP/FORTIFY/qemu/pw → [tasks/T230.md](./tasks/T230.md)
- [x] **T231【済み】** 〔P2〕 `README.md:21,354` — 「qemu」「cross build」が付録Dにしか詳細がなく、§3 で参照のみ。入門者は環境準備の段 → [tasks/T231.md](./tasks/T231.md)
- [x] **T232【済み】** 〔P2〕 `README.md:100,117,478,577,594,645,683,701,825,851,916,965,981,1434,2043,2065` → [tasks/T232.md](./tasks/T232.md)
- [x] **T233【済み】** 〔P2〕 `README.md:29,398,1011` — 「学べること/到達目標」が抽象的で、章ごとの前提・到達目標の明示が弱い → [tasks/T233.md](./tasks/T233.md)
- [x] **T234【済み】** 〔P2〕 README 全体 — `x64`/`x86_64`、`aarch64`/`AArch64`、`armhf`/`ARM32` の表記揺れ。索引/ → [tasks/T234.md](./tasks/T234.md)
- [x] **T235【済み】** 〔P2〕 `README.md:1675` 以降 — 付録C が長大で、失敗集と本編の境界が曖昧。初心者には「読まなくてもよい」目印があるとよい → [tasks/T235.md](./tasks/T235.md)

### git 履歴・ hygiene

- [ ] **T236**〔P2〕 git 履歴に core ダンプ 8 本が残存（commit `f99ca5fd` で追加、`5a50cbd` で削除済みだが blob は到達可能のまま、約 8×11MB）。`.git/objects` 24MB の主因。`git filter-repo --path-glob 'qemu_*.core' --invert-paths` + gc で除去
- [ ] **T237**〔P2〕 loose object の異常蓄積・未 repack — `git count-objects`: loose 1451 / 24MB、pack は 1 本 98 objects / 105KB、commit-graph 無し。`git gc` 未実施
- [ ] **T238**〔P2〕 `.gitignore` の事後対応 — `*.core` は `5a50cbd` で追加。生成物混入の再発防止がコミット後の対処になっており、clone_check.sh が後から追加された経緯と整合
- [x] **T239【済み】** 〔P2〕 `.gitattributes` 未配置 → [tasks/T239.md](./tasks/T239.md)
- [ ] **T240**〔P2〕 コミットメッセージ規約の不統一 — 198 件中 `type:` 形式 95 件、前置詞なし 103 件；`armhf:`/`aarch64:`/`x64:` を type として使用；scoped は 3 件のみ；subject 72 文字超が 79 件（最大 208 文字）。自動 changelog/ツール連携が困難
- [ ] **T241**〔P2〕 巨大コミット — `0d59e9f` (50 files), `8c74b6b` (45), `eb21786` (31), `9e01b01` (27), `6caccae` (20) 等。レビュー粒度・bisect トレーサビリティ低下（多くはリネーム/再編成）
- [ ] **T242**〔P2〕 README.md 200KB が追跡・版管理 — 履歴に ~200KB 版が複数。履歴肥大の副次要因；分割 or 生成物化の検討
- [ ] **T243**〔P2〕 署名・フック無し — commit 署名 `N`、active hooks 0。信頼性/整合性の弱さ（教育リポジトリとしては許容範囲）
- [ ] **T244**〔P2〕 タグ 0 件 — 198 コミットでマイルストーン未記録。リリース点の識別が困難
- [ ] **T245**〔P2〕 dangling blob 4 件（`07d064e`, `efa3369`, `00c5bb7`, `6aaf1c1`、各 ≤200KB）— `git gc` で消える
- [ ] **T246**〔P2〕 ブランチ名 `master`（`main` 未使用）— 任意


## 48人レビュー — 第7波（C/asm題材 / CLI横断 / ドキュメント整合 / 3年後の保守）

第1〜6波の T48〜T246 に続く分。**まだ着手していない**。

### C / asm 題材

- [x] **T247** 〔P2〕 `gadgets_aarch64.S:101-111` → [tasks/T247.md](./tasks/T247.md)
- [x] **T248【済み】** 〔P2〕 Makefile の aarch64「既定防御」系レシピ（`AARCH64_FMT`, `AARCH64… → [tasks/T248.md](./tasks/T248.md)
- [x] **T249【済み】** 〔P2〕 Makefile `AARCH64_WIN` レシピ → [tasks/T249.md](./tasks/T249.md)
- [x] **T250【済み】** 〔P2〕 `hello_armhf_fmt_write.c:16` → [tasks/T250.md](./tasks/T250.md)
- [x] **T251【済み】** 〔P2〕 `gadgets_aarch64.S:136-140` — 既定の `gadget_exec_cmd` が旧共通マーカー `PWNED_AARC → [tasks/T251.md](./tasks/T251.md)

### CLI 横断

- [x] **T252【済み】** 〔P2〕 `exploit_aarch64.py:86-88` → [tasks/T252.md](./tasks/T252.md)
- [x] **T253【済み】** 〔P2〕 `exploit_aarch64.py:82-84` vs `exploit_x64.py:58-69` / `exploit_armhf.py:45-55` → [tasks/T253.md](./tasks/T253.md)
- [x] **T254【済み】** 〔P2〕 `levels_x64/registry.py:15` & `levels_aarch64/regist… → [tasks/T254.md](./tasks/T254.md)
- [x] **T255【済み】** 〔P2〕 `exploit_aarch64.py:57,72` → [tasks/T255.md](./tasks/T255.md)
- [x] **T256【済み】** 〔P2〕 `exploit_x64.py:45-52` / `exploit_aarch64.py:71-75` / `exploit_armhf.py:36-40` → [tasks/T256.md](./tasks/T256.md)

### ドキュメント整合（TASKS.md 自身を含む）

- [ ] **T257**〔P2〕 スキル `github-hello-exploit/SKILL.md:39` — `master f2632df` / `T1〜T125` / `make test 295 passed` と書いており、現行（`0dc90ea` 以降 / T1〜T246）とずれる。棚卸しのたびに更新するか、状態行を TASKS.md 参照に置き換える
- [x] **T258【済み】** 〔P2〕 `TASKS.md:35` vs `:366` → [tasks/T258.md](./tasks/T258.md)
- [x] **T259【済み】** 〔P2〕 `TASKS.md:341,344` → [tasks/T259.md](./tasks/T259.md)
- [x] **T260【済み】** 〔P2〕 `TASKS.md:523,533` → [tasks/T260.md](./tasks/T260.md)
- [x] **T261【済み】** 〔P2〕 `TASKS.md:11,83` → [tasks/T261.md](./tasks/T261.md)
- [x] **T262【済み】** 〔P2〕 `TASKS.md:233` → [tasks/T262.md](./tasks/T262.md)
- [x] **T263** 〔P2〕 `TASKS.md:24` 等 → [tasks/T263.md](./tasks/T263.md)

### 3年後の保守（依存の寿命）

- [x] **T264【済み】** 〔P2〕 `aarch64qemu.py:23,28-39` / `armhfqemu.py:18-19` / `x64qemu.py:19,27-3 → [tasks/T264.md](./tasks/T264.md)
- [x] **T265【済み】** 〔P2〕 `levels_aarch64/common.py:8` / `levels_armhf/common.py:12` / `aarch64q → [tasks/T265.md](./tasks/T265.md)
- [ ] **T266**〔P2〕 `Makefile:6,27` — `.DEFAULT_GOAL := hello` と `$(if $(filter 1,$(QUICK)),...)` は GNU make 拡張。BSD make 等では parse 不能
- [ ] **T267**〔P2〕 `.github/workflows/verify.yaml:50-52` — runner image `ubuntu-26.04` / `ubuntu-26.04-arm` 固定。GitHub が古い image を retir するとジョブ自体が起動できない
- [ ] **T268**〔P2〕 `tools/check_readme.py:127` — http(s) を skip するので外部リンク切れを検出しない。`README.md:3`（badge/actions）、`:1897`（packages.ubuntu.com）、`:2079`（phrack.org）が切れていても CI は緑
- [x] **T269【済み】** 〔P2〕 `x64qemu.py:1` / `entropy.py:1` / `entropy_aarch64.py:1` → [tasks/T269.md](./tasks/T269.md)
- [x] **T270【済み】** 〔P2〕 `README.md:368-374` — venv の `pip install pwntools` に版固定なし。3年後には pwntool → [tasks/T270.md](./tasks/T270.md)
- [ ] **T271**〔P2〕 `.github/workflows/verify.yaml:62,68,160` — `checkout@v7` / `cache@v4` / `upload-artifact@v7` の major 固定。将来の node/runtime deprecation で action が動かなくなる
- [x] **T272【済み】** 〔P2〕 `tools/check_readme.py:41-52` → [tasks/T272.md](./tasks/T272.md)
- [x] **T273【済み】** 〔P2〕 `x64qemu.py:12` / `aarch64qemu.py:26` — `platform.machine() in ("x86_64" → [tasks/T273.md](./tasks/T273.md)


## 48人レビュー — 第8波（exploit 可読性 / エラーハンドリング・タイムアウト / 実行時間 / CWE 対応）

第1〜7波の T48〜T273 に続く分。**まだ着手していない**。

### exploit コードの可読性

- [x] **T274【済み】** 〔P2〕 `levels_aarch64/lv11_rop_chain.py` の `run_level11()` / `levels_x64/lv0 → [tasks/T274.md](./tasks/T274.md)
- [x] **T275【済み】** 〔P2〕 `levels_armhf/lv15_got_overwrite.py:88`（`print(MARKER.decode())`） vs ` → [tasks/T275.md](./tasks/T275.md)
- [x] **T276【済み】** 〔P2〕 `levels_x64/lv13_fork_canary.py:72,80,85` → [tasks/T276.md](./tasks/T276.md)
- [x] **T277【済み】** 〔P2〕 `levels_x64/lv05_fmt_leak.py:58,62,64,68,73,77,93` → [tasks/T277.md](./tasks/T277.md)
- [x] **T278【済み】** 〔P2〕 `levels_aarch64/lv21_dlresolve.py:51` / `levels_armhf/lv15_got_overwrite.py:61,67` / `levels_x64/lv17_mprotect.py:80` → [tasks/T278.md](./tasks/T278.md)
- [x] **T279【済み】** 〔P2〕 `levels_aarch64/lv05_fmt_leak.py:28`（`out[-300:]`）/ `lv12_fmt_write.py:47`（`out[-150:]`）/ `levels_armhf/lv20_static_syscall.py:56`（`out[-100:]`） → [tasks/T279.md](./tasks/T279.md)
- [x] **T280【済み】** 〔P2〕 `levels_aarch64/common.py` の `clean()` vs `levels_armhf/common.py` の ` → [tasks/T280.md](./tasks/T280.md)
- [x] **T281【済み】** 〔P2〕 `levels_x64/lv05_fmt_leak.py:53` の `m, s` と `levels_x64/lv06_read_leak → [tasks/T281.md](./tasks/T281.md)
- [x] **T282【済み】** 〔P2〕 `levels_x64/lv05_fmt_leak.py:113`（`range(20)`）/ `levels_aarch64/lv21_dlresolve.py:70`（`221`, `222`） → [tasks/T282.md](./tasks/T282.md)
- [x] **T283【済み】** 〔P2〕 `levels_x64/lv15_got_overwrite.py`（main が 189 行）/ `levels_aarch64/lv21 → [tasks/T283.md](./tasks/T283.md)
- [x] **T284【済み】** 〔P2〕 `levels_x64/lv05_fmt_leak.py:49`（`BAD`）/ `levels_x64/lv12_fmt_write.py`（`WS`） → [tasks/T284.md](./tasks/T284.md)
- [x] **T285【済み】** 〔P2〕 `levels_x64/lv04_default_prot.py:41` 以降の `print(...)` 連打 → [tasks/T285.md](./tasks/T285.md)
- [ ] **T286**〔P2〕 `levels_aarch64/lv01_no_mitigation.py:9-10` / `lv04_default_prot.py:9-10` — 実質 `return run_simple(N)` のみの薄いラッパが多く、教材として「何をやっているか」が関数本体から読み取れない
- [x] **T287【済み】** 〔P2〕 `levels_aarch64/lv03_nx.py`（3 コメント / 62 行） vs `lv14_srop.py`（0 コメント / 81 行） → [tasks/T287.md](./tasks/T287.md)

### エラーハンドリングとタイムアウト

- [x] **T288【済み】** 〔P2〕 `levels_aarch64/common.py:50-66` → [tasks/T288.md](./tasks/T288.md)
- [x] **T289【済み】** 〔P2〕 `levels_aarch64/lv18_pie_partial.py:23-28` → [tasks/T289.md](./tasks/T289.md)
- [x] **T290【済み】** 〔P2〕 `levels_x64/lv19_fmt_read.py:35-44` / `levels_aarch64/lv19_fmt_read.py:24-28` → [tasks/T290.md](./tasks/T290.md)
- [x] **T291【済み】** 〔P2〕 `levels_armhf/lv14_srop_blocked.py:30` → [tasks/T291.md](./tasks/T291.md)
- [x] **T292【済み】** 〔P2〕 `levels_x64/lv01_shellcode.py:75` / `levels_x64/lv02_aslr.py:65` → [tasks/T292.md](./tasks/T292.md)
- [x] **T293【済み】** 〔P2〕 `entropy.py:74-81` → [tasks/T293.md](./tasks/T293.md)
- [x] **T294【済み】** 〔P2〕 `levels_aarch64/common.py:89-95` → [tasks/T294.md](./tasks/T294.md)
- [x] **T295【済み】** 〔P2〕 `x64qemu.py:112-127` → [tasks/T295.md](./tasks/T295.md)
- [x] **T296【済み】** 〔P2〕 `levels_aarch64/lv15_got_overwrite.py:40,94` → [tasks/T296.md](./tasks/T296.md)
- [x] **T297【済み】** 〔P2〕 `levels_armhf/common.py:159` → [tasks/T297.md](./tasks/T297.md)

### 実行時間

- [x] **T298【済み】** 〔P2〕 `verify.sh:52-56` — 毎回 `hello_aarch64*` を全削除して `make aarch64`。x64 は鮮度判定が → [tasks/T298.md](./tasks/T298.md)
- [x] **T299【済み】** 〔P2〕 `levels_x64/lv17_mprotect.py:59-63` → [tasks/T299.md](./tasks/T299.md)
- [ ] **T300**〔P2〕 `levels_x64/lv06_read_leak.py:99-109` — `time.sleep(0.1)` ×4 + 0.3 + 0.4 固定。成功経路でも約 1.1s。`read_for` の idle を短縮すれば 0.5s 程度に
- [ ] **T301**〔P2〕 `levels_x64/lv05_fmt_leak.py:55,96,98,103` — 0.15+0.15+0.3+0.4 = 1.0s 固定
- [x] **T302【済み】** 〔P2〕 `levels_aarch64/common.py:50-61` — `recv_leak(..., idle=0.4)`。Lv6/Lv10/L → [tasks/T302.md](./tasks/T302.md)
- [ ] **T303**〔P2〕 `Makefile:342-351` — `warncheck` が 3 アーキを `make -B` で再ビルド。CI では verify のビルドと二重。成果物再利用で 30–60s 節約
- [x] **T304【済み】** 〔P2〕 `.github/workflows/verify.yaml:123-128` — armhf 検証ステップに条件が無く、両 runner で二 → [tasks/T304.md](./tasks/T304.md)
- [ ] **T305**〔P2〕 `levels_x64/lv02_aslr.py:113,131,135` — 0.15+0.3+0.5 = 0.95s 固定
- [ ] **T306**〔P2〕 `levels_x64/lv07_ret2win.py:49-56` — 0.1+0.1+0.3+0.4 = 0.9s 固定
- [ ] **T307**〔P2〕 `levels_x64/lv21_dlresolve.py:63` — 0.3s 固定
- [ ] **T308**〔P2〕 `levels_armhf/lv15_got_overwrite.py:70,75` — 0.4+0.5s + `recvrepeat(1.0)` = 1.9s 固定
- [x] **T309【済み】** 〔P2〕 `levels_x64/common.py:87-99` — `base_of()` が 50×0.02s リトライ。並列負荷時に 1s 待ち得 → [tasks/T309.md](./tasks/T309.md)
- [ ] **T310**〔P2〕 `verify_x64.sh` / `verify_armhf.sh` — 段階ごとに Python プロセスを起動し pwntools import を 20 回繰り返す。`--all` 一発実行なら 6–10s 節約（ただし per-level ログ分割が必要）
- [x] **T311【済み】** 〔P2〕 `verify.sh` / `verify_x64.sh` / `verify_armhf.sh` → [tasks/T311.md](./tasks/T311.md)

### CWE / 教育上の正確さ

- [x] **T312【済み】** 〔P2〕 `README.md:189` / `hello.c:8` → [tasks/T312.md](./tasks/T312.md)
- [x] **T313【済み】** 〔P2〕 `README.md:670,792,959` / `hello_fmt.c:24` / `hello_fmt_write.c:24` → [tasks/T313.md](./tasks/T313.md)
- [x] **T314【済み】** 〔P2〕 `README.md:206` → [tasks/T314.md](./tasks/T314.md)
- [x] **T315【済み】** 〔P2〕 `README.md:246-352,2072` → [tasks/T315.md](./tasks/T315.md)
- [x] **T316【済み】** 〔P2〕 `README.md:2074-2075` → [tasks/T316.md](./tasks/T316.md)
- [x] **T317【済み】** 〔P2〕 `README.md:1045` / `hello_aarch64_fmt.c:7` → [tasks/T317.md](./tasks/T317.md)


## 48人レビュー — 第9波（README 実行再現 / common.py 横断 / コードブロック全件 / 外部リンク）

第1〜8波の T48〜T317 に続く分。第9波は4人が実際に手を動かして確かめた。**まだ着手していない**（T318 は修正済み）。

### 実際に実行して分かったこと（再現実験・109コマンド）

- [x] **T318【済み】** 〔P1〕 `README.md:1830,1882` → [tasks/T318.md](./tasks/T318.md)
- [x] **T319【済み】** 〔P1〕 `README.md:1636-1647`（付録A）— `make x64` が x64 のコマンドより… → [tasks/T319.md](./tasks/T319.md)
- [x] **T320【済み】** 〔P1〕 `README.md:691` → [tasks/T320.md](./tasks/T320.md)
- [x] **T321【済み】** 〔P1〕 `README.md:861,834` → [tasks/T321.md](./tasks/T321.md)
- [x] **T322【済み】** 〔P2〕 `README.md:1159,1222,1241,1276,1341` → [tasks/T322.md](./tasks/T322.md)
- [x] **T323【済み】** 〔P2〕 `README.md:584-588` → [tasks/T323.md](./tasks/T323.md)
- [x] **T324【済み】** 〔P2〕 `README.md:1874-1878` → [tasks/T324.md](./tasks/T324.md)
- [x] **T325【済み】** 〔P2〕 `README.md:945` → [tasks/T325.md](./tasks/T325.md)
- [x] **T326【済み】** 〔P2〕 `README.md:488-494` → [tasks/T326.md](./tasks/T326.md)
- [x] **T327【済み】** 〔P2〕 `README.md:662-663` → [tasks/T327.md](./tasks/T327.md)
- [x] **T328【済み】** 〔P2〕 `README.md:233-236,431-433` → [tasks/T328.md](./tasks/T328.md)
- [x] **T329【済み】** 〔P2〕 `README.md:2055` → [tasks/T329.md](./tasks/T329.md)
- [x] **T330【済み】** 〔P2〕 `README.md:502-510` → [tasks/T330.md](./tasks/T330.md)
- [x] **T331【済み】** 〔P2〕 `README.md:24` → [tasks/T331.md](./tasks/T331.md)

### common.py / expect.py 横断（構造）

- [x] **T332【済み】** 〔P2〕 `preflight(expect=None)` の契約が3アーキで違う → [tasks/T332.md](./tasks/T332.md)
- [x] **T333【済み】** 〔P2〕 `exploit_aarch64.py:89` / `exploit_x64.py:59` / `exploit_armhf.py:47` → [tasks/T333.md](./tasks/T333.md)
- [x] **T334【済み】** 〔P2〕 共通層が「3つの別実装」— `common.py` の共通名は 28 関数中 `preflight` の1個だけ。リーク読み（`read_f → [tasks/T334.md](./tasks/T334.md)
- [x] **T335【済み】** 〔P2〕 x64 の7ファイルが `__all__` 無し star import の暗黙再輸出に依存（`lv02… → [tasks/T335.md](./tasks/T335.md)
- [x] **T336【済み】** 〔P2〕 `levels_aarch64/expect.py:1` と `README.md:1711` は適用範… → [tasks/T336.md](./tasks/T336.md)
- [ ] **T337**〔P2〕 同じ6行の IO 定型（`spawn → sendline → shutdown → recvall(timeout) → poll → close`）が47箇所に手書き。`recvall` の timeout が 6 種（8×18 / 5×14 / 6×8 / 4×4 / 3×2 / 10×1）。遅いホストで LvX だけ落ちる種
- [ ] **T338**〔P2〕 例外処理の置き場所が3流儀（x64 11/21 がレベル内 try、aarch64 3/22、armhf 6/22）。`find_gadget` の `RuntimeError` はレベルで捕まえず CLI まで抜ける
- [x] **T339【済み】** 〔P2〕 `levels_x64/` の13ファイルで module docstring が死んでいる（1行目が… → [tasks/T339.md](./tasks/T339.md)
- [x] **T340【済み】** 〔P2〕 tty 設定が3流儀 → [tasks/T340.md](./tasks/T340.md)
- [x] **T341【済み】** 〔P2〕 import の作法 → [tasks/T341.md](./tasks/T341.md)

### 外部リンク・出典

- [x] **T342【済み】** 〔P2〕 `README.md:2080`（＋282）— PaX の Wikipedia リンクが `Execut… → [tasks/T342.md](./tasks/T342.md)
- [x] **T343【済み】** 〔P2〕 `README.md:308` → [tasks/T343.md](./tasks/T343.md)
- [x] **T344【済み】** 〔P2〕 `README.md:2079` → [tasks/T344.md](./tasks/T344.md)
- [x] **T345【済み】** 〔P2〕 `README.md:1897` → [tasks/T345.md](./tasks/T345.md)
- 記録: 外部 URL 16本は**全部 200**。CWE-787/120 の表記、docs.pwntools.com、ROPgadget、ropper、pwndbg、Morris worm、CFI、Windows NT、XNU、glibc の `dl-trampoline.S` の reloc_arg 計算は原典と一致


## 48人レビュー — 第10波（陰性対照 / CVE 対応 / 日本語 / 検索性）

第1〜9波の T48〜T345 に続く分。**まだ着手していない**（T346 は修正済み）。

### 陰性対照（negative control）

- [ ] **T347**〔P2〕 `levels_armhf/common.py:151-165` / `lv02_pie_contrast.py:28-31` / `lv03_nx_contrast.py:25-28` — `runs_code` が `rc != 7` を全部「止まった」と扱う。実測で `hello_armhf_safe` は rc=0（正常終了）でも False、`hello_armhf_nx` は -11 で False。つまり「scanf が入力を切って普通に終わった」「タイムアウト」「SIGABRT」も PIE/NX が効いた証拠になる。aarch64（`lv03_nx.py:52` の `st == -11 and not marker_in`）と同じ形にすべき
- [x] **T348【済み】** 〔P2〕 `levels_aarch64/lv15_got_overwrite.py:47-48,109-113` → [tasks/T348.md](./tasks/T348.md)
- [ ] **T349**〔P2〕 `README.md:1540-1541` vs `levels_x64/lv02_aslr.py:51-75` / `lv03_nx.py:13-14` — x64 には PIE/NX の陰性対照が無いのに、README の対応表が「対照あり」と書く。`registry.py:28` の desc も「NX の対照＋その答え」だが実装は答えのみ
- [x] **T350【済み】** 〔P2〕 `levels_aarch64/lv02_aslr.py:10-48` — PIE の対照であって ASLR の対照ではない（固定 0x400e → [tasks/T350.md](./tasks/T350.md)
- [ ] **T351**〔P2〕 `levels_aarch64/expect.py:88-94` / `levels_armhf/lv04_default_defenses.py:38-49` / `levels_x64/lv04_default_prot.py:36-71` — 文言は「Canary/PIE/NX/RELRO で届かない」だが観測は canary abort のみ。canary を外した1フラグ差ビルドで「次に何が止めるか」を見せるか、主張を限定する
- [x] **T352【済み】** 〔P2〕 `levels_aarch64/lv22_fortify.py:52-66` / `levels_x64/lv22_fortify.py:53-67` / `levels_armhf/lv22_fortify.py:47-58` → [tasks/T352.md](./tasks/T352.md)
- [ ] **T353**〔P2〕 `levels_aarch64/expect.py:33-48,50-59` / `levels_armhf/lv08_safe.py:16-32` / `lv09_global.py:18-33` — Lv8/Lv9 に対照ビルドが無い（x64 は canary 付き `hello` に同じ 300B を流して abort を見ている）。aarch64 Lv9 は `rc == 0` だけで「溢れた」ことすら判定していない
- [x] **T354【済み】** 〔P2〕 `levels_x64/lv15_got_overwrite.py:112-118` → [tasks/T354.md](./tasks/T354.md)
- [x] **T355【済み】** 〔P2〕 `levels_armhf/lv04_default_defenses.py:38-49` → [tasks/T355.md](./tasks/T355.md)
- [x] **T356【済み】** 〔P2〕 `levels_x64/lv04_default_prot.py:84` → [tasks/T356.md](./tasks/T356.md)
- [x] **T357【済み】** 〔P2〕 `levels_aarch64/lv17_mprotect.py:28-68` / `levels_x64/lv17_mprotect.py` → [tasks/T357.md](./tasks/T357.md)
- [x] **T358【済み】** 〔P2〕 `README.md:1325` → [tasks/T358.md](./tasks/T358.md)
- [ ] **T359**〔P2〕 `levels_armhf/lv21_dlresolve_blocked.py:67-70` — SKIP の根拠が `MIN_GAP = 0x1fcd4`（130KB）だけでは足りない（2^31 より十分小さい）。`built is None` と SIGSEGV のどちらを根拠にするか書き分け、機序を再導出

### CVE 対応

- [x] **T360【済み】** 〔P2〕 README 全体 → [tasks/T360.md](./tasks/T360.md)
- [x] **T361【済み】** 〔P2〕 `TASKS.md` の T315 → [tasks/T361.md](./tasks/T361.md)
- [x] **T362【済み】** 〔P2〕 `README.md:871-891,1415-1440,2071-2083` → [tasks/T362.md](./tasks/T362.md)
- [x] **T363【済み】** 〔P2〕 `README.md:1265-1310,2036-2069` → [tasks/T363.md](./tasks/T363.md)
- [x] **T364【済み】** 〔P2〕 `README.md:2079` → [tasks/T364.md](./tasks/T364.md)
- 記録: CVE-2015-7547（glibc `getaddrinfo`）はクラスの実例として引用可だが、**「実悪用あり」とは書けない**（glibc 告知が「この脆弱性を使った既知の攻撃は無い」と明記）

### 日本語

- [x] **T365【済み】** 〔P3〕 `README.md:456` → [tasks/T365.md](./tasks/T365.md)
- [x] **T366【済み】** 〔P3〕 `README.md:264` → [tasks/T366.md](./tasks/T366.md)
- [x] **T367【済み】** 〔P3〕 `README.md:31,84,227,1529` vs `:57,1399,2040` → [tasks/T367.md](./tasks/T367.md)
- [x] **T368【済み】** 〔P3〕 敬体／常体が章単位で反転（第0〜4章・第6章は敬体、**第5章と付録B/D は常体**。第5章は敬体2/常体19）。段落内混在が `:910 → [tasks/T368.md](./tasks/T368.md)
- [x] **T369【済み】** 〔P3〕 戻り先の呼称が3系統（`戻り先` 48 / `リターンアドレス` 24 / `戻りアドレス` 1）。定義は `:94-96` で「リターンア → [tasks/T369.md](./tasks/T369.md)
- [x] **T370【済み】** 〔P3〕 `canary`/`カナリア` の混在（見出し `:893,1249` も）。`levels_x64/lv06_read_leak.py:6 → [tasks/T370.md](./tasks/T370.md)
- [x] **T371【済み】** 〔P3〕 `levels_x64/lv04_default_prot.py:85` → [tasks/T371.md](./tasks/T371.md)
- [x] **T372【済み】** 〔P3〕 数字＋助数詞の空白が不統一（`8 バイト` 28 / `8バイト` 1、`1 回目` 6 / `1回目` 18、`2 段目` 14 / `2 → [tasks/T372.md](./tasks/T372.md)
- [x] **T373【済み】** 〔P3〕 `levels_x64/lv01_shellcode.py:27,66` → [tasks/T373.md](./tasks/T373.md)
- [x] **T374【済み】** 〔P3〕 段階番号の表記が3系統（`レベル N` 72 / `LvN` 519 / `L1:`〜`L6` 10） → [tasks/T374.md](./tasks/T374.md)
- [x] **T375【済み】** 〔P3〕 全角／半角括弧の混在（同一ファイル内で割れている例: `lv05_fmt_leak.py:121` vs `:36,47,50`、`lv02_aslr.py:44,49,85` vs `:61`、`Makefile:33,46,58` vs `:67,70,73`） → [tasks/T375.md](./tasks/T375.md)
- [x] **T376【済み】** 〔P3〕 `。）` が5箇所だけ（`:218,333,418,466,736`）。他253箇所は `）。` → [tasks/T376.md](./tasks/T376.md)
- [x] **T377【済み】** 〔P3〕 「載る」「爆発する」の比喩が不自然（`gadgets_armhf.S:51`、`hello_aarch64_pivot.c:36`、`REA → [tasks/T377.md](./tasks/T377.md)
- [x] **T378【済み】** 〔P3〕 `エクスプロイト` が1回だけ（`levels_x64/lv01_shellcode.py:7`） → [tasks/T378.md](./tasks/T378.md)
- [x] **T379【済み】** 〔P3〕 `README.md:1312` → [tasks/T379.md](./tasks/T379.md)

### 検索性

- [x] **T346** 〔P2〕 `README.md:82` → [tasks/T346.md](./tasks/T346.md)
- [x] **T380【済み】** 〔P1〕 `tools/check_readme.py:119` → [tasks/T380.md](./tasks/T380.md)
- [x] **T381【済み】** 〔P2〕 `README.md:1011-1510` — 第5章 29 節に入口が1本も無い（`](#5` が 0）。`:1015` の散文「Lv11〜L → [tasks/T381.md](./tasks/T381.md)
- [x] **T382【済み】** 〔P2〕 `README.md:847,893,1265,1381` — 節番号と段階番号の衝突（5.19 = Lv14、Lv19 = 5.24）。第4章 → [tasks/T382.md](./tasks/T382.md)
- [ ] **T383**〔P2〕 `README.md:423-990,1458-1467` — アンカーが日本語見出し文言に完全依存（36 本中 30 本、最長 61 文字）。見出しを1字直すと最大3箇所の修正が要る（`49e77fa` で22節分が一斉に移動した実績）
- [x] **T384【済み】** 〔P2〕 `README.md:398` — 第4章見出し「Lv1〜Lv22」だが節は16（Lv1–6, 11–13, 15, 16, 18–22）。Lv → [tasks/T384.md](./tasks/T384.md)
- [x] **T385【済み】** 〔P2〕 `README.md:2036` — SROP の本文が「実行環境をまたぐ」付録Dの中。grep の初着地は `:60,68` の状態箇条書きで → [tasks/T385.md](./tasks/T385.md)
- [x] **T386【済み】** 〔P2〕 `README.md:1762-1822` — 付録C は 50 項目・小見出し0・「正体」14/50。症状から引く索引になっていない（SROP → [tasks/T386.md](./tasks/T386.md)
- [x] **T387【済み】** 〔P2〕 `README.md:36-54,403-412,1441-1467,1531-1560` → [tasks/T387.md](./tasks/T387.md)
- [x] **T388【済み】** 〔P2〕 `README.md:1575-1589` — 「入口は3つある」の表が9行（verify-native / verify-all / --qu → [tasks/T388.md](./tasks/T388.md)
- [x] **T389【済み】** 〔P2〕 `README.md:75-76` vs `:14,29` → [tasks/T389.md](./tasks/T389.md)
- [x] **T390【済み】** 〔P2〕 `README.md:25` vs `:360-364` → [tasks/T390.md](./tasks/T390.md)
- [x] **T391【済み】** 〔P2〕 `README.md:128-155` — 用語集が序盤3節だけで、RELRO/SROP/ret2dlresolve/pivot/FORTIFY → [tasks/T391.md](./tasks/T391.md)


## 48人レビュー — 第11波（テストの盲点 / 段階追加の手数 / 緩和策と成果物 / 時間劣化）

第1〜10波の T48〜T391 に続く分。**まだ着手していない**。

### リントは緑だが実際は壊れている

- [x] **T392【済み】** 〔P1〕 `tools/check_readme.py:34-41` → [tasks/T392.md](./tasks/T392.md)
- [x] **T393【済み】** 〔P1〕 `tools/check_readme.py` の `main()` に**メタテストが無い**（`gr… → [tasks/T393.md](./tasks/T393.md)
- [x] **T394【済み】** 〔P1〕 `tools/check_readme.py:161-164,176` → [tasks/T394.md](./tasks/T394.md)

### 結合テストの欠如

- [x] **T395【済み】** 〔P1〕 `.github/workflows/verify.yaml` を読むテストが 0 件（`grep -r… → [tasks/T395.md](./tasks/T395.md)
- [x] **T396【済み】** 〔P1〕 `Makefile:355-359` → [tasks/T396.md](./tasks/T396.md)
- [x] **T397【済み】** 〔P1〕 `make test` がビルド非依存 → [tasks/T397.md](./tasks/T397.md)

### テストの判定が緩い

- [x] **T398【済み】** 〔P2〕 `tests/test_readme_chapter5.py:26-37` → [tasks/T398.md](./tasks/T398.md)
- [x] **T399【済み】** 〔P2〕 `tests/test_readme_files.py:35-38` → [tasks/T399.md](./tasks/T399.md)
- [x] **T400【済み】** 〔P2〕 `tests/test_levels_x64_wiring.py:14-15` → [tasks/T400.md](./tasks/T400.md)
- [x] **T401【済み】** 〔P2〕 `entropy.py` / `entropy_aarch64.py` にテストが 0 件（README… → [tasks/T401.md](./tasks/T401.md)

### 段階を1つ追加する手数（引き継ぎ）

- [x] **T402【済み・実測を更新】** 段階追加の最小構成 → [tasks/T402.md](./tasks/T402.md)
- [ ] **T403**〔P2〕 `tests/test_lessons.py:48` の `assert len(gaps()) == 0` により、**単一アーキの段階追加が原理的にできない**（`{"aarch64":"Lv23","x64":None,"armhf":None}` を足すと `['x64','armhf']` で落ちる。実測）。「1段階足す」は3アーキ分（SKIP スタブ込み）かテスト修正の二択
- [x] **T404【済み】** `README.md:1709` → [tasks/T404.md](./tasks/T404.md)
- [x] **T405【済み】** 〔P2〕 5.27 対応表（`README.md:1441-1473`）を読むコードが 0 件（`grep -rn… → [tasks/T405.md](./tasks/T405.md)
- [x] **T406【済み】** 〔P2〕 `README.md:1469` の「レベル1〜6 → Lv1〜Lv6 …」の全対応段落が無検査 → [tasks/T406.md](./tasks/T406.md)
- [x] **T407【済み】** 〔P2〕 registry ↔ Makefile の突き合わせが未検査 → [tasks/T407.md](./tasks/T407.md)
- [x] **T408【済み】** 〔P2〕 `levels_aarch64/__init__.py:3`（「Lv1 … Lv21」）/ `explo… → [tasks/T408.md](./tasks/T408.md)
- [x] **T409【済み】** 〔P2〕 推奨: `tools/add_stage.py`（registry から module/verify/M… → [tasks/T409.md](./tasks/T409.md)

### 緩和策と成果物の突き合わせ（実測）

- 記録: registry の `expect` と実バイナリは **65段階 × 5キーで不一致 0**（checksec と readelf の両方、HEAD からの再ビルドでも 0）。Lv15 の3本は `printf@got` が RELRO 外（aarch64 `0x20030` vs 終端 `0x20000` など）で実際に書けることも確認。FORTIFY は Lv22 の3本だけ `__printf_chk` を import
- [x] **T410【済み】** 〔P1〕 `levels_armhf/registry.py:95` / `Makefile:159` vs `README.md:1547` → [tasks/T410.md](./tasks/T410.md)
- [x] **T411【済み】** 〔P2〕 静的リンク3本で FORTIFY の見え方がツール依存（readelf は libc.a の `__me… → [tasks/T411.md](./tasks/T411.md)

### 時間と共に劣化する

- [x] **T412【済み】** 〔P1〕 `verify.sh:111,124-134` ほか → [tasks/T412.md](./tasks/T412.md)
- [x] **T413【済み】** 〔P1〕 `.github/workflows/verify.yaml:16-17` → [tasks/T413.md](./tasks/T413.md)
- [ ] **T414**〔P2〕 `verify.sh:84,127,143` / `verify_x64.sh:72,101,162` / `verify_armhf.sh:64,113`（120s）、`:133`（180s） — 段階ごとの固定 wall-clock 上限。この箱の実測の写経で、**余裕度の定義が無い**（armhf Lv8 は実測2〜3秒に対し180秒＝60〜90倍）。ランナーの負荷が変わると偽 FAIL
- [ ] **T415**〔P2〕 `verify.yaml:91-97` / `:6,50-53` — `ubuntu-26.04` ラベルはツールチェーン版を固定しない。版は echo するだけで照合せず、期待値表は現行 gcc/glibc のスナップショット。**ドリフト検知ゲートが無い**（`dependabot.yml` も無い）
- [x] **T416【済み】** 〔P2〕 `verify.sh:82,93` / `verify.yaml:156,165` → [tasks/T416.md](./tasks/T416.md)
- [x] **T417【済み】** 〔P2〕 `README.md:1603-1604,1612` — 「281秒/99秒/304→23秒」「2026-10-22〜10-29 の8日連続 s → [tasks/T417.md](./tasks/T417.md)


## 48人レビュー — 第12波（教材の正確さ / コードレビュー / 用語 / CI とローカルの差）

48人の最終波。T48〜T417 に続く。**→ 済み** はこの波で同時に直したもの。

### 教材の技術的正確さ

- [x] **T418【済み】** 〔P1〕 `README.md:148-152,666-667,723` → [tasks/T418.md](./tasks/T418.md)
- [x] **T419【済み】** 〔P1〕 `README.md:1490` → [tasks/T419.md](./tasks/T419.md)
- [x] **T420【済み】** 〔P1〕 `README.md:957,1524` → [tasks/T420.md](./tasks/T420.md)
- [x] **T421【済み】** 〔P1〕 `README.md:1200,995` → [tasks/T421.md](./tasks/T421.md)
- [x] **T422【済み】** 〔P1〕 `README.md:134-136,1169` → [tasks/T422.md](./tasks/T422.md)
- [x] **T423【済み】** 〔P1〕 `README.md:954-956,1525` → [tasks/T423.md](./tasks/T423.md)
- [x] **T424【済み】** 〔P1〕 `README.md:337` → [tasks/T424.md](./tasks/T424.md)
- [x] **T425【済み】** 〔P2〕 `README.md:30,417` → [tasks/T425.md](./tasks/T425.md)
- [x] **T426【済み】** 〔P2〕 `README.md:1347,1360` → [tasks/T426.md](./tasks/T426.md)
- [x] **T427【済み】** 〔P2〕 `README.md:768` vs `:1321` → [tasks/T427.md](./tasks/T427.md)
- [x] **T428【済み】** 〔P2〕 `README.md:1956` → [tasks/T428.md](./tasks/T428.md)

### コードレビュー（他人のコードとして）

- [x] **T429【済み】** `levels_armhf/common.py:69,90,118` / `lv21_dlresolve_blocked.py:24` → [tasks/T429.md](./tasks/T429.md)
- [x] **T430【済み】** 〔P2〕 `levels_armhf/lv14_srop_blocked.py:29-30` → [tasks/T430.md](./tasks/T430.md)
- [x] **T431【済み】** 〔P1〕 `levels_x64/lv04,05,06,07,02` → [tasks/T431.md](./tasks/T431.md)
- [x] **T432【済み】** 〔P1〕 `levels_aarch64/common.py:13` / `levels_x64/common.py:29` → [tasks/T432.md](./tasks/T432.md)
- [x] **T433【済み】** 〔P1〕 `levels_x64/common.py:69-70,80` → [tasks/T433.md](./tasks/T433.md)
- [x] **T434【済み】** 〔P1〕 `levels_aarch64/lv13_fork_canary.py:29-41` / `levels_armhf/lv13_fork_canary.py:41-58` → [tasks/T434.md](./tasks/T434.md)
- [x] **T435【済み】** 〔P1〕 `levels_x64/lv18_pie_partial.py:69-77` → [tasks/T435.md](./tasks/T435.md)
- [x] **T436【済み】** 〔P2〕 `levels_aarch64/expect.py:42` → [tasks/T436.md](./tasks/T436.md)
- [x] **T437【済み】** 〔P2〕 `levels_x64/lv04_default_prot.py:50-62` / `lv06_read_leak.py:57-111` / `lv07_ret2win.py:42-58` → [tasks/T437.md](./tasks/T437.md)

### 用語・概念の対応

- [x] **T438【済み】** `levels_x64/registry.py:131` / `exploit_x64.py:7` → [tasks/T438.md](./tasks/T438.md)
- [x] **T439【済み】** 〔P2〕 `lessons.py:5-6` / `README.md:1535` → [tasks/T439.md](./tasks/T439.md)
- [x] **T440【済み】** `verify_armhf.sh:99-102` → [tasks/T440.md](./tasks/T440.md)
- [x] **T441【済み】** 〔P2〕 `exploit_aarch64.py:3,40-43` → [tasks/T441.md](./tasks/T441.md)
- [x] **T442【済み】** 〔P2〕 `skip` キーが3アーキで3つの意味を持つ: x64 Lv1（実行して成功時だけ SKIP 表示・失敗時は FAIL）／armhf Lv → [tasks/T442.md](./tasks/T442.md)
- [x] **T443【済み】** 〔P2〕 「デフォルト防御フル」の構成が3通り（`:41-43` は RELRO なし／`:713` は Full RELRO で ASLR あり／` → [tasks/T443.md](./tasks/T443.md)
- [x] **T444【済み】** 〔P2〕 「GOT」が `.got` / `.got.plt` / pwntools の `elf.got` を混同。実測（Partial RELRO → [tasks/T444.md](./tasks/T444.md)
- [x] **T445【済み】** `Makefile:46-49` vs `README.md:1312` → [tasks/T445.md](./tasks/T445.md)
- [x] **T446【済み】** 〔P2〕 `lessons.py:27` / `README.md:1549` — 講義名「ROP チェーンで syscall を組む」が x64/arm → [tasks/T446.md](./tasks/T446.md)
- [x] **T447【済み】** 〔P2〕 `levels_x64/registry.py:4` → [tasks/T447.md](./tasks/T447.md)
- [x] **T448【済み】** 〔P2〕 `levels_aarch64/registry.py:7` → [tasks/T448.md](./tasks/T448.md)
- [x] **T449【済み】** 〔P2〕 `README.md:1750` → [tasks/T449.md](./tasks/T449.md)
- [x] **T450【済み】** 〔P2〕 `expect` が2概念（registry の「緩和策の期待値」と、`levels_aarch64/expect.py` の「段階ランナー → [tasks/T450.md](./tasks/T450.md)

### CI とローカルの差

- [x] **T452【済み】** `Makefile:360` → [tasks/T452.md](./tasks/T452.md)
- [x] **T453【済み】** 〔P2〕 `tools/verify_all.sh:28-54` — CI はこのスクリプトを**一度も呼ばない**（`grep -n verify_al → [tasks/T453.md](./tasks/T453.md)
- [x] **T454【済み】** 〔P2〕 `Makefile:411-429` — `make tools`（`sigframe_dump.c` / `_x64.c` / `_armhf → [tasks/T454.md](./tasks/T454.md)
- [x] **T455【済み】** 〔P2〕 `Makefile:354-362` → [tasks/T455.md](./tasks/T455.md)
- [x] **T456【済み】** 〔P2〕 `Makefile:342-351` → [tasks/T456.md](./tasks/T456.md)
- [x] **T457【済み】** 〔P2〕 `verify_armhf.sh:19-31` → [tasks/T457.md](./tasks/T457.md)
- [x] **T458【済み】** 〔P2〕 `levels_x64/lv18_pie_partial.py:1-20` → [tasks/T458.md](./tasks/T458.md)

## Lv23（範囲検査の無い添字）を実際に足した記録（2026-11-17）

はかせの指示で「段階を1つ足す」を実地でやった。**実測 24ファイル / +584 行**（新規5・変更19）。

- **題材**: `hello_idx.c`（3アーキ共通。マーカーだけ `-DMARKER` で差し替え）。`char grid[64]` に
  `grid[i] = (char)v` で書き込む。i は long で検査が無い（CWE-129）
- **講義の芯**: canary・NX・PIE・ASLR を**全部有効のまま**攻略する。i は相対オフセットなので
  PIE のベースで打ち消し合い、リーク不要。`-z lazy`（部分 RELRO）の未解決 GOT を書き換える。
  **止まるのは RELRO=full のときだけ** —— 「緩和策を積めば安全」ではない、が結論
- **アーキごとのベースの違い（実測）**:
  - aarch64（ネイティブ、64KB ページ）: PIE ベースの下位 16 ビットが常に 0。リンク時の下位
    バイトをそのまま書けて **2 バイト**で届く（5/5 同値）。書いたのは `0xe8,0x09`（上位6バイトはベースのまま）
  - x86_64（qemu）: ページが 4KB でベースのビット 12-15 が乱数。リンク時の下位バイトで書くと
    **`0x5555555511e9` に飛んで SIGSEGV**（実測）。`/proc/<pid>/maps` でベースを読み、
    未解決 GOT を `/proc/<pid>/mem` で見てから違うバイト（実測 2 バイト、`0xe9,0x71`）を書く
  - armhf（qemu-arm）: ゲストの ASLR を実装しないので配置固定。実測 GOT `0x400508` /
    win `0x400690`（`0x400000` は qemu がゲストを写した先頭。**ゲストのアドレスはこの低位アドレスと一致する**。
    GOT に `0x690` を入れると SIGSEGV、`0x400690` で通る）
- **途中で踏んだこと**: `/proc/<pid>/mem` の読み取りがローダの書き込みと競合し、armhf で
  `0x508` と `0x400508` が交互に出た。→ **2回続けて同じ値になるまで待つ `read_guest()`** を
  3つの qemu ヘルパに置いた（`guest_base()` とあわせて `tests/test_qemu_api_parity.py` の
  `COMMON` に追加）。`elf.plt[...] + 6` を GOT の初期値とみなす仮定も外した（aarch64 は `0x7f0`、
  armhf は `0x508` で、どちらも +6 ではなかった）
- **触った 24 ファイル**: `hello_idx.c`（新）/ `Makefile` / `.gitignore` /
  `levels_{aarch64,x64,armhf}/lv23_int_index.py`（新）/ `levels_{aarch64,x64,armhf}/registry.py` /
  `lessons.py` / `aarch64qemu.py` / `x64qemu.py` / `armhfqemu.py` /
  `levels_{aarch64,x64,armhf}/common.py` / `tests/test_levels_wiring.py` /
  `tests/test_armhf_table.py` / `tests/test_levels_armhf_wiring.py` /
  `tests/test_qemu_api_parity.py` / `verify.sh` / `verify_x64.sh` / `verify_armhf.sh` / `README.md`
- **取りこぼしを捕まえたテスト（実測）**: 新規ファイルを `git add` しないと
  `test_verify_metatests.py` が `No rule to make target 'hello_idx.c'` で落ちる（8件）。
  README を直さないと `test_armhf_table` / `test_lessons` / `test_readme_arch_matrix` /
  `test_readme_chapter5` / `test_readme_counts` の6件が落ち、`check_readme.py` が
  「段階数の食い違い 10 件」を出す
- **結果**: aarch64 `./verify.sh --quick` = ALL PASS (skip=0, 23段階)、
  x64 `./verify_x64.sh` = PASS=22 FAIL=0 SKIP=1、armhf `./verify_armhf.sh --quick` = PASS=20 FAIL=0 SKIP=3、
  `make test` 304 passed、`make lint` 緑
- [x] **T459【済み】** 〔P1〕 `x64qemu.py` / `aarch64qemu.py` / `armhfqemu.py` の `read_guest()` → [tasks/T459.md](./tasks/T459.md)
- [x] **T460【済み】** 〔P1〕 `tests/test_verify_metatests.py` の `_run()` → [tasks/T460.md](./tasks/T460.md)
