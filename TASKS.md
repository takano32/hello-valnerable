# タスク台帳（hello-exploit）

開いているタスクだけここに載せる。片付いたら「済み」に移し、結果を1行で残す（番号は使い回さない）。
review で見つかった穴（2026-10-31 の2周目）を T1〜 として起票したもの。

| 番号 | 件名 | 状態 | 依存 |
|---|---|---|---|
| [x] T1 | aarch64 のマーカーを段階ごとに固有にする | **済み** | — |
| [x] T2 | verify スクリプトのメタテスト（わざと壊して FAIL することを固定） | **済み** | — |
| [x] T3 | aarch64 章の不足節（Lv4 / Lv7 / Lv9）を書く | **済み** | — |
| [x] T4 | モジュールの成否判定を `MARKER` 定数に統一 | **済み** | T1 |
| [x] T5 | qemu 依存の注意を付録D.5 に集約し、各節から参照 | **済み** | — |
| [x] T6 | 夜間 cron（`--repeat 2` 経路）の初回観測 | **済み** | — |
| [x] T7 | x64 / armhf の判定文字列も台帳から引く（verify 側の直書きも含む） | **済み** | T4 |
| [x] T8 | 送信文字列の echo と「None は成功」で隠れていた偽陽性を潰す | **済み** | T7 |
| [x] T9 | 残り11モジュールの 「None は成功」を bool に揃える（Lv4 の無条件 marker も） | **済み** | T8 |
| [x] T10 | 攻撃側が送る文字列にマーカーを裸で入れている経路（x64 Lv2）を潰す | **済み** | T7 |
| [x] T11 | x64 の pty 設定の二重管理を解消し、死んだ `main()` を消す | **済み** | T8 |
| [x] T12 | 検証で溜まった core（782 本 7.3GB）の掃除と、再発防止 | **済み** | — |
| [x] T13 | 夜間 CI の aarch64 が `--quick` のまま回っている（`QUICK=0` が効かない） | **済み** | — |
| [x] T14 | `make warncheck` がビルド失敗を「警告0件」と誤認する | **済み** | — |
| [x] T15 | `verify.sh` の clean build が 17 本中 13 本しか消していない | **済み** | — |
| [x] T16 | aarch64 / armhf の10回集計が終了コードだけで marker を見ていない | **済み** | — |
| [x] T17 | marker が取れないと判定が「終了コードだけ」に退化する（x64 は空 grep で全一致） | **済み** | — |
| [x] T18 | x64 Lv1 の失敗が SKIP に降格される（ネイティブでも） | **済み** | — |
| [x] T19 | 段階側の細かい判定穴（aarch64 Lv22 の None 成功、armhf Lv22 の rc 未確認、対照段階の `st == -11` だけ） | **済み** | — |
| [x] T20 | 付録D.3 の armhf 対応表が振り直し前の番号のまま | **済み** | — |
| [x] T21 | 第4章の「レベル N」と CLI の `LvN` の対応が章内に無い | **済み** | — |
| [x] T22 | `hello_armhf_fmt_full` の対照が誰にも実行されていない | **済み** | — |
| [x] T23 | 付録・本文の小粒の文書ズレ（D.2 の `Lv1b`、付録A の SIGSEGV、付録B の `--leak` 等） | **済み** | — |
| [x] T24 | Makefile の `fmt_fortify` 二重レシピと、`make clean` が `.verify-all` / `*.core` を消さない | **済み** | — |
| [x] T25 | aarch64 の台帳に `ORDER` と `skip` が無く、`exploit_aarch64.py` の skip 処理が死んでいる | **済み** | — |
| [x] T26 | verify スクリプトの段階リストと台帳を突き合わせるテストが無い（1段階消しても緑） | **済み** | — |
| [x] T27 | CI の観測性（ログの置き場所・所要時間・pwntools の版・timeout / concurrency） | **済み** | — |
| [ ] T28 | ruff 由来の掃除（F401 14 件・F841 5 件・RUF100 78 件） | **一部実施** | — |

## [x] T1 aarch64 のマーカーを段階ごとに固有にする（済み）

`PWNED_AARCH64` を Lv1/Lv2/Lv3/Lv5/Lv6/Lv12、`PWNED_ROP_AARCH64` を Lv11/Lv14/Lv16、
`uid=` を Lv10/Lv15 が共有している。`verify.sh` は台帳の `marker` が出力に出たかで PASS/FAIL を
決めるので、共有マーカーは「別段階の出力でも通る」余地になる。

- やったこと: `gadgets_aarch64.S` に `stage_cmd` / `stage_exec` マクロを足し、段階ごとに
  `cmd_lvN` / `argv_lvN` / `gadget_exec_cmd_lvN` を生成（マーカーは `PWNED_AARCH64_LVn`、
  ROP 系は `PWNED_ROP_AARCH64_LVn`、Lv10 は `PWNED_LIBC_AARCH64_LV10`）。モジュールは
  自分の段階のシンボルとマーカーを使う。`tests/test_markers_unique.py` で3アーキの一意性を固定
- 結果: aarch64 の重複 0（`PWNED_AARCH64`×6 / `PWNED_ROP_AARCH64`×3 / `uid=`×2 を解消）、
  `./verify.sh` は ALL PASS（skip=0）

## [x] T2 verify スクリプトのメタテスト（済み）

2026-10-31 のレビューで偽陽性を4件見つけた（`lv02` の常時 True／aarch64 の rc 判定／ret2plt の echo 衝突／
armhf Lv15）が、どれも手作業で「壊して PASS するか」を試して見つけた。自動化する。

- やること: わざと失敗する段階（存在しない marker を返す等）を一時ディレクトリに作り、
  `verify_*.sh` が FAIL を返すことを pytest で固定する
- 受け入れ: 新しいテストが通り、壊した状態では落ちることを1回実演して記録
- やったこと: `tests/test_verify_metatests.py`（9 件）。`git ls-files` のコピーを一時ディレクトリに作り、
  `exploit_*.py` をスタブに差し替えて `verify_*.sh` を回す（ビルドと段階の経路は本番と同じ）。
  各アーキで「段階が rc≠0」「rc=0 だがマーカー/RESULT 行が無い」→ FAIL、全段階成功 → PASS を固定
- 結果: `make test` 115 passed（メタテスト単体 15 秒）。壊して確かめた2件は
  `verify.sh` の `exit "$fail"` を外す → `test_aarch64_verify_fails_when_stage_exits_nonzero` が失敗、
  `grep -qF -- "$marker"` を `true` に置換 → `test_aarch64_verify_fails_when_marker_is_missing` が失敗。
  どちらも復元後に緑
- CI で踏んだ: x86_64 ランナーでは Makefile の既定 `AARCH64_CC ?= cc` のままなので、aarch64 の asm を
  ホストの cc が組もうとして `no such instruction: 'ldp x30,xzr,[sp],'` で build FAIL。workflow の job env
  と同じ `AARCH64_CC=aarch64-linux-gnu-gcc` をメタテスト側でも渡すよう修正（`_env()`）

## [x] T3 aarch64 章の不足節（Lv4 / Lv7 / Lv9）（済み）

第5章は 5.1〜5.26 で 19 段階ぶんしか解説が無い。`Lv4`（既定防御で勝てない）、`Lv7`（ret2win）、
`Lv9`（グローバル変数）に対応する節が無い（Lv7/Lv9 は第4章の番外編に同じ題材の説明はある）。

- 受け入れ: 3 節を追加し、`make lint` の見出し解決が通る。対応表（5.24）とも矛盾しない
- やったこと: 5.6（Lv4）/ 5.10（Lv7）/ 5.15（Lv9）を段階順に差し込み、以降を 5.7〜5.29 に振り直した
  （対応表は 5.27）。冒頭の「どの節がどの段階か」と 5.27 の表も新しい番号に更新。
  本文の数字は実測に合わせた（global は 300〜2048 バイトが exit 0、4096 バイト以上で SIGSEGV。
  x64 版は 5000 まで exit 0 / 20000 で `malloc(): corrupted top size`）
- 再発防止: `tests/test_readme_chapter5.py`（節番号が連番か、Lv2〜Lv22 が見出しに出るか。Lv1 だけは
  5.1〜5.4 がまとめて受け持つので例外）
- 結果: `make lint` は内部リンク 90 見出しすべて解決、`make test` 117 passed

## [x] T4 モジュールの成否判定を `MARKER` 定数に統一（済み）

現状は各モジュールが成功判定の文字列を直書きしていて、台帳の `marker` と二重管理になっている
（片方だけ直すと静かにずれる）。

- やること: 各モジュールが台帳の `marker` を参照して判定する形に寄せる（無理な段階は「なぜ違うか」をコメント）
- 依存: T1（マーカーが一意になってから）
- aarch64 でやったこと: モジュールは `from . import marker as stage_marker` で台帳を引き、判定・出力とも
  その文字列を使う（expect.py / lv02,05,06,11,12,13,14,16,17,18,19,20,21,22）。Lv10 と Lv15 は
  `uid=` のまま（payload の echo で marker が現れ得るため。理由をコメント）。Lv17 の
  `PWNED_MPROTECT_AARCH64` はシェルコードの `.ascii` なので直書き（判定は台帳側）。lv10 にあった
  未使用の `cmd` も削除した
- 再発防止: `tests/test_marker_source.py`（モジュールが台帳の marker を直書きしていないか）
- 結果: `make test` 118 passed、`./verify.sh --quick` ALL PASS（skip=0）
- 完了: T7 で x64 / armhf も台帳参照へ統一した（x64 の verify 側も `marker_of()` を経由）。

## [x] T5 qemu 依存の注意を付録D.5 に集約（済み）

「qemu では〜」という注記が本文のあちこちに散っている（execstack が効かない、ASLR が固定、
スタックのアドレスが maps に出ない、rt_sigreturn が実装されていない…）。付録D.5 を正にして、
各節からは1行で参照する。

- やったこと: D.5 の冒頭に「この節が『qemu では〜』の正」と明記し、**armhf（`qemu-arm`）の制約**を
  追加（ネイティブ実行不可 / ゲストの ASLR が効かない / スタックが maps に出ない / `rt_sigreturn` 未実装 /
  ランナーの `checksec` が ARM32 を読めない版がある）と、**aarch64 を qemu で**の節（Lv14 だけ 3/3 失敗）を
  追加。本文にあった測定値（ゲスト PIE が `0x555555556000` に固定、Lv15・Lv18 への影響）は D.5 に寄せ、
  該当2節（x64 Lv5・Lv13）と 5.28 の測定節、D.3 の冒頭は1行の参照に置き換えた
- 結果: `make lint` は内部リンク 90 見出しすべて解決、段階数も一致

## [x] T6 夜間 cron（`--repeat 2` 経路）の初回観測（済み）

`workflow_dispatch` の `full=true` では検証済み（run 41129592638）。schedule（18:00 UTC）では
まだ回っていないので、初回の結果を確認して所要時間と SKIP の数を記録する。

- 初回: run 41242671401（`schedule`）。**作成 21:14:43 UTC / 完了 21:20:03 UTC ＝ 5分20秒**。
  cron は 18:00 UTC なので**約3時間15分遅れて開始**（GitHub 側のスケジュール遅延。ワークフローの不具合ではない）
- aarch64 ジョブ（21:14:49 → 21:19:11 / 4分22秒）: ネイティブ `ALL PASS (skip=0)` 23 秒、
  x64 を qemu（`--repeat 2`）`PASS=20 FAIL=0 SKIP=1` 2分43秒、armhf（`--repeat 2`）`PASS=19 FAIL=0 SKIP=3` 44 秒
- x86_64 ジョブ（21:14:47 → 21:20:00 / 5分13秒）: ネイティブ `PASS=21 FAIL=0 SKIP=0`、
  armhf（`--repeat 2`）`PASS=19 FAIL=0 SKIP=3` 50 秒、反対アーキ（aarch64 を qemu）`ALL PASS (skip=1)` 3分25秒
- 見立て: `--repeat 2` を足しても 1 発勝負の段階（Lv21/Lv6）の取りこぼしは出ていない（FAIL=0）

## [x] T7 x64 / armhf の判定文字列も台帳から引く（済み）

x64 は「台帳」「verify_x64.sh の `run` 行」「モジュールの print」の三重管理、armhf は
「台帳」「モジュールの `MARKER`」の二重管理だった。

- やったこと（x64）: `verify_x64.sh` に `marker_of()` を置き、`run` / `run10` / Lv1 の特別扱いも
  台帳から引く（マーカー引数を廃止）。モジュールは `stage_marker(n)` で台帳を引く形に。台帳の
  Lv3 は `PWNED` という緩い文字列だったので `PWNED_NX_AND_ASLR` に締めた
- やったこと（armhf）: 台帳の marker が**旧番号のまま 8 段階でずれていた**（Lv10 が
  `PWNED_ARMHF_LV19`、Lv12 が `PWNED_ARMHF_LV8` など）ので段階番号に直した。モジュールは
  `MARKER = stage_marker(n).encode()`。`verify_armhf.sh` は `RESULT:` 行に加えて台帳の marker も
  要求する（`SKIP_` で始まる marker は出力されないので除外）。Lv4 は「勝てないことが成功」なので
  marker を `NO_PWN_ARMHF_LV4`（成功時に出す）に変え、勝ったかどうかは C 側の `win()` の文字列で見る
- 再発防止: `tests/test_marker_source.py` を3アーキに拡張（docstring と asm の `.ascii` は除外）
- **締めたことで本物のバグが出た（x64 Lv3）**: Lv3 は `lv02_aslr.py` を Lv2 と共有していて、
  `run()` が `main()` を `parse_args([])` で呼んでいたため `--nx` が常に False ＝ **Lv2 の経路を
  走っていた**。旧 marker の `PWNED` は `PWNED_WITH_ASLR_ON` にも一致するので、ずっと偽陽性で
  PASS していた。`lv03_nx.py` に切り出し、その過程で `pop_shell_nx()` の2つの実バグも直した
  （バイナリを `./hello_vuln_nx` と直書き → `argv()` 経由で qemu 起動、`elf.libc` → `LIBC_PATH`）
- 結果: x64 `PASS=20 FAIL=0 SKIP=1`、armhf `PASS=19 FAIL=0 SKIP=3`、aarch64 ALL PASS (skip=0)、
  `make test` 118 passed、`make lint`・`make warncheck` 緑

## [x] T8 送信文字列の echo と「None は成功」で隠れていた偽陽性を潰す（済み）

`verify` が台帳 marker を見るようになった（T7）あと、x64 の Lv5 / Lv6 が FAIL した。調べると
**一度もシェルを取れていなかった**。

- 原因1: `pty.openpty()` の子側を `set_tty()` で raw にしていたため、`\x04`（VEOF）が EOF にならず
  「1 バイトのデータ」として `read()` に渡り、題材のループが終わらない＝`main` が return しない。
  ROP チェーンが発火していなかった
- 原因2: 判定が「送った `id; hostname; echo MARKER` を題材が echo した文字列」でも満たされた
  （題材は入力をそのまま printf する）
- 原因3: Lv7 は `main()` が `None` を返し、`run()` の「None は成功」で畳まれていた（Lv5 も同じ形）
- やったこと: (1) 送るコマンドを `${IFS}` 区切りにし、判定は展開後の `MARKER OK` に（Lv3/5/6/7）、
  (2) `set_tty_canonical()` を `levels_x64/common.py` に追加し、`^D` を EOF に使う段階で使う、
  (3) Lv5 / Lv6 / Lv7 の `main()` を bool にし `run()` は `bool(main())`、(4) Lv5 の `log.error`（例外）を
  `log.failure` に
- 実測（直す前 / 直した後）: 旧コマンドを `qemu-x86_64 -L … ./x64/hello_vuln_nx` に流すと echo に
  `PWNED_NX_AND_ASLR` が出る（偽陽性の再現）。`${IFS}` 版だと echo は
  `…${IFS}PWNED_NX_AND_ASLR${IFS}OK` のままで、`PWNED_NX_AND_ASLR OK` の出現は 0 回。
  直した後は Lv3/5/6/7 が実シェルを取り、`PWNED_… OK` と `uid=` を出す
- 結果: x64 `PASS=20 FAIL=0 SKIP=1`、armhf `PASS=19 FAIL=0 SKIP=3`、aarch64 ALL PASS (skip=0)、
  `make test` 118 passed、`make lint`・`make warncheck`（3アーキ警告0）緑。README 付録C にも記録

## [x] T9 「None は成功」の後始末（済み）

T8 で Lv5/Lv6/Lv7 を直したあと、同じ形が残っていないかを全モジュールで数えた。

- `main()` に `return` が無いのは x64 の **Lv1 と Lv4 だけ**だった（他は 0/1 を返している）
- **Lv1**: シェルが取れたかを判定していなかった（`run()` の「None は成功」で常に True）。シェルの出力に
  台帳の marker（`uid=`）が出たかを返すようにした
- **Lv4**: 結論の文を**無条件に print** していたので、題材の防御が外れていても PASS していた
  （verify は marker の文字列を見るだけなので、無条件の print は判定にならない）。canary で
  abort したか（signal 6）と leak が 0 バイトかを確かめて bool を返し、成功時だけ marker を print する
- 残り9モジュール: `run()` の「None は成功」を「None は失敗（`log.failure` 付き）」に変えた。
  main が 0/1 を返す段階は挙動が変わらないが、将来 print だけの段階が静かに PASS することがなくなる
- 結果: x64 `PASS=20 FAIL=0 SKIP=1`、`make test` 118 passed、`make lint`・`make warncheck` 緑

## [x] T10 攻撃側が送る文字列にマーカーを裸で入れている経路（済み）

T8 の監査は「台帳のマーカー文字列」を grep するやり方だったので、`stage_marker(n)` で組み立てる
送信文字列を見落としていた（実体が実行時に決まるので grep に出ない）。x64 Lv2 がその形で残っていた。

- 旧: `CMD = f"id;hostname;echo${{IFS}}{stage_marker(2)}"`、判定は `stage_marker(2) not in out`
- 題材は `scanf("%s")` の入力を `printf("%s")` で返す。printf は NUL で止まるので、戻り先アドレスに
  0x00 が含まれる実アドレスでは echo が途中で切れて**偶然**セーフだった。0x00 を含まない戻り先
  （PIE/ASLR 側のアドレスなど）だとシェルコード＝`CMD` の文字列まで echo され、シェルが動いていなくても
  判定が満たされる。実測: `A*264 + p64(0x4141414141414141) + CMD` を流すとマーカーが出力に現れる
  （実アドレス 0x4011ab 相当では出ない）
- 直した: `CMD` を `echo${IFS}<marker>${IFS}OK` にし、判定を `"<marker> OK"` に（他段階と同じ規約）。
  実測 `./exploit_x64.py --level Lv2` は `uid=` と `PWNED_WITH_ASLR_ON OK` を出して PASS
- 再発防止: `tests/test_sent_marker.py`（66 件）。送信系の呼び出し（`write` / `send*`）と `CMD*` 定数の
  ソース断片を AST で集め、マーカーに触れているものは `${IFS}` 区切り＋`OK` を要求する。
  旧 Lv2 の形に戻すと 1 件落ちることを実演（`42 行目の CMD: f"id;hostname;echo${{IFS}}{stage_marker(2)}"`）
- 結果: `make test` 184 passed、x64 `PASS=20 FAIL=0 SKIP=1`、armhf `PASS=19 FAIL=0 SKIP=3`、
  aarch64 `ALL PASS (skip=0)`、lint（90 見出し）・warncheck（3アーキ 0 件）緑

## [x] T11 x64 の pty 設定の二重管理を解消（済み）

T8 で `levels_x64/common.py` に `set_tty_canonical()` を足したが、`lv02_aslr.py` は
自前の `_set_canonical()` を持ったままだった（片方だけ直すと静かにずれる）。中身も
common 側より厳しく、編集用の特殊文字（VERASE など）を潰していた —— ペイロードに
0x7f や 0x15 が入ると端末側が解釈して read に届かない。

- やったこと: `set_tty_canonical()` を lv02 版に寄せ（`INLCR` / `ISTRIP` / `IGNCR` /
  `ECHOE` / `ECHOK` / `ECHONL` / `IEXTEN` を落とし、`VERASE`〜`VSUSP` を `\x00`、`VEOF` を `\x04`）、
  lv02 の `_set_canonical()` を削除して common の1本に統一。`lv02_aslr.py` の `main()` も削除
  （どこからも呼ばれておらず、`parse_args([])` で `--nx` が常に False になる罠の元＝T7 で
  Lv3 の偽陽性を生んだコード）
- 結果: x64 `PASS=20 FAIL=0 SKIP=1`（Lv2/Lv3/Lv5/Lv6/Lv7 とも実シェルで通過）、
  armhf `PASS=19 FAIL=0 SKIP=3`、aarch64 `ALL PASS (skip=0)`、`make test` 249 passed、lint 緑

## [x] T12 core だまりの掃除と再発防止（済み）

段階は「落ちること」が期待の場面が多く、qemu がクラッシュのたびに cwd へ core を書いていた。
`.gitignore` には `*.core` / `qemu_*.core` が入っていたので git からは見えず、気づかないまま積み上がった。

- 実測: `*.core` が **782 本 / 7.3GB**（1本 11MB。2026-10-30 22:13 〜 11-01 10:59 の分）。
  リポジトリ全体は 7,436MB → 掃除後 **27MB**
- 消したもの: `*.core` 782 本、`__pycache__` / `.pytest_cache` / `.verify-all`（どれも再生成できる）、
  `/tmp` に残っていた検証ログ（`x64_Lv*.log` など 103 本）。ビルド済みバイナリは残した（次の検証で要る）
- 再発防止: `verify.sh` / `verify_x64.sh` / `verify_armhf.sh` / `tools/verify_all.sh` の冒頭で
  `ulimit -c 0`（`verify.sh` は POSIX sh なので SC3045 を理由付きで無効化）、加えて
  `levels_*/common.py` の末尾で `resource.setrlimit(RLIMIT_CORE, (0, 0))`
  （`make lv` のような単発実行はスクリプトを通らないため）
- 実測: Lv4（canary abort が期待値）を単発で回して core 0 本、3アーキの verify 後も 0 本

## T13〜T28 2026-11-06 の4者レビューで出た候補

読み取り専門の4人（判定の穴 / 教材の完成度 / 検証基盤とCI / コード構造）に別々の観点で調べさせ、
重複を落として番号を振ったもの。**番号は T1〜T12 が使用済みなので T13 から**（使い回さない決まり）。
T13〜T15 は私も手元で実測して確認済み。T16 以降はレビュー側の報告で、着手時にまず再現を取る。

### [x] T13 夜間 CI の aarch64 が quick のまま（済み）

- やったこと: `Makefile` に `VERIFY_FLAGS` を置き、`$(if $(filter 1,$(QUICK)),--quick,$(if $(filter 0,$(QUICK)),--repeat 2))`
  に。`$(if $(QUICK),...)` は空か否かしか見ないので `QUICK=0` でも真になっていた
- 実測: `make -n verify` → `./verify.sh`、`QUICK=1` → `--quick`、`QUICK=0` → `--repeat 2`。
  夜間は workflow の job env が `QUICK=0` なので、aarch64 も x64/armhf と同じく2回ずつ回る
- 注意: `make -n verify-native` は再帰 make（`$(MAKE)`）の行を実行してしまい、検証が走って
  aarch64 のバイナリが消える。確認は `make -n verify` か Makefile の読み取りで行う


- 根拠: `Makefile:352/360/362/411` が `$(if $(QUICK),--quick)`。`$(if)` は「空か否か」しか見ないので
  `QUICK=0` でも `--quick` を渡す。workflow は夜間に `QUICK='0'` を入れる（`verify.yaml:40`）
- 実測: `make -n verify QUICK=0` → `./verify.sh --quick`。夜間の「確率系10回集計」が一度も走っていない
- あわせて: aarch64 には `--repeat 2` を渡す経路が無い（x64/armhf は `verify.yaml:86,91` で渡している）
- 受け入れ: `make -n verify QUICK=0` が `--quick` を出さない、夜間の aarch64 ログに10回集計の行が出る

### [x] T14 `make warncheck` がビルド失敗を「警告0件」と誤認（済み）

- やったこと: 各アーキのビルド出力と終了コードを先に見て、失敗なら `$arch: ビルド失敗` を出して
  `fail=1`。警告数はビルドが成功したときだけ数える。workflow の `AARCH64_CC` を job env に移した
- 実測: `make -B warncheck AARCH64_CC=false` → `aarch64: ビルド失敗` で Error 1（以前は「警告 0 件」で通過）。
  通常の `make warncheck` は 3アーキ 0 件・exit 0


- 根拠: `Makefile:329-334` は `$(MAKE) -B $arch 2>&1 | grep -c "warning:"` の数だけ見る。ビルドが落ちても 0 件
- さらに: `AARCH64_CC` は workflow の「反対アーキ」ステップにしか無い（`verify.yaml:102`）。x86_64 ランナーの
  `aarch64: 警告 0 件` は aarch64 を組めていない（レビュー側の実測ではこの行が 0.13 秒で完了）
- 受け入れ: ビルド失敗時に `warncheck` が非0で落ちる。`AARCH64_CC` を job env に移す

### [x] T15 `verify.sh` の clean build が 17 本中 13 本しか消さない（済み）

- やったこと: 名前の列挙をやめ、`hello_aarch64*` を glob で消す（`.c` は残す）。段階を足しても消し漏れない
- 実測: clean build 後に `hello_aarch64*` のバイナリが 17 本そろって再生成され、`QUICK=1 ./verify.sh` は
  ALL PASS (skip=0)


- 根拠: `verify.sh:45-48` の `rm -f` は 13 本、`Makefile:308-312` の `AARCH64_BINS` は 17 本。
  消し漏れは `_static` / `_dl` / `_piebrute` / `_fmt_fortify`
- 実測（レビュー側）: rm 後に make せず verify を回すと Lv18/20/21/22 が PASS する
- 受け入れ: 消すリストを `AARCH64_BINS` から生成し、両者の一致を pytest で固定

### [x] T16 10回集計が終了コードだけ（済み）

- 根拠: `verify.sh:102`、`verify_armhf.sh:96` は `>/dev/null 2>&1` で rc だけ。x64 の `run10` は marker も見る
  （`verify_x64.sh:131-132`）ので3アーキで規則が揃っていない
- やったこと: aarch64 と armhf の10回集計を、本判定と同じ「rc と台帳 marker」で数えるようにした（x64 の `run10` に揃えた）。`/dev/null` に捨てていた出力を一時ファイルに取り、`grep -qF -- "$marker"` を通す
- 受け入れ: 「rc=0 だが marker を出さない」退行は 10/10 にならない（同じ条件を本判定と共有している）

### [x] T17 marker が取れないと判定が退化する（済み）

- 根拠: `verify.sh:65,70` と `verify_armhf.sh:49-50,57-58` は marker が空だと marker 要求を丸ごと落とす。
  `verify_x64.sh:49,52` は `grep -q ""` が常に一致する
- やったこと: 3つの verify スクリプトで、台帳から marker を取れなければ FAIL（黙って rc 判定に退化させない）。`grep` は `-qF --` に統一し、`[ -z "$marker" ] ||` の抜け道を削除
- 実測: armhf は SKIP_ 接頭辞の段階があるため、空判定を SKIP_ 除外より前に置く必要があった（最初に逆順で書いて Lv14/Lv18/Lv21 が FAIL した）。修正後は `PASS=19 FAIL=0 SKIP=3`、x64 は `PASS=20 FAIL=0 SKIP=1`

### [x] T18 x64 Lv1 の失敗が SKIP に降格（済み）

- 根拠: `verify_x64.sh:81-87` は「PASS しなければ SKIP」。ネイティブの期待値は SKIP 0（CI 実績あり）
- やったこと: `uname -m` が x86_64/amd64 のときは FAIL（ログ付き）、それ以外は従来どおり SKIP。
- 実測: aarch64 ホスト（qemu 経路）では `SKIP Lv1` のままで `PASS=20 FAIL=0 SKIP=1`（従来と同じ）

### [x] T19 段階側の細かい判定穴（済み）

- aarch64 Lv22: `rc in (0, None)` でハングを成功扱い（`levels_aarch64/lv22_fortify.py:44`）
- armhf Lv22: abort のメッセージだけで rc を見ていない（`levels_armhf/lv22_fortify.py:49-55`）
- aarch64 Lv2/Lv3 の対照: `st == -11` だけで判定（`levels_aarch64/lv02_aslr.py:41`、`lv03_nx.py:50`）
- やったこと: (1) aarch64 Lv22 の `rc == 0`（None＝タイムアウトは失敗）、(2) aarch64 Lv2/Lv3 の対照は SIGSEGV だけでなく「marker が出ていない」ことも条件に、(3) armhf Lv22 の abort 判定に `rc == -6` を追加
- 実測: aarch64 ALL PASS (skip=0)、armhf `PASS=19 FAIL=0 SKIP=3`

### [x] T20 付録D.3 の armhf 対応表が古い（済み）

- 根拠: README.md:1880 は Lv12 を「部分 RELRO の GOT」とするが、実体は `g_flag`（`levels_armhf/registry.py:49`）。
  README.md:1883 の「Lv15 Full RELRO の陰性対照」という段階は現存しない。README.md:1926 は静的リンクを Lv11 と
  書くが実際は Lv20。実行例の `PASS=*** FAIL=0` も SKIP=3 が抜けている
- やったこと: 表を Lv1〜Lv22 の順に並べ直し、Lv12（`g_flag` の書き換え）と Lv15（部分 RELRO の GOT）を台帳どおりに修正、本文の「Lv12（部分 RELRO の GOT）」「Lv11（静的リンク）」の番号も直した。実行例も `PASS=19 FAIL=0 SKIP=3` に更新
- 再発防止: `tests/test_armhf_table.py`（23 件）。表の「題材」列を台帳の `binary` と突き合わせる

### [x] T21 第4章の「レベル N」と `LvN` の対応（済み）

- 根拠: README.md:382 の章題は「Lv1〜Lv15＋番外」だが `### レベル 16`（:933）まである。見出しと本文のコマンドが
  食い違う（:705「レベル 7」の節で :727 は `--level Lv15`）。断りは 5.27（:1426）にしかない
- やったこと: 章の頭に「レベル1〜16 ⇔ `Lv1`〜`Lv22`」の対応表を追加（`Lv10` は欠番で `Lv3` が兼ねる旨も明記）。見出しは変えていない —— 見出しを変えると目次のアンカーが全部ずれるため、対応表で解くほうが安全だと判断した

### [x] T22 `hello_armhf_fmt_full` の対照が未実行（済み）

- 根拠: `Makefile:145` でビルドされるが `levels_armhf/` からの参照は 0 件。README.md:1932 は「撃つ」と現在形
- 判断: Full RELRO 版は PIE なので、同じペイロードを撃つのにベースを漏らし直す必要がある。実行の対照を足すより、**静的性質**（`.got` が `PT_GNU_RELRO` の範囲に入る＝起動時に読み取り専用）で示すほうが確実
- やったこと: `tests/test_relro_control.py` を追加。部分 RELRO 版では `.got` が範囲外（書ける）、Full RELRO 版では範囲内（書けない）を readelf で突き合わせる。README の記述も「撃つ」から「静的性質で示す」に修正

### [x] T23 付録・本文の小粒の文書ズレ（済み）

- 付録D.2 の `--level Lv1b` は現行 CLI で通らない（実測: `未知の段階: Lv1b`）、パスも `././exploit_x64.py`
- 付録A の `hello_global 5000 # SIGSEGV` は実測 exit 0（20000 で `malloc(): corrupted top size`）
- 付録B の `--leak` / `--nx` は段階分割で消えたオプション。台帳の「x64 の `aslr`・`expect` は未使用」も誤り
- 5.29 の「Lv8（`%hn` で戻り先）」は aarch64 では Lv12
- 6章の `RESULT: Lv18 SKIP` は `Lv14` の誤り。`levels_armhf/registry.py:3` の「いまは Lv1 だけ」も古い

### [x] T24 Makefile の二重レシピと `make clean` の穴（済み）

- 根拠: `Makefile:158-159` は同一コマンドが2行（`hello_armhf_fmt_fortify` を2回コンパイル）。
  `clean`（`Makefile:250-254`）は `.verify-all/` と `*.core` を消さない（T12 の再発防止が片手落ち）

### [x] T25 aarch64 の台帳に `ORDER` と `skip` が無い（済み・一部見送り）

- やったこと: `exploit_aarch64.py` の `skip` 分岐を「表示だけして実行する」から「本当に飛ばす」に修正
- 見送り: 当時 `ORDER` は足していない。aarch64 は Lv1〜Lv22 の連番で、`sorted()` の結果が意図した順と一致することを `tests/test_levels_wiring.py:16` が固定している。順序を二重に持つほうが事故になる、という判断だった
- **その後 T46 で `ORDER` を追加した**（`levels_aarch64/registry.py`、`__init__.py` から再輸出）。3アーキの CLI を同じ形で引くため。この節の「見送り」は当時の記録として残す

### [x] T26 verify の段階リストと台帳の突き合わせ（済み）

- 根拠: `verify_x64.sh:89-120` は手書き、`verify_armhf.sh:43` は文字列、`verify.sh:55` は `seq 1 22`。
  段階を台帳に足して verify 側を忘れても緑のまま（`PASS` の期待値検査も無い）
- やったこと: `tests/test_verify_coverage.py`。`verify.sh` の `seq 1 N`、`verify_x64.sh` の `run "LvN"` と Lv1 の特別扱い、`verify_armhf.sh` の `LEVELS="..."` を読み取り、3アーキとも台帳のキー集合と完全一致することを固定（足りない段階・台帳に無い段階の両方を検出）

### [x] T27 CI の観測性（済み）

- `verify.sh` のログは `mktemp -d` なので artifact の `/tmp/*.log` に載らない。armhf はファイルを残さない
- `pwn.version[0]` は文字列の1文字目（CI ログは `pwntools 4`）。段階ごとの所要時間が無い
- job に `timeout-minutes`、workflow に `concurrency` が無い。push でも「反対アーキ」が10回集計で走る
  （`verify.yaml:103` が `QUICK: "0"` 固定。実測 203 秒／ジョブ 289 秒）

- やったこと: 3つの verify ともログを固定パス（`/tmp/hello-verify-{aarch64,armhf,x64}/`）に置き、
  artifact の `path` を通した。aarch64 は段階ごとの秒数を `timings.tsv` に残す。
  `pwn.version` を丸ごと出力。workflow に `timeout-minutes: 30` と `concurrency`（同じ ref は新しいほうを優先）を追加。
  「反対アーキ」の `QUICK: "0"` 固定をやめ、push は `--quick`・夜間は `--repeat 2` に
- 実測: 段階ごとの上位は Lv10 7 秒 / Lv15 6 秒 / Lv22 3 秒。`make test` 277 passed、
  aarch64 ALL PASS (skip=0)、armhf `PASS=19 FAIL=0 SKIP=3`、x64 `PASS=20 FAIL=0 SKIP=1`

### [ ] T28 ruff 由来の掃除（一部だけ実施）

- 実測（`ruff check --select F401,F841,RUF100`）: F401 14 件 / F841 5 件 / RUF100 84 件、計 103 件
- やったこと: `__import__("x64qemu")` の2箇所を `binary()` に置き換え（Lv15 は PASS を実測）
- **見送り**: F401 / RUF100 の一括修正。`from .common import *` で再輸出している名前（`argparse` など）を「未使用」と判定して消す恐れがある。やるなら先に `__all__` を入れて再輸出を明示し、そのうえで自動修正する

### [x] T29 x64 の ASLR 前提が spawn の既定で無効になっていた（済み）

- 根拠: `x64qemu.py:50` の `def spawn(name, no_aslr=True)`。既定は `setarch -R`／`aslr=False` で **ASLR を切る**
- 実測: 引数なしで `spawn()` していたのは Lv2 / Lv8 / Lv9 / Lv11 / Lv12 / Lv22 の6段階。台帳はどれも `aslr: True`
- Lv2 のコメントは「★ aslr=False を付けない = ASLR 有効のまま」と**逆**で、ASLR の段階が ASLR を切って走っていた
- やったこと: 6段階すべて `no_aslr=False` を明示。Lv2 のコメントも実態に合わせた
- 実測: `./exploit_x64.py --level` で Lv2 / Lv8 / Lv9 / Lv11 / Lv12 / Lv22 すべて `RESULT: ... PASS`

### [x] T30 armhf の SKIP 3本の docstring が旧番号（済み）

- 実測: `lv14_srop_blocked.py:1` が「Lv18」、`lv18_pie_partial_blocked.py:1` が「Lv19」、`lv21_dlresolve_blocked.py:1` が「Lv20」
- やったこと: それぞれ Lv14 / Lv18 / Lv21 に修正（ファイル名と台帳に合わせた）

### [x] T31 aarch64 の `gadget_set_x0` の説明が実装と違う（済み）

- 実測（`objdump -d hello_aarch64`）: `gadget_set_x0` は `ldp x0, x30, [sp], #16`。`[sp, #8]!` なのは `gadget_set_x0_aligned`
- `gadgets_aarch64.S` の冒頭コメントと README 5.12 が「`gadget_set_x0` は `[sp, #8]!` で8足して境界を合わせる」と書いていた
- Lv10 の実装（`lv10_ret2libc.py:55-57`）は「sp は buf+280 で16バイト境界に乗っているので素の `ldp` でよい」と正しく、ドキュメントだけが古い
- やったこと: 2箇所を実装どおりに修正。`gadget_set_x0_aligned` の存在と用途も明記

### [x] T32 aarch64 Lv20 の canary 説明（済み）

- 実測: 台帳 `levels_aarch64/registry.py:108` は `canary: yes`、docstring は「canary は -fno-stack-protector で切ってある」
- 実際は libc.a の `__stack_chk_fail` を checksec が拾っているだけで、main / vuln のフレームに canary は無い
- やったこと: docstring をその旨に書き換え（教材としては「checksec の表示と実際のフレームは別」という学びになる）

### [x] T33 aarch64 Lv15 の `LIBC_OFF` の二重管理（済み）

- 実測: `levels_aarch64/lv15_got_overwrite.py` の2関数に `LIBC_OFF = 0x22f1c` が重複し、`common.LIBC_RET_OFF` と同値
- やったこと: ローカル定義をやめて `LIBC_OFF = LIBC_RET_OFF` に（コメントで「同じ戻り先を指す」と明示）。Lv15 PASS を実測

### [x] T34 `exploit_aarch64.py` の shebang が PATH 依存（済み）

- 実測: `#!/usr/bin/env python3` のため、PATH の python3 に pwntools が無い環境で
  `ModuleNotFoundError: No module named 'pwn'`。`./exploit_aarch64.py --level Lv10` が動かず、`/usr/bin/python3 exploit_aarch64.py` なら動く
- verify 3本は `PY=/usr/bin/python3` を明示しているので CI では露見しない。README の「`./exploit_aarch64.py` を叩く」手順だけが壊れる
- やったこと: shebang を `/usr/bin/python3` に（`exploit_x64.py` / `exploit_armhf.py` と同じ）。Lv10・Lv15 の PASS を実測

### [x] T35 `verify_all.sh` が FAIL 行を見逃して緑になり得た（済み）

- 根拠: `tools/verify_all.sh:45-51` の grep が `FAIL=[1-9]|FAILED|Traceback` のみ。`FAIL Lv5 (...)` や `FAIL あり` は拾わない
- サブエージェントの実演: スタブ `verify.sh` が `FAIL あり` を出して exit 0 を返すと `verify_all` は `OK / exit=0`
- やったこと: パターンに `FAIL Lv` と `FAIL あり` を追加。ログの置き場が相対なので `cd "$(dirname "$0")/.."` を先頭に入れた
- 実測: `FAIL あり` / `FAIL Lv5 (rc=1)` / `FAIL あり (PASS=19 FAIL=1)` を検出、`PASS=20 FAIL=0 SKIP=1` は検出しない

### [x] T36 10回集計に marker 空のガードが無かった（済み）

- 根拠: `verify.sh:107-130` と `verify_armhf.sh:96-131`。主ループには「marker が空なら FAIL」を入れてあったが、10回集計は入れ忘れていた
- 空 marker だと `grep -qF -- ""` が常に真になり、rc だけで 10/10 になる（`verify_x64.sh` の `run10` には最初から入っていた）
- やったこと: 3スクリプトすべてに同じガードを入れ、`tests/test_verify_coverage.py` に
  (a) 10回集計の段階リストが台帳に存在すること、(b) 3スクリプトに空 marker ガードがあること、の2テストを追加
- 実測: `pytest tests/test_verify_coverage.py` 9 passed、`shellcheck` 警告 0

### [x] T37 `verify_x64.sh` がビルドしないので古いバイナリで緑になり得た（済み）

- 根拠: `verify_x64.sh:1-16` は「先に `make x64` をしておくこと」と書くだけで、ビルドも鮮度チェックもしない。aarch64 の `verify.sh` と armhf は自前でビルドする
- `x64` は phony なので `make -q x64` では判定できない（実測 rc=1 が常）
- やったこと: `x64/hello_vuln` が無い、または `*.c` / `*.S` / `Makefile` がそれより新しければ `make x64` を実行し、失敗したら `FAIL` で止める
- 実測: ソースを触った直後の実行で `== ビルド ==` が走り、`PASS=20 FAIL=0 SKIP=1`。2回目はビルドを省略

### [x] T38 端末層と判定の穴（済み）

第二波のレビューで出た3件。どれも「静かに待つ」「緩い条件で通す」「理由の書き方が事実と違う」類型。

- **親が pty の slave を持ち続けていた**（`levels_x64/lv05_fmt_leak.py` / `lv06_read_leak.py` / `lv07_ret2win.py`）。子が死んでも master に EOF/EIO が来ず、`select` が readable を返さないので `read_for` は自分のタイムアウトまで待つ（実測: 子の死後 180 秒ブロック）。`os.close(s)` を `Popen` の直後に移し、後片付け側の7/6/1 か所からは外した（二重 close は EBADF）。
  - 回帰: `tests/test_pty_slave_close.py` の5件。**機構そのものを実測する**（slave を閉じれば子の死で master が readable になり `b""`/EIO、閉じなければ readable にならない）＋3ファイルの構造チェック
  - 実測: `Lv5 PASS` / `Lv6 PASS` / `Lv7 PASS`
- **「ゲストのスタックが maps に出ない」は誤り**（README の D.3 と D.5）。実測するとゲストのスタックは `0x40001000-0x40801000 rw-p` の**名前の無い 8MB 匿名領域**の中にあり、ゲストの `sp=0x40800090` はその上端の内側だった。`[stack]` に見えるのはホストのもの。名前からアドレスを引けないだけで、領域自体は maps に載っている。書き方を実測に合わせ、Lv21 が成立しない理由は「`.rel.plt`/`.bss` の距離 `0x1fcd4`」と「pwntools が ROP を組めない」の2つに整理した
- **SKIP の距離判定が緩かった**（`levels_armhf/lv21_dlresolve_blocked.py`）。`dist > 0x10000` は実測 `0x1fcd4` に対して64KB でも通る。`MIN_GAP = 0x1F000` を定数にして下限を上げた（実測 130260 バイトの少し下）
  - 実測: `RESULT: Lv21 SKIP`（`dist=0x1fcd4` で条件を満たし、pwntools の `Could not satisfy setRegisters({'r0': 196720})` も再現）

### [x] T39 fork サーバの時間切れを「外れ」と混ぜていた（済み）

- 根拠: `levels_x64/lv13_fork_canary.py:41-43` / `levels_armhf/lv13_fork_canary.py:29-33`。`recvline(timeout=5)` が空を返すと「その推測は外れ」と同じ扱い
- 危険: 1回の遅延で当たり値を飛ばすだけでなく、遅れて届いた `child exit 0` を**次の推測への応答**として読むと偽の当たりを確定する。死んだサーバでは `EOFError` が `run()` を貫通する（実測）
- やったこと: 時間切れ・`EOFError` を `None` で返し、`None` は「判定不能」として総当たりを打ち切って失敗にする（偽の当たりより、落ちて気づくほうがよい）。待ちは 5s/3s → 15s
- 実測: x64 `RESULT: Lv13 PASS`、armhf `RESULT: Lv13 PASS`

### [x] T40 libc ベースの取得とリーク検算（済み）

- `levels_x64/lv05_fmt_leak.py:60` の `libc_ret >> 40 == 0x7FFF` は、0x7fff... でも `0x7f` になるので**常に偽**（実測）。「libc は非スタック」検査が死んでいた
- `lv05:63` / `lv06:72` は `libc_base()` の `None` を検査せず `libc.address` に入れて `TypeError` で落ちる（実測）
- やったこと: `None` は失敗として返す。リークした戻り先が maps から取った libc ベースの内側（`0 <= ret - base < 0x400000`）にあることを確かめる検算に置き換えた
- 実測: x64 `Lv5 PASS` / `Lv6 PASS`（検算を通っている）
- ついで: `exploit_armhf.py` が実行ビット無し（644）で `./exploit_armhf.py` が `Permission denied`。`chmod +x`（README に `./exploit_armhf.py` の記載は無く、`make armhflv` 経由が主）


### [x] T41 Lv9 を ASLR 有効にしたら CI（x86_64 ネイティブ）で落ちた（済み）

- T29 で Lv2/8/9/11/12/22 を一括して `no_aslr=False` にしたが、**Lv9 だけは誤り**だった
- 実測（CI run `42186246848`、x86_64 ネイティブジョブ）: `4096 バイト → exit -11` で `RESULT: Lv9 FAIL`
- 原因: `hello_global` は PIE。ASLR 有効だと .bss の位置が変わり、4096 バイトの溢れが未マップ域に届く。
  手元（aarch64 ホスト + qemu-x86_64）では qemu の配置規則のせいで通ってしまい、**ネイティブでしか出ない**
- やったこと: Lv9 だけ `spawn()` 既定（ASLR オフ）に戻し、台帳の `aslr` を `False` に。理由をコードと台帳に書いた
- 題材の主張は「.bss だから canary が付かない」であって、ASLR 耐性ではない。他の5段階は ASLR 有効のまま通っている
- 実測: 手元（qemu 経由）`RESULT: Lv9 PASS`

### [ ] T42 README 第1〜4章の手順が実物と食い違っていた（一部だけ実施）

- `README.md:178` の `$ make` は **armhf のビルド**になっていた。Makefile の最初のターゲットが `armhf` で、それが既定ゴールだったため。`make` のあと `./hello` を叩く手順が成立しない（実測）
- `README.md:555` の「`--level Lv2` でリークを確認」は誤り。Lv2 の `run()` は固定ガジェットの経路だけで、`leak_libc()` は CLI から呼ばれない（実測）
- `README.md:428` の gdb 例が `$rsp`。`make hello_vuln` は aarch64 バイナリを作るので `$rsp` は無い
- `README.md:382` の章題が「Lv1〜Lv15＋番外」。実際は Lv1〜Lv22（Lv10 欠番）の21段階
- やったこと: Makefile に `.DEFAULT_GOAL := hello` を入れて `make` で `hello` が出るようにし（実測 `cc -Wall -o hello hello.c`）、README の3箇所を実装に合わせた
- 第5章の頭に「アドレスはビルド依存。`nm` / `readelf -s` で引き直す」注意書きを追加

### [x] T43 README 第5章の実測値が軒並み古い（済み）

第3波の突き合わせで、第5章の数値が現在のバイナリと合わないものが12件出た。**コードは正しく、README だけが古い**。手で直すと次のビルドでまた古くなるので、照合を機械化した。

**やったこと**: `tools/readme_facts.py` を作った。README に書いたビルド依存の値を `nm` / `objdump -d` / `stat` / `gadgets_aarch64.S` の `.space` から引き直して突き合わせる。`make facts` と、`verify.sh` の clean build 直後（＝CI でも毎回）に走る。バイナリが無い環境（`make lint` はビルド前、テストの一時コピー）では項目ごとにスキップし、照合できた分だけで判定する。テストは `tests/test_readme_facts.py` の3件（現状が通る／値を1つ壊すと落ちる／記述を消すと落ちる）。

差し替えた実測値（すべて今回 `nm` / 実行ログから引き直した）:

| 節 | 旧 | 新 |
| --- | --- | --- |
| 5.8 | `.space 0x67c` / `0xe08` / `0x1084` | `.space 0x64c` / `0xe14`（= `gadget_exec_cmd=0x400e14`）/ `0x1290` |
| 5.11 | `gadget_jmp_sp=0x400784`、シェルコード 47 バイト | `0x400788`、55 バイト |
| 5.12 | `buf = x29 + 8`、`x0 = buf` | `buf = x29 - 280`、`x0 = cmd_lv10`（`.data`） |
| 5.13 | 固定 `0x400e08` / PIE `0xf44` | `0x400e4c`（= `gadget_exec_cmd_lv2`）/ `0x1290` |
| 5.16 | `0x40078c 0x40079c 0x4007ac 0x4007bc 0x4007c4` | `0x400790 0x4007a0 0x4007a8 0x4007b0 0x4007b8` |
| 5.19 | フレーム 576 バイト、ゼロ埋めも ACCERR | 4680 バイト（`ucontext` 584 + `__reserved[4096]`）、+592 に `fpsimd_context` を置いて通る |
| 5.21 | `stage = 0x4200e0` | `0x4204c0` |
| 5.23 | `win=0x1d28` | `0x2068` |
| 5.25 | 715KB / `svc #0` 130 個 / `0x40b388` | 701KB（717576 B）/ 134 個 / `0x40b448`（`__getpid=0x40b440` の +8） |
| 5.26 | `sym_index=5446 F=0x42a9e8` | `sym_index=5484 F=0x42aa98` |
| D.6 | SROP のガジェット `0x4011ad` / `0x4011b3` | `0x4011bc` / `0x4011c2` |
| D.6 | オフセットの起点が混在（mcontext 起点をフレーム起点として書いていた） | 起点を明示（フレーム +48 = `mcontext` = `uc`+40 → `RDI` +112 / `RAX` +152 / `RIP` +176 / セレクタ +192） |
| D.1 / D.5 | `setarch -R` のゲスト SP が2箇所で食い違い | どちらも「起動時の環境変数の長さで数十バイト動く」と明記（`0xfffff71edd50` と `0xfffff71edc60` は別の起動条件） |
| 付録A | `./hello_global`（root = aarch64 ビルド）で x64 の結果を書いていた | `make x64` を挟み `./x64/hello_global` に |

**CI で露見したこと（run `42205655753`、failure）**: 静的リンク版のサイズと `__getpid` の位置は、リンクする libc.a 次第で環境ごとに変わる（手元 717576 B / `0x40b440`、CI の aarch64 ランナー 694KB / `0x40b300`）。**この2つは照合の対象から外した**（README 側に「このビルドでの実測」と明記）。あわせて `verify.sh` の facts 呼び出しを clean build 直後から**末尾**へ移した（段階の判定より先に exit すると、verify のメタテストが「段階の失敗」を観測できなくなる）。

**残したもの**: Lv3 / Lv11 / Lv16 / Lv21 のログ行のような「1 回の実行のサンプル出力」は自動照合の対象外（値が毎回変わる）。作り直すときは同じコマンドを叩いて差し替える。

### [x] T44 CI の concurrency が夜間フルを殺していた（済み）

- 根拠: `.github/workflows/verify.yaml:26-28` の `group: verify-${{ github.ref }}`。schedule も push も同じ `refs/heads/master` になるので、`cancel-in-progress: true` で**夜間フル（QUICK=0）が push 1 回で cancel される**。cancelled は failure にならないので誰も気づかない
- やったこと: group に `github.event_name` を足した（schedule と push を別グループに）
- さらに実測（run `42193952684`）: 後続 push が無いのに x86_64 ジョブが `Complete job` の段で cancelled になった。
  同じグループに複数の run が入ると、古いほうへの cancel が新しいほうに当たる競合が起きる
- ので `cancel-in-progress: false` にした。打ち消しはしない（push が続くと順番待ちになるが、静かに消えるよりよい）
- ついで: artifact が `if: failure()` だけだと cancelled / timeout でログが残らず、成功時の `timings.tsv` も捨てられるので `if: always()` に（T27 の「所要時間を残す」が半分死んでいた）

### [ ] T45 第4波で見つかった手順・安全性の穴（一部だけ実施）

- `README.md:992` の `exploit_aarch64.py` が引数なし。`--level` / `--all` / `--list` のどれかが必須なので、そのまま叩くと usage で止まる（実測）。`--level Lv1` に直した
- `README.md:68` の x64 の verify 説明が **AArch64 の bullet に連結**していた（bullet が1つ欠けていた）。x86_64 の bullet として分けた
- `tools/clone_check.sh:20,51` の `cd / && rm -rf "$DIR"` に、変数が空でないこと・ディレクトリであることの確認を入れた（`mktemp -d` が失敗した場合の保険）
- `levels_x64/common.py:94` の `base_of()` が `/proc/<pid>/maps` の初回 `OSError` で即 `None` を返していた（直後の `sleep` が死んでいた）。armhf 側と同じくリトライする。`entropy.py:49` の写経も同様

### [x] T47 CI の 30 分上限を apt の遅さが食っていた（済み）

- 根拠（実測）: run `42211392304`（`f1e25d9`）の x86_64 ジョブが 11:35:35 に始まり **12:05:51 に cancelled**。中身は「依存を入れる」の途中で、`cpp-15-arm-linux-gnueabihf`（12.2MB）の取得に 5 分、`gcc-15-aarch64-linux-gnu`（26.3MB）に 11 分かかっていた。aarch64 ジョブは同じ run で 2 分で終わっている（cross のパッケージが少ない）
- つまり **30 分は「ハング除け」のつもりが、遅い apt の日に正常な実行を殺す**。cancelled は failure ではないので、色だけ見ていると気づかない
- やったこと: `timeout-minutes` を 30 → **45** にした（段階の検証自体は数分なので、遅い apt を吸収できる上限）。理由と実測を workflow のコメントに残した
- 実測: 同じ run を `gh run rerun --failed` で再実行したら **両ジョブ success**（apt が普通の速さだった）。つまりコード側の問題ではない
- **再発した**: run `42215982267`（`5cb1982`、timeout 45 分）では今度は **aarch64 ジョブが 12:13:17 → 12:58:38 で cancelled**（45分ちょうど）。x86_64 ジョブは同じ run で 2 分で終わっている。ミラーの遅さは日によってどちらのジョブにも当たる
- やったこと（追加）: `.deb` を `actions/cache` でキャッシュ（`~/aptcache` を `-o Dir::Cache::archives` に向ける）。2 回目以降はキャッシュから入るので、遅いミラーを待たない。あわせて `Acquire::Retries=5` / `Acquire::http::Timeout=30` を付け、上限は 60 分にした（初回だけは遅い日があり得るため）
- 注意: キャッシュのキーに workflow 自身のハッシュを入れているので、依存を変えたら自動で外れる。`restore-keys` で同一ランナー・同一アーキの古いキャッシュは拾う

### [x] T46 第4波の残件（済み。LICENSE だけ持ち主待ち）

第4波の残件。**コード側3件・文書3件・API 非対称まで片付けた**（下の「済み」）。
残りは LICENSE のみで、これは持ち主（はかせ）の判断。

**持ち主待ち**

- `README.md:1` — LICENSE が無い。教材として配るなら条件を明示する必要がある。**ライセンスの選択は持ち主（はかせ）の判断**なので、決めてもらうまで着手しない（「ライセンス以外はやってください」の指示により今回も対象外）

**済み（文書・API）**

- `README.md` §3 — `sudo apt` の下に「root を使えない場合」を追加。venv（`python3 -m venv .venv && .venv/bin/pip install pwntools`）で pwntools / ROPgadget / checksec が入り、qemu-user だけ apt が要ることを明記
- `README.md:426-436`（Lv1 のオフセット）— 「264 は x86_64 の話」で終わらせず、**なぜ aarch64 で通らないか**を実測付きで書いた。`stp x29, x30, [sp, #-272]!` なので保存 `x30` はバッファより**低い**アドレスにあり、溢れは呼び出し元のフレームへ抜ける。実測: `hello_vuln` に 600 / 1024 / 8000 バイトを流しても **rc=0 で正常終了**（`main` は `__libc_start_call_main` に戻って `exit()` するので壊れた戻り先が使われない）。戻り先を奪うには `char buf[]` を別関数に置く＝第5章の `hello_aarch64`（`vuln()` → `main`）の形
- `README.md` の CI 実績値 — 「2026-10-20 時点（当時 x64 16段階・aarch64 21段階）」と日付と段階数を添え、現行（22/21/22）とは違うことを明記。付録D の `verify_x64.sh` 出力例の `PASS=15` を `PASS=20` に直した（21段階中 20 PASS + 1 SKIP と整合）
- `aarch64qemu.py` — `spawn` / `argv` / `libc_elf` / `libc_base` を追加して x64qemu と揃えた。`armhfqemu.py` にも `argv` / `libc_elf` / `libc_base` を足し、`levels_armhf/common.py` の二重定義（`LIBC_PATH` / `libc_base` / `libc_elf`）を armhfqemu からの import に置き換えた
- 追加した入口は**使うところまで**通した: `lv10_ret2libc` / `lv15_got_overwrite` / `lv19_fmt_read` は `libc_elf()`、`levels_aarch64/expect.py` の4か所は `spawn(binary, no_aslr=not use_aslr)`。`lv19` はリークから出した libc ベースを `libc_base(io.pid)`（maps）と突き合わせる**検算**を追加（README が「検算する」と書いていたのに実装が無かった）
- `tests/test_qemu_api_parity.py`（3件）— 3アーキが `binary` / `spawn` / `argv` / `libc_elf` / `libc_base` を持つこと、`spawn` の既定が ASLR オフ（armhf は `no_aslr` を取らない。qemu-arm にゲスト ASLR が無いため）を機械的に見張る
- 実測: `pytest tests/test_qemu_api_parity.py tests/test_levels_armhf_wiring.py` 14 passed、`Lv10` / `Lv15` / `Lv19`（aarch64）と `Lv10`（armhf）すべて PASS

**済み（コード衛生）**

- `levels_x64/lv02_aslr.py` の `_do_leak()` / `leak_libc()`（46行）を削除した。CLI からは呼ばれず、`--level Lv2` の経路も固定ガジェットだけ。README の該当文も「補助関数は置いていない」に直した
- `levels_aarch64/registry.py` に `ORDER` を足し、`levels_aarch64/__init__.py` から再輸出。`tools/list_stages.py` の `ORDER_ATTR`（aarch64 だけ `None` にする特殊分岐）を消して、3アーキを同じ形で引くようにした
- `levels_aarch64/lv19_fmt_read.py` の `run_level19()` を `main()` に改名（x64 / armhf と同じ名前）。`run()` は `bool(main())`
- 実測: `make list` の未実装 0 件、`Lv2 PASS` / `Lv19 PASS`、`make test` 291 passed、3アーキ緑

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


## 優先度の付け方（2026-11-17）

48人レビューで出た候補（T48〜T458）に `〔P1〕`〜`〔P3〕` を付けた。**P1 は「実測か実害が
記録されているもの」だけ**にしてある（推測で P1 を増やさない）。P2 は既定の箱（検出力・
表記・文書の整備）、P3 は言い回しと将来性。

- **〔P1〕読者に誤りを教える／実測で裏づけられた偽緑・fail-open／実害のあるコード欠陥／
  数ヶ月で必ず壊れる** — 教材の本文の誤り（T418〜T424）、lint とテストの盲点（T392〜T397）、
  夜間 CI の失敗と apt キャッシュ（T48・T49）、学習者が初回に止まる経路（T91〜T97・T318〜T321）、
  リソースと競合の実害（T431〜T435）、フレークと 60 日での無効化（T412・T413）
- **〔P2〕検出力の弱いテスト・表記や用語の不一致・機械的に直せる文書** — 大半の候補
- **〔P3〕言い回し・将来性・任意の改善** — 日本語の語感（T365〜T379）など

分類は**節ごとの既定＋実測のあったものだけ個別に P1**という作り方なので、P2 の中にも
実害のあるものが残っている可能性がある。読んで P1 に上がるものは随時上げる。

### 次に着手する順（案）

1. **T418〜T424（P1・教材の正確さ）** — 本文が読者に誤りを教えている。特に T418「リークが
   無ければ崩せない」は同じ README の Lv13/Lv18/Lv21/Lv7 と矛盾、T420 は位置指定引数の
   機序が逆向き、T419 は `2^33` の算数が3〜4桁ずれ。**1系列にまとめて直す**
2. **T393・T394（P1・lint のメタテスト）** — `check_readme.main()` の exit code と「目次から
   章を落としても EXIT=0」に誰も検査が無い。T392 で `slug()` の穴を2つ潰した流れで、
   golden fixture ごと入れる
3. **T412（P1・10/10 完全成功の要求）** — 1run 0.1% の失敗率でも夜間緑は 80%（22グループ）。
   **0 許容のしきい値は数ヶ月で必ず破れる**。しきい値と「失敗回のログを残す」を同時に
4. **T413（P1・60日で scheduled workflow が無効化）** — 止まると `QUICK=0` の証拠が消える。
   cron を触るコミットでしか復活しないので、復活手順を README に書く
5. **T431・T432・T433（P1・コードの実害）** — `p.kill()` 18箇所で `p.wait()` 0箇所（実測で
   5/5 ゾンビ）、import 時の global `context` 汚染（実測でクロスアーキの `asm()` が壊れる）、
   `read_for` の wall clock。どれも小さい直しで、まとめて1コミット
6. **T48・T49（P1・CI）** — apt キャッシュが一度も保存されず毎回14分、夜間 run の失敗が
   push ゲート（`QUICK=1`）では見えない
7. **T91〜T97・T318〜T321（P1・初回に止まる経路）** — 学習者が最初に踏む `FileNotFoundError`
   と `make variants` の rc=2。README の順序と注記の修正で閉じる
8. **T409（P2）** — `tools/add_stage.py`。Lv23 で手順を実測したので雛形生成が書ける
9. **T410（P1）・T411（P2）** — armhf Lv9 だけ canary が付いていて README の3アーキ共通の
   記述と食い違う（成果物と主張の不一致）
10. **T360〜T364（P2・CVE と原典）** — 段階 ↔ 実例の対応表を作る。**T315 の Sasser の CVE が
    誤り**（`CVE-2004-0206` → `CVE-2003-0533`）なので、実装前に台帳側も直す

## 48人レビュー（4人×12波）で出た候補 — 第1波・第2波

master `7c5ea3c` 時点。4人ずつ2波（8人）が読み取りだけで洗い出したもの。**まだ着手していない**。
番号は T48 から。第3波以降は足していく。重複は統合済み。

### 最優先: CI・検証が「緑のまま壊れる」経路

- [x] **T48【済み】**〔P1〕 `.github/workflows/verify.yaml:68-72,79-82` — apt の `.deb` キャッシュが**一度も保存されていない**。実測: `gh api repos/takano32/hello-exploit/actions/caches` が `total_count: 0`、成功 run `42315419851` のログも `Download is performed unsandboxed as root ... Permission denied` → `Failed to save`。`~/aptcache` が root 所有で tar できないのが原因。`sudo chown -R "$(id -u):$(id -g)" ~/aptcache` を入れる。実害: インストール工程だけで 14 分（ジョブ 15 分 48 秒の 89%）
  結果: workflow の apt ステップの最後に `sudo chown -R "$(id -u):$(id -g)" ~/aptcache` を追加（`sudo apt` が root で落とすので actions/cache が保存に失敗していた。実測 total_count: 0 のまま毎回14分）。`.deb` の個数もログに出す
- [x] **T49【済み】**〔P1〕 夜間 run `42308096825`（schedule, `dd390ad`）が **failure**。x86_64 脚の Lv15 が 9/10 で、失敗ログは `levels_x64/lv15_got_overwrite.py:157` の `io.sendline(b"id")` が `EOFError`（対象が先に落ちている）。push ゲートは `QUICK=1` で1回しか回さないので、緑に見えていた。原因の特定と、`run10` が**失敗した回**のログを出す修正（現状は常に `_1.log` を tail する）
  結果: run10 / 10回集計の失敗回を `*_fail_<時刻>_<回>.log` に残すようにした（成功分は削除）。x64 の `tail -5 ${name}_1.log` 固定をやめ、失敗ログの末尾を出す。armhf も同様
- [x] **T50【済み】**〔P1〕 `verify_x64.sh:101` — Lv1 だけ `grep -qF -- "$(marker_of Lv1)"` 直書きで marker 空ガードが無い。marker が空だと `grep -F ""` は非空ログに必ず一致し、**Lv1 が無条件 PASS**（スタブで実演済み）。T17 の修正がこの呼び出し口に漏れている
  結果: `verify_x64.sh` の Lv1 判定を、他の段階と同じ「marker が空なら FAIL」に揃えた（`grep -F ""` は非空ログに必ず一致するので、台帳から marker が消えると Lv1 が無条件 PASS だった）。`tests/test_verify_metatests.py` に「台帳の marker を空にすると FAIL する」テストを追加（10件に）
- [x] **T51【済み】**〔P2〕 `verify_x64.sh:104-113` — 非 x86_64 ホストで**失敗理由を問わず SKIP**。Lv1 が Traceback で落ちても `SKIP Lv1` / `ALL PASS` / exit 0（実演済み）。SKIP の条件に「qemu のマップ根拠があり Traceback が無い」を足す
  結果: `verify_x64.sh` の Lv1 を、**Traceback が出ているときは SKIP にせず FAIL** にした（以前は失敗理由を問わず SKIP だったので、スクリプトが例外で死んでも「SKIP / ALL PASS / exit 0」で緑になった）。`tests/test_verify_metatests.py` に「例外で死ぬスタブで FAIL する」テストを追加
- [x] **T52【済み】**〔P1〕 `tests/test_no_binaries.py:41-43` — `re.findall(r"-o\s+(hello[A-Za-z0-9_]*)", makefile)` が **0 件**（実測 `grep -c -- "-o hello" Makefile` = 0、Makefile は `-o $@`）。`missing` が常に空で**このテストは原理的に落ちない**。T12 の再発防止が効いていない
  結果: `tests/test_no_binaries.py` を書き直した。以前は `-o hello_xxx` を拾って **0 件**（Makefile は `-o $@`）で、原理的に落ちないテストだった。Makefile の変数（`VULN = hello_vuln` など）と一覧（`X64BINS` / `AARCH64_BINS` / `ARMHF_BINS` / `VARIANTS`）を `$(…)` 展開して **56 件**の名前を拾うようにし、「拾えた名前が30件未満なら落ちる」メタテストも追加。.gitignore から1件消すと検出することを確認
- [x] **T53【済み】**〔P2〕 `tests/test_verify_coverage.py` — 検査が片方向。`:88-91` は `repeat - registry` しか見ず missing を見ない（`run10 "Lv12"` を消しても緑）、`:34` の `names.add("Lv1")` が Lv1 ブロック削除を隠す、`:78` の `Lv8` も手で足している。**PASS 数の期待値を誰も見ていない**
  結果: `tests/test_verify_coverage.py` を書き直した。旧方式は正規表現でシェルの番号リストを吸い出していて、**手で `names.add("Lv1")` / `{"Lv8"}` を足していた**（スクリプト側を書き換えると静かに壊れる。実際に T55 の書き換えで落ちた）。いまは「スクリプトが台帳の `flaky` を読むこと」「flaky の値は 3 か 10」「flaky 段階が主ループに含まれる」「x64 の run10 は台帳の ORDER 順」「空リストのときのガードがあること」＋**PASS 数の期待値**（README の `PASS=n / SKIP=n` と台帳の段数を突き合わせ、armhf は宣言 SKIP とも一致）を13件で見る
- [x] **T54【済み】**〔P2〕 `verify.sh:15-17` / `verify_x64.sh:28-29` / `verify_armhf.sh:17-18` — ログ先が `/tmp/hello-verify-<arch>` 固定で、`verify.sh` は毎回 `rm -f`。`tests/test_verify_metatests.py:58-66` は `LOGDIR` を渡さず env を継承するので、**pytest と verify の並行実行で他人のログを読んで偽 PASS/偽 FAIL**（sentinel が消えるのを実演済み）。`LOGDIR=${LOGDIR:-$(mktemp -d …)}` にし、メタテストは `tmp_path` を明示
  結果: 3つの verify スクリプトに**同時実行の隔離**を入れた。既定のログ先は固定のまま（CI の artifact が `/tmp/hello-verify-*` を見るため）で、`.owner` に書いた PID が生きているときだけ `-$$` 付きの場所に逃げる。実測: 生きている PID を置いて走らせると「注意: … は別の verify が使用中。…-1436804 に逃げる」と出て干渉しない。死んだ PID なら通常どおり。メタテスト側は T460 で `LOGDIR` を渡して隔離済み
- [x] **T55【済み】**〔P2〕 「確率要素のある段階」の一覧が台帳に無く**四重管理**。`verify.sh:111`（5 6 10 12 13 14 15 17 19）/ `verify_x64.sh:175-184`（5 6 15 19 18 13 12 22）/ `verify_armhf.sh:104`（1 5 7 10）＋`:132`（Lv8×3）/ `README.md:69,1592,1659`。README は「Lv13 が3回」と書くが実装は **Lv8** が3回で二重に誤り。registry に `flaky: N` を持たせて照合する
  結果: registry に `flaky`（回数。10 か 3）を持たせ、3つの verify スクリプトが**台帳から集める**形にした（aarch64 9段階 / x64 8段階 / armhf 4段階+Lv8 3回）。`tests/test_verify_coverage.py` を書き直し: 正規表現で番号リストを吸い出す旧方式（スクリプト側の書き換えで静かに壊れた）をやめ、「スクリプトが flaky を読むこと」「flaky の値は 3 か 10」「flaky 段階が主ループに含まれる」「x64 の run10 は台帳の ORDER 順」を見る4テストに。README の確率段階の記載（Lv13 が3回→実装は Lv8）は次の系列で直す
- [x] **T56【済み】**〔P2〕 `verify_armhf.sh:33-37` — clean せず、`Makefile:131,136-181` が `hello_armhf` の前提に Makefile 自身を入れていない（`make -p -n hello_armhf` で実測）。`-z execstack` や `-O1` を変えても古いバイナリで検証が回る。aarch64 は glob 削除、x64 は `-newer` で回避済み（T15/T37 の armhf 残り）
  結果: armhf の全18レシピに `Makefile` を依存に入れた（`-z execstack` や `-O1` を変えて Makefile を書き換えても古いバイナリで検証が回る穴。実測: `touch Makefile` で再ビルドされることを確認）。`verify_armhf.sh` もビルド前に `make clean armhf` するようにした（aarch64 は glob 削除、x64 は `-newer` で回避済みだった）
- [x] **T57【済み】**〔P2〕 marker の**部分文字列衝突が11組**（`PWNED_ARMHF_LV1` ⊂ Lv10/11/12/13/15/16/17/19、`PWNED_ARMHF_LV2` ⊂ Lv20/22、`PWNED_AARCH64_LV1` ⊂ `PWNED_AARCH64_LV12`）。verify は `grep -qF`（部分一致）で、`tests/test_markers_unique.py:22-24` は完全一致しか見ない。単独行の marker は `grep -qxF` にし、prefix 非包含をテスト
  結果: marker の照合を「**台帳にある名前を長い順に取り出して集合の完全一致で見る**」方式に変えた（`marker_re()` を3スクリプトに追加）。経緯: `grep -F` の部分一致だと `PWNED_ARMHF_LV1` が `PWNED_ARMHF_LV10` に当たる（接頭辞の衝突11組）。単語境界方式にしたら、`b'...\nPWNED_MPROTECT_X64'` のような **bytes の repr の中の marker**（直前が `n`）に当たらず Lv17 が偽 FAIL。さらに `grep -oE` は**バイナリを含むログ**で「binary file matches」に化けて一致を取り出さない（実測で Lv12/Lv15 が偽 FAIL）ので `-a` を付けた。メタテスト「短い marker だけの出力で Lv12 が FAIL」を追加
- [x] **T58【済み】**〔P2〕 `verify.sh:160-165` — SKIP 込みでも `ALL PASS (skip=N)` で exit 0。CI のステップ名は「SKIP なし」を要求しているのに強制されていない（`SKIP_LEVELS` が漏れると 21/22 段階で緑）。`skip=0` のときだけ ALL PASS に
  結果: 宣言していない SKIP があれば FAIL にするようにした。x64 は Lv1 の1件（非 x86_64 ホストのみ）、armhf は `EXPECTED_SKIPS="14 18 21"`、aarch64 は `SKIP_LEVELS` と突き合わせる。`ALL PASS` は skip=0 のときだけで、宣言つきの SKIP があるときは `ALL PASS (skip=N: SKIP_LEVELS で宣言した段階のみ)` と出す。メタテスト「未宣言の SKIP で FAIL する」を追加
- [x] **T59【済み】**〔P2〕 `.github/workflows/verify.yaml:110-139` — 早い段階で落ちると後続（クロス / armhf / 反対アーキ）が **skipped**。夜間の x86_64 脚は verify-native で落ち、逆向き aarch64 はその run で一度も走っていない
  結果: `warncheck` / test / native / cross / armhf / 反対アーキを `if: always()` にした（アーキ条件のある段階は `always() && matrix.arch == …`）。どれかが失敗しても後続経路を実行して証跡を残し、失敗した step により job 自体は従来どおり failure になる。workflow テストでこの契約を固定
- [x] **T60【済み】**〔P2〕 `verify.yaml:158-167` — `if: always()` は **timeout で強制終了されたジョブには効かない**。実測: run `42215982267` の aarch64 脚は artifact 0 件。ステップ単位の `timeout-minutes` を置いて always() に到達させる
  結果: lint=10分、warncheck/test/native/cross/armhf/反対アーキ=各15分、CET/artifact=各5分の step-level timeout を置いた。単一段階のハングを job 全体の60分 timeout にしないため、その後の `always()` artifact step が動く。workflow テストで run step への timeout を固定

### 検証・テストの穴（緑だが守っていない）

- [ ] **T61**〔P2〕 `tests/test_verify_metatests.py` の9本が全部 `--quick`。10回集計 / `--repeat` / `--assert-skips` / `SKIP_LEVELS` の経路が**一度も実行されない**（T16/T36 の退行を検出できない）。`--quick` なしの metatest を3本
- [ ] **T62**〔P2〕 `verify.sh:140-149` の `--assert-skips` が rc しか見ない。CI の `SKIP_LEVELS=14` で `hello_aarch64_big` 欠落でも「期待どおり失敗」で緑
- [ ] **T63**〔P2〕 `verify_armhf.sh` に `--assert-skips` 相当が無い。Lv14/18/21 の「qemu では成立しない」を毎回 `RESULT: SKIP` で出すだけで、通るようになっても気づけない
- [ ] **T64**〔P2〕 `tools/verify_all.sh --assert-skips` が x64/armhf に届かない（`verify_x64.sh` / `verify_armhf.sh` に `*)` の default が無く未知引数を黙って捨てる）。`verify.sh:25-38` も同様で、`--assert-skip` の typo で検査が無効になる
- [x] **T65【済み】**〔P1〕 `preflight()` が3アーキとも fail-open（`levels_*/common.py`）。checksec 不在・キー不一致・timeout のいずれでも `return True` なので、**registry の expect 21×3 個が checksec 不能時に全滅無検査**になる。実バイナリで1回呼ぶテストと、不能時 False の仕様化
  結果: `levels_x64/common.py` と `levels_aarch64/common.py` の `preflight()` を fail-open から fail-closed に（checksec 不在・出力が読めないとき `return True` → `return False`。台帳の expect 3アーキ×21段階×5キーが無検査のまま PASS になるため）。`tests/test_preflight.py`（8件）で「実バイナリで通る」「期待値を1つ変えると False」「checksec 不在で False」「バイナリ不在で False」を固定（armhf は元から fail-closed だった）
- [ ] **T66**〔P2〕 `tests/test_levels_wiring.py:63-66` / `test_levels_x64_wiring.py:67-71` が `hasattr(cli,"main")` だけ。`--list` / `--level` 不正時の exit 2 / `--all` の順序を誰も見ていない
- [ ] **T67**〔P2〕 x64 registry の `aslr` が実行に結びつく保証が無い（`spawn` の既定は `no_aslr=True`）。AST で「registry が `aslr:True` なのに `spawn` に `no_aslr` が無い」を検出する（T29 の再発防止）
- [ ] **T68**〔P2〕 C の題材が出す証拠文字列とモジュールの判定が結合していない（`lv12_fmt_write.py:66` / `lv07_ret2win.py:62` / `lv18_pie_partial.py:27` / `levels_aarch64/expect.py:79` / `lv04_default_defenses.py:21`）。題材のメッセージを変えると**静かに判定不能**になる。`*.c` を grep する1本で固定
- [ ] **T69**〔P2〕 台帳に無い判定文字列が残っている（`lv18_pie_partial.py:27` の `PWNED_PIE_X64`、`expect.py:79` の `PWNED_AARCH64`）。`tests/test_marker_source.py` は完全一致しか flag しない
- [ ] **T70**〔P2〕 `tests/test_sent_marker.py` の走査範囲が狭い — `glob("lv*.py")` で `common.py`/`expect.py` を見ず、`CMD*` という名前の代入しか拾わず、`out.find(marker)` / `re.search(marker, out)` の判定を見ない

### 段階・コードの不整合

- [ ] **T71**〔P2〕 `levels_aarch64/registry.py:97` と `lv18_pie_partial.py:18` — registry は `aslr: False` なのに実装は既定（ASLR 有効）。x64/armhf の Lv18 は `aslr: True` で**メタデータと実態が逆**
- [ ] **T72**〔P2〕 `levels_aarch64/lv13_fork_canary.py:21,23-25,39` — T39 の recvline 堅牢化（15 秒＋`None` 扱い）が aarch64 だけ未反映。timeout で `b""` を返し、遅れて届いた `child exit 0` を偽の当たりとして読む余地
- [ ] **T73**〔P2〕 `levels_aarch64/lv14_srop.py:38` — リークした x29 を**ホストの** `[stack]` と比較。qemu 越しのゲストスタックは無名領域（T38）なので 20 回とも skip し、ネイティブ以外で成立しない
- [ ] **T74**〔P2〕 `levels_aarch64/registry.py:52` / `expect.py:50-59` — Lv9 が ASLR 有効で 300B しか送らず、4096B で SIGSEGV になる経路を検証していない（x64 は両方確認）
- [ ] **T75**〔P2〕 `x64qemu.py:76-90` — `libc_base()` にリトライが無く、起動直後の maps 不在で即 `None`（T45 で `base_of` に入れた修正の片側漏れ）。`realpath` 厳密比較も表記差で取りこぼす
- [ ] **T76**〔P2〕 `levels_x64/lv06_read_leak.py:70-78` — リークした libc ポインタを使わず `/proc` maps のベースを採用。docstring の「leak - 0x2a601」と不一致で検算も無い
- [ ] **T77**〔P2〕 `levels_x64/lv02_aslr.py:109-137` — `pop_shell_nx()` が `Popen` 後も pty slave を親で保持（T38 の規約外）。子の死の検知がタイムアウト待ちになる
- [ ] **T78**〔P2〕 `levels_x64/lv17_mprotect.py:52` — `ELF(f"x64/{BIN}")` が cwd 依存（他は `binary()` の絶対パス）
- [ ] **T79**〔P2〕 死んだコード・未使用 import の掃除（T28 の続き）: `lv10_ret2libc.py:5,30,49`（stage_marker / buf / libc_base）、`lv12_fmt_write.py:27-28`（HIGH 未使用、LOW/HIGH の命名が値と逆）、`lv15:43`（CANARY_IDX）、`lv19:30`（BUF_IDX）、`lv01:46`/`lv05:113`/`lv06:119`（未使用 ELF）、`levels_x64/common.py:32-40`（set_tty）、`levels_aarch64/common.py:4`（sys）、`lv07_ret2win.py:10`/`lv18_pie_partial_blocked.py:10`/`armhfqemu.py:16`（context）、`gadgets_armhf.S:94-96`（`armhf_msg_lv9` は未参照）
- [ ] **T80**〔P2〕 docstring と実装のずれ: `lv05_fmt_leak.py:19` / `lv06:25` / `lv15:20` が「固定 0x2a601」と書くが実装は実行時較正、`levels_armhf/lv19_fmt_read.py:4-6,18` は「putchar@got」と書くが実コードに putchar が無く IDX=28 の根拠も「Lv7 と同じ」は誤り（実際は Lv15）
- [ ] **T81**〔P2〕 C 側コメントの Lv 番号が台帳とずれ（`hello_armhf_global.c:5` / `pivot.c:6` / `safe.c:5` / `win.c:6` / `fork.c:9` / `read.c:5`）、`gadgets_armhf.S:20` は「Lv9（静的リンク）」だが実際は Lv20

### 文書・ツール

- [ ] **T82**〔P2〕 `README.md:1987` の `plt0（0x10354）` が実測と違う（要対象バイナリの特定: `hello_armhf_pivot` の `.plt` は `readelf` で 0x103c4）。**armhf が `readme_facts` の対象外だから残った実例**
- [ ] **T83**〔P2〕 `tools/readme_facts.py` が armhf を一切見ていない（`README.md:1923` の `win`、`:1954` の `bx sp 0x10488`、`printf@got` など nm/readelf で照合できる値を含む）。`verify_x64.sh` / `verify_armhf.sh` から facts を呼んでいないので x64 側の値（`:857` `stage=0x4040b0` など）も未検査
- [ ] **T84**〔P2〕 `Makefile:362` の `lint` が `readme_facts` を呼ぶが lint にビルド依存が無く、CI は `lint` → `warncheck` の順なので **facts が常に全項目スキップで exit 0**（実測ログ「未ビルドなので…スキップ」）。`readme_facts.py:157-161` は全スキップでも 0 を返し、`guarded()` は部分スキップも成功扱い
- [ ] **T85**〔P2〕 `README.md:68` の x86_64 状態行が一部 Lv の列挙で、`verify_x64.sh` の現状（Lv8/9/11/12 も PASS）とズレ。`:24` と `:70`/`:1581` で `verify-all` の実測が **86 秒と 69 秒**の二重記載。`:18` の 34 秒は今回 46 秒
- [ ] **T86**〔P2〕 `tools/check_readme.py:117,133-134` が CWD 依存（repo 外から叩くと `FileNotFoundError` の traceback、CWD に同名ファイルがあると偽 PASS）。`:77-87` の段階数検査は散文パターン9本決め打ちで、**うち2本は現在0ヒット**（文言を変えると無言で停止）
- [ ] **T87**〔P2〕 `tools/` の重複と死んだコード: アーキ列挙が4箇所（`readme_facts.py:28-34` は未使用の `BINS`、`check_readme.py:49-51,72-74`、`list_stages.py:19-21`、`verify_all.sh:14`）、`readme_facts.py:63-64` の `kib()` 未使用、`list_stages.py:66-67` が未知フラグを黙って無視
- [ ] **T88**〔P2〕 `Makefile` — `X64BINS`（`:186-188`）が `VARIANTS`（`:127`）の写経で現在は一致だが、片方だけ足すと `x64/` にコピーされず鮮度判定（`x64/hello_vuln` のみ）をすり抜ける。`lv`/`x64lv`/`armhflv`（`:328-335`）にバイナリの前提が無い。`clean`（`:258-264`）が `.x64build` / `.ruff_cache` を消さない
- [ ] **T89**〔P2〕 リポジトリ衛生 — `.ruff_cache` が `.gitignore` に無い（ruff 自身の `.gitignore` に頼っている）、`/x64/` を丸ごと ignore（`:44`）、core 系 4 行が重複、shebang 付き 0644 が 15 本 / 0755 が 9 本。`.git` 履歴に core ダンプ 8 本（約 84.6MB）が残り `git gc` 未実施
- [ ] **T90**〔P2〕 CI の細部 — `verify.yaml:45` のコメントが「45 分」のまま（実際 60）、`:128-131` の反対アーキの説明が古い（19 PASS + SKIP 2 → 実際 20 PASS + SKIP 1）、`permissions:` が無い、`actions/cache@v4` の Node20 警告、`timings.tsv` が aarch64 だけ、`verify_x64.sh`/`verify_armhf.sh` がログを掃除しない、`make clone-check` を CI が回していない


## 48人レビュー — 第3波（学習者視点 / 安全性 / 3アーキ横断 / 付録・失敗集）

第1〜2波の T48〜T90 に続く分。**実測で再現したもの**には「実測」と書いた。まだ着手していない。

### 初回で必ず踏む（README の手順が動かない）

- [x] **T91【済み】**〔P1〕 `README.md:424,509` — 第4章 Lv1 の手順が `make hello_vuln` → `./exploit_x64.py --level Lv1`。exploit は `x64/hello_vuln` を開く（`x64qemu.py:52`）ので **`FileNotFoundError`**（実測 rc=1）。第4章に `make x64` が無い（付録A にしかない）
  結果: 章4の入口に「**まず `make x64`**」の注意を追加（`x64/` のバイナリを使うこと、`make hello_vuln` はホスト cc でリポジトリ直下に作るので x64 の段階は見ないこと）。実測: `x64/` が無い状態で `make hello_vuln` → `./exploit_x64.py --level Lv1` は `FileNotFoundError` で rc=1、`x64/hello_vuln` があれば古い成果物を開いて走る
- [x] **T92【済み】**〔P1〕 `README.md:421-430` — 第4章の `make hello_vuln` は**ホスト cc で aarch64 バイナリ**を作る（実測 `file` = ARM aarch64）。章は x86_64 を攻略すると書いたまま、その aarch64 バイナリに checksec と gdb を当てさせる
  結果: 章4の `make hello_vuln_aslr` / `make hello_vuln_nx` / `make hello_fmt` / `make hello_read` / `make hello_win` を `make x64`（章の入口で1回）＋ `x64/` の checksec に置き換えた
- [x] **T93【済み】**〔P1〕 `README.md:439-447` — その gdb 手順が動かない（実測 `[Inferior 1 exited normally]` + `Value can't be converted to integer.`、`$rsp` が無い）。aarch64 の注意（`:452-461`）がコマンドの**後**にある
  結果: gdb スニペットを `./x64/hello_vuln` に向け、「x86_64 のバイナリなので aarch64 ホストでは `gdb-multiarch` を使う。素の gdb では `[Inferior 1 exited normally]` になり `$rsp` も見えない」を追加
- [x] **T94【済み】**〔P1〕 `README.md:439,446,941` — スニペットが裸の `python3`。この箱の PATH 先頭 python3 は pwn を持たず `ModuleNotFoundError`（実測）。入口は `#!/usr/bin/python3` 固定なのに README だけ不統一（第5章は `/usr/bin/python3`）
  結果: 章4の pwn を使うスニペットを `/usr/bin/python3` に統一（実測: PATH 先頭の `python3` は pwn を持たず `ModuleNotFoundError`）
- [x] **T95【済み】**〔P1〕 `README.md:509-517` — Lv1 の成功例が書いてあるが、実測は **`RESULT: Lv1 FAIL`**（qemu が execstack を見ない）。台帳には `skip` 理由があるのに CLI も `--list` も出さない
  結果: Lv1 の成功例の直後に「これはネイティブ x86_64 の実測。aarch64 ホスト（qemu 越し）では `RESULT: Lv1 FAIL`。qemu がスタックを `rw-` にマップするため `-z execstack` を再現できない（段階の欠陥ではない）」を追加
- [x] **T96【済み】**〔P1〕 `README.md:998-1000,1645` — `./hello_safe` / `./hello_global` が存在しない（実測 `No such file or directory`）。`make variants` / `make x64` が前提と書かれていない
  結果: 番外編の `./hello_safe` / `./hello_global` を `./x64/hello_safe` / `./x64/hello_global` に修正（章4は `x64/` を見る）
- [x] **T97【済み】**〔P1〕 `README.md:1647-1648` — `./x64/hello_global` を素で叩くと `Could not open '/lib64/ld-linux-x86-64.so.2'`（実測 rc=255）。同じ付録の D.1 が「`-L` を忘れると動かない」と書いている規則に反する
  結果: `./x64/hello_global` を素で叩くと rc=255（`-L` 忘れ）になる実測を注記し、`qemu-x86_64 -L /usr/x86_64-linux-gnu` を付ける形に
- [ ] **T98**〔P2〕 `README.md:1832` — D.1 の `make CC=x86_64-linux-gnu-gcc variants` が**リポジトリ直下の aarch64 バイナリを x86-64 で上書き**する（実測）。`make x64` が現行の正で、この1行だけ旧手順の残骸。従うと `make verify-native` が cross バイナリを検証する
- [x] **T99【済み】**〔P2〕 `README.md:2051`（D.6）— `qemu-x86_64 ./x64/hello_srop` に `-L` が無く、**主眼の assertion に到達しない**（実測 rc=255）。`-L /usr/x86_64-linux-gnu` を足すと `Aborted(134)` で `assertion failed: (cpu == current_cpu)` が再現する
  結果: D.6 の `qemu-x86_64 ./x64/hello_srop` に `-L /usr/x86_64-linux-gnu` を追加（無いと rc=255 で主眼の assertion に届かない）
- [x] **T100【済み】**〔P2〕 `README.md:1797`（付録C）— `--level=SROP` / `--level=srop` の回避策が**両方とも動かない**（実測 `expected one argument`）。`normalize()` に `srop` の別名が無い。動くのは `--level 14` / `--level=Lv14`
  結果: 実測で書き直した: `--level SROP`（空白）は pwnlib が食べて `expected one argument`、`--level=SROP` は `未知の段階: SROP`、`--level=srop` は `未知の段階: srop`。動くのは `--level 14` / `--level=Lv14`（実測 `--level 14` = Lv14 PASS）
- [ ] **T101**〔P2〕 `README.md:1634` — 「`--level Lv2` で libc リークだけ確認」とあるが、`levels_x64/lv02_aslr.py` にリーク経路が無い（T46 で `leak_libc` を削除済み）。T42 は第4章の同文言だけ直して付録A に残った
- [ ] **T102**〔P2〕 `README.md:955-984` — レベル15/16 に実行コマンドが無い（図と実測値だけ）。読者は対応表から `--level` を逆引きする必要がある
- [ ] **T103**〔P2〕 `README.md:1016` — 5章冒頭の「x86_64 ホストでは不可」は誤り（D.2 の `AARCH64_CC` で cross できる）。D.2 へのリンクが無く、x86_64 読者を本文から追い出している
- [ ] **T104**〔P2〕 `README.md:1018,1070` — サンプル出力が現行マーカーと不一致（`PWNED_AARCH64` と書くが実出力は `PWNED_AARCH64_LV1 OK`）。grep で照合すると「失敗した」と誤認する
- [ ] **T105**〔P2〕 `README.md:610,710,740` — `$ ` 付きの出力行が混ざっており、コピペすると失敗する
- [ ] **T106**〔P2〕 `--level 9` が章の「レベル9（静的リンク＝Lv20）」ではなく Lv9（global）を走らせる（実測 `RESULT: Lv9 PASS`）。数字を受ける以上、解決した段階名を目立たせるか警告する

### 安全性

- [ ] **T107**〔P2〕 `verify.sh:15-17,84` / `verify_x64.sh:28-29,62,101` / `verify_armhf.sh:17-18,66` — `/tmp/hello-verify-*` を `mkdir -p` で固定名に作り、`>` で書く。**予測可能な symlink を置かれると任意ファイルを truncate**（CWE-59）。ログは 0644 で `id` の結果（グループ所属）が世界読み取り可能（実測）。T54（並行混線）と同一起点で、`mktemp -d` + `chmod 700` + ログ 0600 で両方塞がる
- [ ] **T108**〔P2〕 `verify.sh:17` — `LOGDIR` を環境変数で受けて `rm -f "$LOGDIR"/*.log` する。`LOGDIR=$HOME/work make verify` で**黙ってファイルを消す**（x64/armhf は消さない非対称）
- [ ] **T109**〔P2〕 `verify.sh:52-54` — clean build が `hello_aarch64*` を glob で削除。読者が置いた `hello_aarch64_notes.md` なども消える（既知の `rm -f hello_armhf*` 事故と同型）。`AARCH64_BINS` の明示リストに
- [ ] **T110**〔P2〕 `README.md:1829,1835,1894` — `qemu-user-binfmt` を sudo で入れさせ、binfmt 登録（マシン全体・再起動後も持続）を前提に実演している。README 自身が「`-L` で明示するほうが確実」と書いており必須ではない。教材を超えたホスト設定変更なので注記が要る
- [ ] **T111**〔P2〕 `.github/workflows/verify.yaml:15,62` — `pull_request` で PR コードを実行し、checkout に `persist-credentials: false` が無い（トークンが `.git/config` に残る）。`secrets.` 参照は0件で漏れは無いが、`permissions: contents: read` + `persist-credentials: false` で閉じる
- [ ] **T112**〔P2〕 `levels_aarch64/common.py:28-33` — `preflight()` が `"--file=" + binary`（bare 名）なので **cwd 依存**。repo 外から叩くと checksec が失敗し `return True` で**緩和策の照合が黙ってスキップ**（T65 の一例、引き金が cwd で x64 と非対称）
- [ ] **T113**〔P2〕 `tools/clone_check.sh:30` の `/tmp/clone-check.out` 固定名（T107 と同クラス）、`:17` の `HOME=/home/takano32` と `Makefile:393` の `SSH_AUTH_SOCK=$(ls -t /home/takano32/.ssh/agent/*)` — 読者の環境では `ls` 失敗で **空文字が export され、その人の agent を上書き**する
- [ ] **T114**〔P2〕 `x64qemu.py:45-47` / `aarch64qemu.py:65-67` / `armhfqemu.py:29-30` — `binary()` が絶対パスと `..` を素通し。現状は定数呼び出しのみで脆弱ではないが、`--binary` を受けた瞬間に任意 ELF 起動になる

### 3アーキの横断一貫性

- [ ] **T115**〔P2〕 `levels_aarch64/registry.py:84` と `levels_x64/registry.py:15` — marker が両方 `'uid='`。アーキ跨ぎで同名
- [ ] **T116**〔P2〕 `levels_x64/registry.py:33` — Lv4 の marker が日本語文 `'シェルには到達できない'`。他アーキの `NO_PWN_*` 規則と不一致
- [ ] **T117**〔P2〕 `levels_armhf/registry.py:90,96` — Lv8/Lv9 が成功系 `PWNED_ARMHF_LV8/LV9` だが、aarch64/x64 は `SAFE_INPUT_*` / `GLOBAL_NO_CANARY_*` で意味が逆
- [ ] **T118**〔P2〕 `exploit_aarch64.py:54-75` — `--verbose` が無く `--list` の列も x64/armhf と違う。`:64,73` は `ORDER` を使わず `sorted(LEVELS)`（registry に `ORDER` があるのに未使用）
- [ ] **T119**〔P2〕 registry の `expect` が同じ講義でずれている: `levels_aarch64/registry.py:63` Lv11 が `nx: no`（x64/armhf は `yes`）、`levels_armhf/registry.py:10` Lv2 が `pie: yes`（他は `no`）、`levels_armhf/registry.py:96` Lv9 が `canary: yes`（他は `no`）
- [ ] **T120**〔P2〕 `levels_x64/registry.py` — キー定義順が `ORDER` と不一致（可読性・保守性）

### 付録・失敗集

- [ ] **T121**〔P2〕 `README.md:1807` — `rm -f hello_armhf*` が消すソースは現在 **8 本**（実測）。「4 本消した」は当時の観測
- [ ] **T122**〔P2〕 `README.md:1958`（D.3）— `mov r2,#15` が `0x20`・`pop {r2}` が `ldr` という説明は **`.arm` モードでのみ成立**（実測: ARM e3a0200f / e49d2004、Thumb なら 0xbc04）。`gadgets_armhf.S` は `.arm` なので記述自体は正しいが、モードの明記が無い
- [ ] **T123**〔P2〕 `README.md:1647-1648` — binfmt 登録の有無で見え方が変わる（登録済み: qemu に横取りされ rc=255、未登録: `Exec format error` rc=126）ことが書かれていない
- [ ] **T124**〔P2〕 `tools/clone_check.sh:33-41` が README のコマンド列を検証していない（make/verify/lint/test/list のみ）。T91〜T97 はここを素通りした。初回体験の再発防止に一番効く追加点
- [x] **T125**〔P2〕 `README.md` §3 の venv 説明が誤り（**今回の自分の誤り**）— 「`checksec` と `ROPgadget` は pwntools の wheel に同梱」は誤り。実測: pwntools 4.15.0 の console script は `pwn` の1本だけ、`ROPgadget` は別ディストリビューション、`/usr/bin/checksec` は Debian パッケージ由来。**修正済み**（`pwn checksec` が使えることを書いた）


## 48人レビュー — 第4波（技術的正確性 / コード品質 / 移植性 / 教材設計）

第1〜3波の T48〜T125 に続く分。第4波は4人。**まだ着手していない**。

### README の技術的説明が実測と食い違う（第5章）

- [ ] **T126**〔P2〕 `README.md:1149,1244`（5.10/5.12）— `buf = x29 - 280` と書いているが、Lv10 が使うのは `hello_aarch64_read` で、その `vuln` のフレームは `x29 = sp` / `buf = sp+8`（実測 disassemble）。subagent 指摘: **実測未確認**（lv10 が `buf = x29 - 280` の前提で `buf+288` を saved x30 として扱い、PASS しているため、内部的に整合している可能性もある。要確認）
- [ ] **T127**〔P2〕 `README.md:1031`（5.1）— 「300/600/5000 バイトで正常終了」と書いているが、subagent は「300 バイトから bus error」を主張。**実測未確認**（T92 の aarch64 バイナリ問題と関連、要再現）
- [ ] **T128**〔P2〕 `README.md:1265-1311`（5.19）— 前半は SROP 成功ログ、後半は「現状は通っていない / verify 未収録」と矛盾。実測 `./exploit_aarch64.py --level Lv14` は **PASS**、registry にも Lv14 登録済み。qemu だけ SKIP。ネイティブでは動作するという整理に直す
- [ ] **T129**〔P2〕 `README.md:1027`（5.1）— `stp x29, x30, [sp, #-272]!` の説明を `main` に帰属させているが、この prologue は `vuln` のもの（`hello_aarch64.c` の `main` は最小フレーム）
- [ ] **T130**〔P2〕 `README.md:1303`（5.19）— 「make verify の段階には入れていない」とあるが、実際には Lv14 は registry/verify 対象（qemu での SKIP のみ）。古い作業メモの残骸

### コード品質（Python/C/asm）

- [ ] **T131**〔P2〕 `levels_x64/lv17_mprotect.py:50-55` — `g = lambda n: ...` がループ変数 `pie` を閉包で参照（B023）。gadget アドレスが意図せずズレるリスク
- [ ] **T132**〔P2〕 `levels_armhf/common.py:132` の preflight だけ `checksec` 失敗で `False`、`levels_aarch64/common.py:36` / `levels_x64/common.py:116` は `True`（スキップ）。契約が不一致
- [ ] **T133**〔P2〕 `levels_armhf/common.py` 末尾の `libc_base` は失敗時に `RuntimeError`、他アーキは `None`。戻り値型が揺れる
- [ ] **T134**〔P2〕 `entropy.py` — aarch64 で `spec["spawn"] = q.process`、x64 は `q.spawn`、armhf 未対応。`_mapping_base` が `base_of`/`libc_base` と重複（※ `entropy.py` の実在は要確認）
- [ ] **T135**〔P2〕 `levels_x64/lv05_fmt_leak.py:61` / `levels_aarch64/lv06_read_leak.py:47` — 広い `except Exception` でリーク解析失敗を握りつぶし、戻り値形も `(None, reason)` と `None, None` で不揃い
- [ ] **T136**〔P2〕 ruff 設定ファイルが存在しない（`pyproject.toml`/`ruff.toml` なし）。default 実行で 276 件。`noqa` の多くは未有効ルール向けの死に指定（`RUF100` 85〜97 件）。`BLE001` 7 / `B023` 4 / `E731` 5 / `F841` 5 / `RUF059` 5 / `C901` 5 / `PLR0911/0915` 6 / `TRY003/EM101/EM102` 多数 / `B904` 1 / `ERA001` 2 が ALL で出る
- [ ] **T137**〔P2〕 qemu ラッパの `base_of`/`libc_base`/`_mapping_base` が `/proc/<pid>/maps` 走査を 3 箇所以上で重複。空白バイト集合も `WS`/`WHITESPACE`/`PTY_BAD`/`clean_addr` のタプルで二重定義。`OFFSET = 264` が aarch64 common + x64 6 ファイルに重複
- [ ] **T138**〔P2〕 `preflight` シグネチャが `preflight(binary, expect)` / `preflight(binary_name, expect)` / `preflight(name, expect)` で揺れる。`clean`（aarch64） vs `clean_addr`（armhf）の名前・引数型の不揃い
- [ ] **T139**〔P2〕 巨大/複雑: `tools/check_readme.py:check_stage_counts`（C901 13）、`tools/readme_facts.py:main`（16）、`levels_x64/lv15_got_overwrite.py`（189行）、`levels_armhf/common.py`（207行）。`levels_x64/registry.py` の `LEVELS` キーが `ORDER` と不一致の物理順
- [ ] **T140**〔P2〕 エラーメッセージの一貫性: ビルド指示が `make aarch64 で作り直すこと` / `make x64 で作り直すこと` / `make armhf した？` と表記揺れ。`tools/check_readme.py:52/75` の広い `except` は `e.__class__.__name__` しか出さない

### 移植性・再現性

- [ ] **T141**〔P2〕 `levels_aarch64/common.py:22` `LIBC_RET_OFF = 0x22f1c` を焼き込み（Ubuntu 26.04 aarch64 glibc の戻り先オフセット）。別 glibc で黙ってずれる
- [ ] **T142**〔P2〕 `armhfqemu.py:17-19,29-30,49` — `LIB`/`LIBC_PATH` が固定で、aarch64/x64 にある `HELLO_LIBC` の env 上書き口が無い
- [ ] **T143**〔P2〕 `Makefile:20,22` — `AARCH64_CC ?= cc`。x86_64 ホストで `make aarch64` を素で叩くと `cc`（=x86_64）が aarch64 名のバイナリを黙って生成する（CI は env で上書き）
- [ ] **T144**〔P2〕 `Makefile:392-393` / `tools/clone_check.sh:17,30` — `/home/takano32` と SSH ソケット列挙をハードコード。他ユーザでは `ls` が空になり agent を上書きする
- [ ] **T145**〔P2〕 `levels_aarch64/*.py`（lv02:16, lv03:18, …）と `levels_armhf/*.py`（lv05:27, lv15:48, …）が `ELF("./...")` を使用。repo 直下以外から起動すると `FileNotFoundError`（x64 の T78 と同じ穴が他2アーキに残っている）
- [ ] **T146**〔P2〕 `levels_aarch64/lv21_dlresolve.py:64-65` — `0x402000`/`0x2000` を mmap 用に決め打ち。リンカレイアウトが変わると穴埋めが失敗
- [ ] **T147**〔P2〕 `aarch64qemu.py:23` / `x64qemu.py:19` / `armhfqemu.py:18` — qemu バイナリ名が固定。`qemu-*-static` しか無いディストロで PATH 解決失敗。env 上書き口が無い
- [ ] **T148**〔P2〕 `levels_armhf/common.py:23` `GADGET_JUMP_SP = 0x00010488` / `lv05_fmt_leak.py:21` `RET_OFF = 0x7A3` — ビルドのコード生成に依存。gcc/binutils が変わると静かにずれる
- [ ] **T149**〔P2〕 `armhfqemu.py:17-19` — cross libc の探索も単一パス。`/usr/lib/arm-linux-gnueabihf` 等別配置のディストロで全 armhf が失敗
- [ ] **T150**〔P2〕 `verify.sh:1,12` / `verify_x64.sh:1` / `verify_armhf.sh:1` — `#!/bin/sh` 前提。bashism 追加時に黙って壊れる

### 教材としての設計

- [ ] **T151**〔P2〕 `README.md:398` / `:1011` — x64/aarch64 の全レベルに「学習目標」「前提知識」「理解度確認/発展課題」の枠が無い（grep 0件）。教材として到達目標と自己チェックが欠落
- [ ] **T152**〔P2〕 `levels_*/lv*.py` — 完全解法のみで、穴埋め/演習用の未完成版がない。写経になりやすい
- [ ] **T153**〔P2〕 `README.md:1900` — armhf は付録 D.3 のみで、Lv1〜Lv22 の本編ナラティブがなく、単独では学習できない
- [ ] **T154**〔P2〕 `README.md:819,847,977,1213,1265,1330,1384` — 防御側の対策が明示されていない段階（Lv9 静的リンク、Lv10 ピボット、Lv16 ROP、aarch64 Lv11/14/16/19）。`README.md:34` の難易度のはしご表に前提/到達目標/推奨順の列が無い


## 48人レビュー — 第5波（依存・並行性・観測性・テスト保守性）

第1〜4波の T48〜T154 に続く分。**まだ着手していない**。

### 依存・ツールチェーン固定

- [ ] **T155**〔P2〕 `levels_aarch64/common.py:89` — `%41$p.%43$p` の位置指定インデックスが glibc 2.43 / gcc 15.2 のスタックフレーム配置に固定。別 glibc では canary/libc ret の位置がずれ、検算が黙って失敗する
- [ ] **T156**〔P2〕 `levels_x64/common.py:21-22` — `from pwn import *` と pwntools 4.15.0 API に全面依存。更新で全段階がまとめて壊れる。版ガード/代替 import がない
- [ ] **T157**〔P2〕 `levels_aarch64/lv14_srop.py:27-28` — `fpsimd_context.magic=0x46508001` / size=528 などカーネル sigframe レイアウトと qemu 10.2.1 の synthetic frame を焼き込み
- [ ] **T158**〔P2〕 `levels_x64/lv14_srop.py:13-17` — MCONTEXT=48 / RAX/RDI/RIP/SEL オフセットと `cs=0x33`/`ss=0x2b` が x86_64 Linux/qemu 10.2.1 の sigframe に固定
- [ ] **T159**〔P2〕 `entropy.py:28,34` — `canary_idx=41/39` が glibc/gcc のスタックレイアウトに固定（※ entropy.py の実在は要確認）
- [ ] **T160**〔P2〕 `levels_armhf/common.py:179-184` — `find_gadget` が glibc の固定バイト列 `pop {r0,r4,pc}` を libc バイナリから検索。glibc ビルドが変わると `RuntimeError` で全 armhf ret2libc が失敗
- [ ] **T161**〔P2〕 `levels_aarch64/lv21_dlresolve.py:55` — `stage+0x300` / `0x402000`/`0x2000` の mmap 用決め打ちがリンカレイアウト依存（T146 の隣接）
- [ ] **T162**〔P2〕 `levels_armhf/common.py:187-189` — `clean_addr` が 4 バイト little-endian 前提
- [ ] **T163**〔P2〕 `levels_aarch64/lv17_mprotect.py:49` / `levels_x64/lv17_mprotect.py:70-71` — ページサイズ `0x1000` と `0x3000` 長の決め打ち。4KB ページ前提
- [ ] **T164**〔P2〕 `levels_aarch64/lv14_srop_blocked.py:29-30` — `qemu-arm -strace` の出力文字列 `rt_sigreturn((nil)) = -1 errno=513` に依存。qemu 10.2.1 の strace 表記が変わると SKIP 判定の根拠が崩れる
- [ ] **T165**〔P2〕 `tools/readme_facts.py` / `levels_armhf/common.py:69-77` — host/cross の `nm`/`readelf`/`objdump` の出力形式に依存

### 並行性・レース

- [ ] **T166**〔P2〕 `Makefile:190-197` — `x64` ターゲットが `rm -rf .x64build` を非アトミックに実行。並列 `make x64` 2 回で破壊。`.NOTPARALLEL` 未指定
- [ ] **T167**〔P2〕 `Makefile:190-197` — `mkdir -p x64` と `for f ... cp` が逐次 recipe。並列で `x64/` 内のバイナリが混線
- [ ] **T168**〔P2〕 `Makefile:258-264` — `clean` が `rm -rf x64` と `find … -exec rm -rf {} +`。並列 `make clean x64` で競合
- [ ] **T169**〔P2〕 `Makefile:433` — `verify-all` の依存 `aarch64 x64 armhf` が `-j` で並列ビルド。x64 が `.x64build` を rm -rf するため同時 make x64 と競合
- [ ] **T170**〔P2〕 `Makefile:342-351` — `warncheck` の `$(MAKE) -B $$arch` が `MAKEFLAGS` の `-j` を継承。x64 サブビルドが `.x64build` を rm -rf しながら別 make x64 が走る
- [ ] **T171**〔P2〕 `tools/verify_all.sh:34` — 3アーキをバックグラウンド並列実行。`.verify-all/<arch>.log` を `>` で上書き、並列 2 回で混線
- [ ] **T172**〔P2〕 `verify.sh:52-55` — `for f in hello_aarch64*` の glob + `rm -f`。並列 verify で clean build の成果物を競合破壊（T109 の並列版）
- [ ] **T173**〔P2〕 `levels_x64/lv13_fork_canary.py:33` — fork サーバ起動、`MAX_FORKS=4000`。並列で 2 つの Lv13 が走ると 8000 fork → プロセス上限到達の可能性
- [ ] **T174**〔P2〕 `levels_x64/common.py:84-98` `base_of` — `/proc/<pid>/maps` を `tries=50` でリトライ。並列負荷で遅延すると 50 回（≈1秒）で諦める
- [ ] **T175**〔P2〕 `.github/workflows/verify.yaml:68-74` — 並列 matrix ジョブが同じ cache key を使うと保存競合（T48 の root 所有問題と連動）
- [ ] **T176**〔P2〕 `Makefile:405-412` — `tools` ターゲットが `mkdir -p $(TOOLDIR)` を各 prerequisite で実行。並列 `make tools` で mkdir 競合

### ログ・観測性

- [ ] **T177**〔P2〕 `verify_armhf.sh:112-137` — 10回集計が `out=$(...)` だけで per-run ログを残さない。失敗時に artifact に証跡が残らず、tail も出ない
- [ ] **T178**〔P2〕 `levels_x64/lv01_shellcode.py:42,63` / `lv02_aslr.py:59` — `log.error()` を使用。pwntools の `log.error` は例外を投げるので、README 付録C の注意と矛盾し、クリーンな FAIL ではなく traceback になる
- [ ] **T179**〔P2〕 `verify.sh:122-135` — aarch64 の 10回集計が `<10/10` で fail にするだけで、失敗した試行番号・その log tail を出さない
- [ ] **T180**〔P2〕 `.github/workflows/verify.yaml:163-167` — artifact path の `/tmp/*.log` が過剰に広く、`if-no-files-found: ignore` でログ欠落が隠れる。ビルド/lint/test のコンソール出力も artifact に含まれない
- [ ] **T181**〔P2〕 `verify.sh:84` / `verify_x64.sh:62` / `verify_armhf.sh:66` — ログ名が `lvN.log` vs `LvN.log`、10回集計も `rN_i.log`(0始まり) vs `LvN_i.log`(1始まり) で不統一。artifact 横断トリアージがしづらい
- [ ] **T182**〔P2〕 `verify.sh:83-92` / `verify_x64.sh:71-79` / `verify_armhf.sh:63-75` — `timeout 120` 失敗が通常失敗と区別されない（ログに timeout 由来の痕跡が残らない）
- [ ] **T183**〔P2〕 `Makefile` clean — `.verify-all` は消すが `/tmp/hello-verify-*` は消さない。古い verify ログが混線の原因（T54 の再発余地）
- [ ] **T184**〔P2〕 `levels_x64/common.py:84-100` `base_of` — `/proc/<pid>/maps` が見つからなくても黙って `None` を返し、失敗理由をログに出さない

### テストの可読性・保守性

- [ ] **T185**〔P2〕 `tests/test_pty_slave_close.py:60-62` — `levels_x64.common` の import をテスト関数内で遅延実行。モジュール import が pwntools の global context を変えるため、テスト順序・収集順に依存する構造
- [ ] **T186**〔P2〕 `tests/test_verify_metatests.py:108,118,136,145,153,170,181,191,211` — スタブ期待値（`Lv12 FAIL`, `Lv5 FAIL`, `ALL PASS`）が具体値にハードコード。verify 側のループ/段階変更で静かに乖離し得る
- [ ] **T187**〔P2〕 `tests/test_armhf_table.py:25-27` — README の見出し sentinel `"> ⚠️ Lv16 の長さ"` に end 位置を依存。README 文言変更でパーサが壊れる/黙って範囲が変わる
- [ ] **T188**〔P2〕 `tests/test_readme_facts.py:48-50,62-63` — 照合対象文字列が無い場合に `pytest.skip`。README 側の記述削除を検出できず偽緑
- [ ] **T189**〔P2〕 `tests/test_relro_control.py:15` — `READELF = "arm-linux-gnueabihf-readelf"` を固定。別ディストロ/配置では全件 skip になり、テストの意味が消える
- [ ] **T190**〔P2〕 `tests/test_pty_slave_close.py:32` — `/bin/true` 固定。移植性が低い（他テストは `sys.executable`）
- [ ] **T191**〔P2〕 `tests/test_verify_metatests.py:45` / `tests/test_no_binaries.py:15` — `git ls-files` 前提。tarball/非git checkout では空になり検査が無効化
- [ ] **T192**〔P2〕 `tests/test_fmtpayload.py:17-71` — `test_halves` 等の名前が挙動を表し切れていない。`0xDEADBEEF`, `0xE642_62A5_C560`, `96`, `64` などのマジックナンバーが未命名
- [ ] **T193**〔P2〕 `tests/test_levels_armhf_wiring.py:71` / `test_levels_*_wiring.py:16` — 空白バイト集合 `(9,10,11,12,13,32)` や段階数 `22`/`range(1, 23)` がリテラル。台帳/定数から導出すべき
- [ ] **T194**〔P2〕 `tests/test_sent_marker.py:59` — parametrize の `ids=lambda v: str(v)` がタプル表現になり、失敗時の識別性が低い
- [ ] **T195**〔P2〕 `tests/test_elf_facts.py:34-42` / `tests/test_levels_armhf_wiring.py:83-96` — skip をデコレータと関数内 `pytest.skip` で混在。判定条件・理由の書き方が不統一
- [ ] **T196**〔P2〕 `tests/test_readme_arch_matrix.py:21,36` — `open(...)` が context manager でない（SIM115）。例外時にファイルハンドルが残る
- [ ] **T197**〔P2〕 `tests/test_lessons.py:14-16` — `sys.path.insert` が import 後に出現し、import block の並びが不統一（I001）
- [ ] **T198**〔P2〕 shebang 付きだが実行ビットが無い 6 ファイル（`tests/test_*.py` の先頭）、`# -*- coding` 宣言も UP009 で不要
- [ ] **T199**〔P2〕 `tests/test_elf_facts.py:27,31` / `tests/test_verify_metatests.py:59` — `subprocess.run` の `check` 未指定（PLW1510）、`list(...)[0]` のスライス（RUF015）
- [ ] **T200**〔P2〕 `tests/test_pty_slave_close.py:41,55` — 未使用変数 `p`/`s`（RUF059）
- [ ] **T201**〔P2〕 多数の helper/test 関数に docstring が無い（モジュール docstring は充実しているが関数単位の意図が欠ける）
- [ ] **T202**〔P2〕 `conftest.py` が無く、`ROOT`/`sys.path.insert` のボイラープレートが 15+ ファイルに重複。共通 fixture 化で保守性が上がる


## 48人レビュー — 第6波（Makefile / CI設計 / README入門者視点 / git履歴）

第1〜5波の T48〜T202 に続く分。**まだ着手していない**。

### Makefile

- [ ] **T203**〔P2〕 `Makefile:195` — `for f in $(X64BINS); do cp .x64build/$$f x64/$$f; done` は最後の `cp` の終了状態だけを返す。途中の1本が欠けても recipe が成功扱い。`set -e` か一括 `cp`
- [ ] **T204**〔P2〕 `Makefile:191` — `x64` が `rm -rf .x64build` と `mkdir -p x64` を同一 recipe で実行。並列 `make x64` / `make clean x64` で破壊的競合（T166/T168 の延長）
- [ ] **T205**〔P2〕 `Makefile:201-316` — バイナリ規則が `Makefile` を前提にしていない。T56 は armhf のみ指摘だが、x86/aarch64 規則も `CFLAGS`/`VULN_CFLAGS` の変更を検知できない（T56 の一般化）
- [ ] **T206**〔P2〕 `Makefile:258-264` — `clean` の境界が曖昧。`rm -rf $(TOOLDIR)` / `rm -rf x64` が生成物以外も削除し、一方で `.x64build`、`*.pyc`、`core`（`*.core` はあるが `core` なし）は残る
- [ ] **T207**〔P2〕 `Makefile:260,414-429` — `tools` 規則の `mkdir -p $(TOOLDIR)` が各 prerequisite で走り、`clean` がディレクトリごと削除。ディレクトリターゲット/order-only prerequisite で mkdir 競合を解消すべき
- [ ] **T208**〔P2〕 暗黙ルール — `.SUFFIXES:` / `MAKEFLAGS += -r` がなく、組み込み `%: %.c` / `%: %.S` が欠落規則を誤って補完し、誤ビルドを隠す余地
- [ ] **T209**〔P2〕 `Makefile:328-335` — `lv`/`x64lv`/`armhflv` は LV 未設定時に `--level` が空になり、引用も `--level $(LV)` と `--level="$(LV)"` で不統一
- [ ] **T210**〔P2〕 `Makefile:1-2` — `CC = cc` / `CFLAGS = -Wall` が環境変数を上書きする。`?=` のほうがツールチェーン差し替えに安全
- [ ] **T211**〔P2〕 `Makefile:293-294` — `AARCH64_PIE_BRUTE` はコメント上 PIE 有効だが recipe に `-fPIE -pie` がなく、コンパイラ既定 PIE に依存
- [ ] **T212**〔P2〕 `Makefile:264` — `find ... -exec rm -rf {} +` が走査中にディレクトリを削除し、並列/再実行で警告や取りこぼしの余地

### CI 設計

- [ ] **T213**〔P2〕 `.github/workflows/verify.yaml:99-155` — lint/test/native/cross/CET が 1 ジョブに直列。`make lint` が落ちると native/cross が skipped になり、アーキ横断の検証が消える。ジョブ分割（lint/unit-test を gate job 化）
- [ ] **T214**〔P2〕 `.github/workflows/verify.yaml:75-86` — 両 runner が x86_64/aarch64/armhf の全 cross toolchain を apt install する。native runner に不要な cross gcc/libc/binutils が入り、初回 apt と runner 分を増やす。matrix.arch ごとに package list を分ける
- [ ] **T215**〔P2〕 `.github/workflows/verify.yaml:67-73` — apt cache key が workflow hash だけで runner image/package version を含まない。restore-keys で古い .deb を復元すると apt index と不整合になり得る
- [ ] **T216**〔P2〕 `.github/workflows/verify.yaml:158-167` — artifact に `retention-days` がなく既定 90 日保持。CI ログは短期で十分なので保持期間を短くしてストレージ cost を抑える
- [ ] **T217**〔P2〕 `.github/workflows/verify.yaml:88` — apt に pwntools が無い場合の `pip install --break-system-packages pwntools` がキャッシュされず、冷たい fallback が 149 秒級になり得る。pip cache または uv を導入
- [ ] **T218**〔P2〕 `.github/workflows/verify.yaml:32-34` — concurrency group が `workflow_dispatch` 全 run を同一グループに直列化し、PR 更新時も queued run が溜まり得る。event 別に分ける
- [ ] **T219**〔P2〕 `.github/workflows/verify.yaml:48-53` — `runs-on` が GitHub-hosted 固定で self-hosted runner の前提が未整理。runner 選択を入力/環境で切り替えられるようにする
- [ ] **T220**〔P2〕 `.github/workflows/verify.yaml:12-23` — docs-only 変更でも全 push/PR で heavy CI が走る。paths filter で README facts/lint に必要な範囲だけ走らせる
- [ ] **T221**〔P2〕 `.github/workflows/verify.yaml:47` — `fail-fast: false` により一方 arch が落ちても他方を最後まで走らせる。push ゲートでは早期停止で runner 分を節約できる一方、cross-arch 結果を失うトレードオフを明示する
- [ ] **T222**〔P2〕 `.github/workflows/verify.yaml:144-155` — CET 計測ステップが `continue-on-error: true` で gate に反映されない。測定専用なら artifact/id を残し、回帰の検出経路を明確化する
- [ ] **T223**〔P2〕 `.github/workflows/verify.yaml:160-167` — artifact 名が arch のみで step/test 単位の分離がなく、triage に `/tmp/*.log` 横断 grep が必要。job/step ごとの artifact に分ける
- [ ] **T224**〔P2〕 `.github/workflows/verify.yaml:75-89` — Python 依存が apt/pip の固定版に依存し、uv lock がない。再現性と速度の観点で依存固定を検討

### README 入門者視点

- [ ] **T225**〔P2〕 `README.md:34-55` — 難易度のはしごが「0. 前提知識」より前にあり、Canary/NX/PIE/ASLR/RELRO/GOT/PLT などの用語が定義前に登場する
- [ ] **T226**〔P2〕 `README.md:65-71` — 「いまの状態」も同様に Lv/アーキ略称が定義前に出る。最低限の凡例/短い用語集を冒頭に置くか、§0 を前倒し
- [ ] **T227**〔P2〕 `README.md:77,80,82,83` — 目次アンカーが見出し実体と不一致/表記揺れ（括弧・スラッシュ・「版」vs「を」・Lv範囲）。特に 83 行目 TOC は「Lv1〜Lv22」を含むが見出し (1011) は含まない
- [ ] **T228**〔P2〕 `README.md:191,2054` — コードブロックのフェンスが言語未指定（代表2箇所）。コマンド断片を含むブロックは `console` 等の指定がないとコピー/ハイライトが崩れる
- [ ] **T229**〔P2〕 `README.md:60,289,1472,1618` — 1段落 400+ 字が4箇所。表/箇条書きに分割した方が読める
- [ ] **T230**〔P2〕 `README.md:92` — 用語表はあるが独立した用語集/略語索引がない。GOT/PLT/ROP/SROP/FORTIFY/qemu/pwntools 等の逆引きが欲しい
- [ ] **T231**〔P2〕 `README.md:21,354` — 「qemu」「cross build」が付録Dにしか詳細がなく、§3 で参照のみ。入門者は環境準備の段階で迷う
- [ ] **T232**〔P2〕 `README.md:100,117,478,577,594,645,683,701,825,851,916,965,981,1434,2043,2065` — ASCII図フェンス（未指定）は図として有効だが、言語タグ `text` を付けるとレンダラの扱いが安定
- [ ] **T233**〔P2〕 `README.md:29,398,1011` — 「学べること/到達目標」が抽象的で、章ごとの前提・到達目標の明示が弱い
- [ ] **T234**〔P2〕 README 全体 — `x64`/`x86_64`、`aarch64`/`AArch64`、`armhf`/`ARM32` の表記揺れ。索引/凡例で統一
- [ ] **T235**〔P2〕 `README.md:1675` 以降 — 付録C が長大で、失敗集と本編の境界が曖昧。初心者には「読まなくてもよい」目印があるとよい

### git 履歴・ hygiene

- [ ] **T236**〔P2〕 git 履歴に core ダンプ 8 本が残存（commit `f99ca5fd` で追加、`5a50cbd` で削除済みだが blob は到達可能のまま、約 8×11MB）。`.git/objects` 24MB の主因。`git filter-repo --path-glob 'qemu_*.core' --invert-paths` + gc で除去
- [ ] **T237**〔P2〕 loose object の異常蓄積・未 repack — `git count-objects`: loose 1451 / 24MB、pack は 1 本 98 objects / 105KB、commit-graph 無し。`git gc` 未実施
- [ ] **T238**〔P2〕 `.gitignore` の事後対応 — `*.core` は `5a50cbd` で追加。生成物混入の再発防止がコミット後の対処になっており、clone_check.sh が後から追加された経緯と整合
- [ ] **T239**〔P2〕 `.gitattributes` 未配置 — LF/CRLF は現状 0 件（全 LF）だが規約が未固定。`* text=auto eol=lf` を追加推奨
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

- [x] **T247**〔P2〕 `gadgets_aarch64.S:101-111` — コメントは `0x674` バイト詰め / `0x67c` ずらし / 非PIE 0xe08 / PIE 0x1084 と書くが、実際のディレクティブは `.space 0x64c` で、実測は 0xe14 / 0x1290（`nm` で確認）。T43 で数値を直した後もコメント側が古いまま。**修正済み**（実測値に更新し、`readme_facts.py` が突き合わせる旨を書いた）
- [ ] **T248**〔P2〕 Makefile の aarch64「既定防御」系レシピ（`AARCH64_FMT`, `AARCH64_PROT`, `AARCH64_FMT_LAZY`, `AARCH64_FMT_FORTIFY` 付近）— `-fstack-protector-all` / `-fPIE -pie` を明示せずコンパイラ既定に依存。armhf/x64 の対応レシピは明示しており、緩和策の効果検証の前提が環境依存になる
- [ ] **T249**〔P2〕 Makefile `AARCH64_WIN` レシピ — `-Wall` が抜けており、他の aarch64 レシピと警告検査の前提が不揃い（`warncheck` の比較対象として一貫しない）
- [ ] **T250**〔P2〕 `hello_armhf_fmt_write.c:16` — `#pragma GCC diagnostic ignored "-Wformat-security"` を push/pop で囲まずファイル全体に適用。`hello_armhf_fmt.c:30-33` はスコープを限定しており規約が揃っていない
- [ ] **T251**〔P2〕 `gadgets_aarch64.S:136-140` — 既定の `gadget_exec_cmd` が旧共通マーカー `PWNED_AARCH64` を出力する。段階固有マーカーへ移行した他ガジェットと不整合で、フォールバック経路（`expect.py`）に古い共有マーカーが残る

### CLI 横断

- [ ] **T252**〔P2〕 `exploit_aarch64.py:86-88` — preflight 失敗時に `RESULT:` 行を出さず `ok_all=False` だけで `continue`。x64（`exploit_x64.py:58-61`）/ armhf（`exploit_armhf.py:45-48`）は `RESULT: … FAIL` を出すため、aarch64 だけ失敗段階がログから消える
- [ ] **T253**〔P2〕 `exploit_aarch64.py:82-84` vs `exploit_x64.py:58-69` / `exploit_armhf.py:45-55` — skip 段階の扱いが不統一。aarch64 は実行を完全に飛ばして常に成功扱い、x64/armhf は preflight+run() を実行して run() の成否で SKIP/FAIL を決める
- [ ] **T254**〔P2〕 `levels_x64/registry.py:15` & `levels_aarch64/registry.py:84`（`uid=`）、`levels_x64/registry.py:126` & `levels_aarch64/registry.py:120`（`FORTIFY_WRITE_BLOCKED`）— アーキ横断で marker が重複。`tests/test_markers_unique.py` はアーキ内しか見ていない
- [ ] **T255**〔P2〕 `exploit_aarch64.py:57,72` — help が `--level` を数値前提（`12 / "Lv12"`）、no-arg メッセージも `--level N`。x64 / armhf は `Lv15 / 15` と `--level NAME` で表記・受理形の案内が不一致
- [ ] **T256**〔P2〕 `exploit_x64.py:45-52` / `exploit_aarch64.py:71-75` / `exploit_armhf.py:36-40` — `--all`/`--level`/`--list` の相互排他が未検査。組み合わせ時に黙って一方が勝つ

### ドキュメント整合（TASKS.md 自身を含む）

- [ ] **T257**〔P2〕 スキル `github-hello-exploit/SKILL.md:39` — `master f2632df` / `T1〜T125` / `make test 295 passed` と書いており、現行（`0dc90ea` 以降 / T1〜T246）とずれる。棚卸しのたびに更新するか、状態行を TASKS.md 参照に置き換える
- [ ] **T258**〔P2〕 `TASKS.md:35` vs `:366` — T28 は表で `済み`、見出しでは `（一部だけ実施）`。ruff 設定は未整備のまま（T136）
- [ ] **T259**〔P2〕 `TASKS.md:341,344` — T25 の「`ORDER` は見送り」が stale（T46 で追加済み）。**更新済み**（当時の判断として残し、T46 で追加した旨を追記）
- [ ] **T260**〔P2〕 `TASKS.md:523,533` — T47 の見出しが T46 より前に置かれ、番号順が逆転。T46 の「LICENSE だけ持ち主待ち」も `済み` と `持ち主待ち` が同居
- [ ] **T261**〔P2〕 `TASKS.md:11,83` — T4 が `済み（aarch64）` のまま。x64/armhf 側は T7 で閉じたが、表の依存/状態表記が未更新
- [ ] **T262**〔P2〕 `TASKS.md:233` — `## T13〜T28` は範囲見出しで、機械集計だと T13 を二重計上する
- [x] **T263**〔P2〕 `TASKS.md:24` 等 — `済み` / `一部だけ実施` / `修正済み` / `見送り` が混在。語彙を3値程度に揃えると不一致検出が容易

### 3年後の保守（依存の寿命）

- [ ] **T264**〔P2〕 `aarch64qemu.py:23,28-39` / `armhfqemu.py:18-19` / `x64qemu.py:19,27-38` — qemu のパスと sysroot を直書き。Ubuntu 28.04 で配置や qemu-user のパッケージ構成が変わると全クロス経路が起動不能
- [ ] **T265**〔P2〕 `levels_aarch64/common.py:8` / `levels_armhf/common.py:12` / `aarch64qemu.py:20` / `armhfqemu.py:16` / `x64qemu.py:16` — pwntools 5.x への版ガードが無い（T156 は x64 のみ指摘）。`ELF`/`ROP`/`Ret2dlresolvePayload`/`SigreturnFrame`/`context` に全面依存
- [ ] **T266**〔P2〕 `Makefile:6,27` — `.DEFAULT_GOAL := hello` と `$(if $(filter 1,$(QUICK)),...)` は GNU make 拡張。BSD make 等では parse 不能
- [ ] **T267**〔P2〕 `.github/workflows/verify.yaml:50-52` — runner image `ubuntu-26.04` / `ubuntu-26.04-arm` 固定。GitHub が古い image を retir するとジョブ自体が起動できない
- [ ] **T268**〔P2〕 `tools/check_readme.py:127` — http(s) を skip するので外部リンク切れを検出しない。`README.md:3`（badge/actions）、`:1897`（packages.ubuntu.com）、`:2079`（phrack.org）が切れていても CI は緑
- [ ] **T269**〔P2〕 `x64qemu.py:1` / `entropy.py:1` / `entropy_aarch64.py:1` — shebang が `/usr/bin/env python3` と `/usr/bin/python3` で混在。PATH 先頭の python に pwntools が無い環境で helper が起動しない（T94 系）
- [ ] **T270**〔P2〕 `README.md:368-374` — venv の `pip install pwntools` に版固定なし。3年後には pwntools 5.x 等で API が変わり、手順どおりでは動かない（T224 は CI 側、こちらはローカル再現性）
- [ ] **T271**〔P2〕 `.github/workflows/verify.yaml:62,68,160` — `checkout@v7` / `cache@v4` / `upload-artifact@v7` の major 固定。将来の node/runtime deprecation で action が動かなくなる
- [ ] **T272**〔P2〕 `tools/check_readme.py:41-52` — `arch_counts()` が import 失敗を空 dict で握りつぶすため、pwntools が無い環境では段階数の drift を検出できない
- [ ] **T273**〔P2〕 `x64qemu.py:12` / `aarch64qemu.py:26` — `platform.machine() in ("x86_64","amd64")` / `("aarch64","arm64")`。新しいアーキ/別表記では cross 経路を誤判定する


## 48人レビュー — 第8波（exploit 可読性 / エラーハンドリング・タイムアウト / 実行時間 / CWE 対応）

第1〜7波の T48〜T273 に続く分。**まだ着手していない**。

### exploit コードの可読性

- [ ] **T274**〔P2〕 `levels_aarch64/lv11_rop_chain.py` の `run_level11()` / `levels_x64/lv05_fmt_leak.py` の `main()` / `levels_armhf/lv05_fmt_leak.py` の `run()` — 段階の入口関数名が `run_levelN` / `main` / `run` の3流儀。アーキ横断で読み比べるとき追跡コストが高い。入口名を統一する（`main()` に揃えるのが自然）
- [ ] **T275**〔P2〕 `levels_armhf/lv15_got_overwrite.py:88`（`print(MARKER.decode())`） vs `levels_aarch64/lv15_got_overwrite.py:97`（`print(out[-200:])` のみ） — 成功判定マーカーの出し方が段階ごとに違い、aarch64 Lv15 は `uid=` のコマンド出力に暗黙依存する。verify と教材の対応が読み取れない
- [ ] **T276**〔P2〕 `levels_x64/lv13_fork_canary.py:72,80,85` — `print(...)` で進行/失敗を出力。他は `log.info`/`log.failure` を使うのに、x64 Lv13/Lv04 は `print` 多用。ログレベルが意味を持たず、機械判定と可読性が下がる
- [ ] **T277**〔P2〕 `levels_x64/lv05_fmt_leak.py:58,62,64,68,73,77,93` — pty 後片付け（`p.kill(); os.close(m); return ...`）が手書きで何度も現れる。1か所の漏れがハング/偽陽性に直結する。try/finally または補助関数にまとめる
- [ ] **T278**〔P2〕 `levels_aarch64/lv21_dlresolve.py:51` / `levels_armhf/lv15_got_overwrite.py:61,67` / `levels_x64/lv17_mprotect.py:80` — 失敗時に `log.failure` を出さず `return False/None` する経路がある。silent fail になり、学習者が「なぜ落ちたか」を追えない
- [ ] **T279**〔P2〕 `levels_aarch64/lv05_fmt_leak.py:28`（`out[-300:]`）/ `lv12_fmt_write.py:47`（`out[-150:]`）/ `levels_armhf/lv20_static_syscall.py:56`（`out[-100:]`） — 出力末尾の切り出し幅が 100–300 で揺れている
- [ ] **T280**〔P2〕 `levels_aarch64/common.py` の `clean()` vs `levels_armhf/common.py` の `clean_addr()` vs `levels_x64/lv05_fmt_leak.py:49` の `BAD` + `any(...)` — 空白バイト検査が同概念なのに API 名・引数型・戻り値契約が揃っていない
- [ ] **T281**〔P2〕 `levels_x64/lv05_fmt_leak.py:53` の `m, s` と `levels_x64/lv06_read_leak.py` の `mfd` — pty の master/slave を `m`/`s` と `mfd` で呼び分けている。`master_fd`/`slave_fd` の意味名に
- [ ] **T282**〔P2〕 `levels_x64/lv05_fmt_leak.py:113`（`range(20)`）/ `levels_aarch64/lv21_dlresolve.py:70`（`221`, `222`） — 試行回数や syscall 番号が名前なしのリテラル。`MAX_ATTEMPTS` / `__NR_execve` 等の定数名がない
- [ ] **T283**〔P2〕 `levels_x64/lv15_got_overwrite.py`（main が 189 行）/ `levels_aarch64/lv21_dlresolve.py`（単一関数 80 行超） — leak / payload 構築 / 送信 / 判定が1関数に詰まっており、段階の分割点が見えない
- [ ] **T284**〔P2〕 `levels_x64/lv05_fmt_leak.py:49`（`BAD`）/ `levels_x64/lv12_fmt_write.py`（`WS`） — 空白集合の名前が `BAD` / `WS` / `PTY_BAD` で揺れている
- [ ] **T285**〔P2〕 `levels_x64/lv04_default_prot.py:41` 以降の `print(...)` 連打 — 説明用出力と判定用出力が混在し、どの行が証拠か読み取れない
- [ ] **T286**〔P2〕 `levels_aarch64/lv01_no_mitigation.py:9-10` / `lv04_default_prot.py:9-10` — 実質 `return run_simple(N)` のみの薄いラッパが多く、教材として「何をやっているか」が関数本体から読み取れない
- [ ] **T287**〔P2〕 `levels_aarch64/lv03_nx.py`（3 コメント / 62 行） vs `lv14_srop.py`（0 コメント / 81 行） — 複雑な段階でもコメント密度が低く、マジックオフセットや sigframe レイアウトの根拠がコード内に残っていない

### エラーハンドリングとタイムアウト

- [ ] **T288**〔P2〕 `levels_aarch64/common.py:50-66` — `recv_leak()` の既定 `timeout=3.0, idle=0.4`。qemu 越しで出力が遅れると空/途中データを返し、タイムアウト由来か区別できない
- [ ] **T289**〔P2〕 `levels_aarch64/lv18_pie_partial.py:23-28` — `io.recv(timeout=2)` のループ。子プロセス出力が 2 秒内に届かないと `chunk` が空になり `break`、marker を見逃して偽 FAIL
- [ ] **T290**〔P2〕 `levels_x64/lv19_fmt_read.py:35-44` / `levels_aarch64/lv19_fmt_read.py:24-28` — `recvuntil(..., timeout=3)` と `recvline(timeout=1)` がタイムアウト時に空バイトを返すだけで例外にならない。空結果が「読めなかった」と同じ扱いになり、失敗理由が消える
- [ ] **T291**〔P2〕 `levels_armhf/lv14_srop_blocked.py:30` — `subprocess.run(..., timeout=30)` を try で囲んでいない。qemu が 30 秒を超えると `TimeoutExpired` の traceback になり、FAIL メッセージが出ない
- [ ] **T292**〔P2〕 `levels_x64/lv01_shellcode.py:75` / `levels_x64/lv02_aslr.py:65` — `recvall(timeout=3)`。qemu 越しの遅延で出力を取りこぼし、偽 FAIL になりやすい
- [ ] **T293**〔P2〕 `entropy.py:74-81` — `recvline(timeout=3)` が空/非数値のとき `except ValueError: pass` で黙って捨てる。canary サンプル数が不足してもエラーにならず、エントロピー推定が過小評価される（※ entropy.py の実在は要確認）
- [ ] **T294**〔P2〕 `levels_aarch64/common.py:89-95` — `leak_fmt()` が `ValueError` で `(None, None)` を返すだけでログ無し。失敗回が黙ってリトライされ、タイムアウトとの区別もできない
- [ ] **T295**〔P2〕 `x64qemu.py:112-127` — `libc_ret_offset()` の `recvline(timeout=5)` が空の場合 `int("")` で `ValueError` に落ち、較正失敗の理由（タイムアウト vs 形式不正）が区別されない
- [ ] **T296**〔P2〕 `levels_aarch64/lv15_got_overwrite.py:40,94` — echo 捨ての `recvline(timeout=3)` が空でも続行し、後続 `recvall(timeout=4)` の結果判定が不安定
- [ ] **T297**〔P2〕 `levels_armhf/common.py:159` — `runs_code()` の `recvall(timeout=8)` が空でもそのまま `io.poll()` に進み、タイムアウトが `rc != 7` の一般失敗に埋もれる

### 実行時間

- [ ] **T298**〔P2〕 `verify.sh:52-56` — 毎回 `hello_aarch64*` を全削除して `make aarch64`。x64 は鮮度判定があるのに aarch64 だけ無条件再ビルド。実測ビルド約 10s/回、incremental 化で 10s 節約
- [ ] **T299**〔P2〕 `levels_x64/lv17_mprotect.py:59-63` — `libc_base()` を 100 回 × `time.sleep(0.05)` で待ち、最悪 5s。通常は 1–2 回で取れるので、最大 20 回 × 0.01s に落とせる
- [ ] **T300**〔P2〕 `levels_x64/lv06_read_leak.py:99-109` — `time.sleep(0.1)` ×4 + 0.3 + 0.4 固定。成功経路でも約 1.1s。`read_for` の idle を短縮すれば 0.5s 程度に
- [ ] **T301**〔P2〕 `levels_x64/lv05_fmt_leak.py:55,96,98,103` — 0.15+0.15+0.3+0.4 = 1.0s 固定
- [ ] **T302**〔P2〕 `levels_aarch64/common.py:50-61` — `recv_leak(..., idle=0.4)`。Lv6/Lv10/Lv14/Lv17 で計 11 回呼ばれ、固定 4.4s。idle を 0.1s にすると 3.3s 節約
- [ ] **T303**〔P2〕 `Makefile:342-351` — `warncheck` が 3 アーキを `make -B` で再ビルド。CI では verify のビルドと二重。成果物再利用で 30–60s 節約
- [ ] **T304**〔P2〕 `.github/workflows/verify.yaml:123-128` — armhf 検証ステップに条件が無く、両 runner で二重実行。armhf は常に qemu なので 1 runner で十分、約 1–2 min 節約
- [ ] **T305**〔P2〕 `levels_x64/lv02_aslr.py:113,131,135` — 0.15+0.3+0.5 = 0.95s 固定
- [ ] **T306**〔P2〕 `levels_x64/lv07_ret2win.py:49-56` — 0.1+0.1+0.3+0.4 = 0.9s 固定
- [ ] **T307**〔P2〕 `levels_x64/lv21_dlresolve.py:63` — 0.3s 固定
- [ ] **T308**〔P2〕 `levels_armhf/lv15_got_overwrite.py:70,75` — 0.4+0.5s + `recvrepeat(1.0)` = 1.9s 固定
- [ ] **T309**〔P2〕 `levels_x64/common.py:87-99` — `base_of()` が 50×0.02s リトライ。並列負荷時に 1s 待ち得る
- [ ] **T310**〔P2〕 `verify_x64.sh` / `verify_armhf.sh` — 段階ごとに Python プロセスを起動し pwntools import を 20 回繰り返す。`--all` 一発実行なら 6–10s 節約（ただし per-level ログ分割が必要）
- [ ] **T311**〔P2〕 `verify.sh` / `verify_x64.sh` / `verify_armhf.sh` — aarch64 だけ `timings.tsv` を出力。x64/armhf にも per-stage 時間計測を追加すると、最適化対象が実測で特定できる

### CWE / 教育上の正確さ

- [ ] **T312**〔P2〕 `README.md:189` / `hello.c:8` — `scanf("%s", buf)` の溢れを **CWE-787 だけ**に紐づけている。主バグはスタック上の線形溢れなので **CWE-121（Stack-based Buffer Overflow）** と **CWE-120（Buffer Copy without Checking Size）** を併記すべき。必要なら `scanf`/`gets` 系の危険 API として **CWE-676** も補足。`README.md:2074-2075` の参考リンクも CWE-121 を欠いている
- [ ] **T313**〔P2〕 `README.md:670,792,959` / `hello_fmt.c:24` / `hello_fmt_write.c:24` — 書式文字列段階（Lv5/Lv12/Lv19 相当）に **CWE-134（Use of Externally-Controlled Format String）** の明示がない。`%s` による任意読み出しは **CWE-125（Out-of-bounds Read）**、`%n/%hn` による任意書き込みは **CWE-123（Write-what-where）** として整理すべき
- [ ] **T314**〔P2〕 `README.md:206` — 「正しい直し方」は `scanf("%255s")` / `fgets` の有界コピーのみ。書式文字列段階に対する正解（固定書式文字列、`-Wformat-security`、`_FORTIFY_SOURCE`）が同列で示されていないため、CWE-134 の防御側が教材内で閉じていない
- [ ] **T315**〔P2〕 `README.md:246-352,2072` — Morris Worm / Code Red / SQL Slammer / Blaster / Sasser などの歴史事例に **CVE ID** が付いていない（例: Code Red CVE-2001-0500、SQL Slammer CVE-2002-0649、Blaster CVE-2003-0352、**Sasser CVE-2003-0533**、Morris Worm は CVE 以前である旨も明記）。検証可能性の観点で弱い（※当初 `CVE-2004-0206` と書いていたが、それは NetDDE の unchecked buffer で Sasser ではない。NVD が Sasser の事例として明記しているのは CVE-2003-0533）
- [ ] **T316**〔P2〕 `README.md:2074-2075` — 参考リンクの CWE が CWE-787/CWE-120 の2件に限られており、教材で実際に扱う類型（CWE-121, CWE-134, CWE-125, 必要なら CWE-123）への導線が不足
- [ ] **T317**〔P2〕 `README.md:1045` / `hello_aarch64_fmt.c:7` — 空白バイト回避の説明はあるが、「この攻撃が現実にどう悪用されるか」（サービス拒否・情報漏えい・権限昇格への接続）の対応 CVE/事例がなく、教育上の文脈づけが弱い


## 48人レビュー — 第9波（README 実行再現 / common.py 横断 / コードブロック全件 / 外部リンク）

第1〜8波の T48〜T317 に続く分。第9波は4人が実際に手を動かして確かめた。**まだ着手していない**（T318 は修正済み）。

### 実際に実行して分かったこと（再現実験・109コマンド）

- [x] **T318【済み】**〔P1〕 `README.md:1830,1882` — `#` コメントの行末に `\` を置いていたため、行継続せず次の `gcc-x86-64-linux-gnu …` が単独コマンドとして実行され `command not found`（実測）。**修正済み**（コメントを独立行にした）。T46 で僕が入れた注記が原因
- [x] **T319【済み】**〔P1〕 `README.md:1636-1647`（付録A）— `make x64` が x64 のコマンドより**後**（1650 行）にしかない。`x64/` は追跡 0 ファイルなので、clone 直後に 1636〜1647 の `./exploit_x64.py --level Lv1〜Lv7` は全部 `FileNotFoundError`。T91 は第4章の 424/509 のみ
  結果: 付録A の実行コマンド一覧を「**先に1回 `make x64`**」＋ `x64/` の生バイナリに書き換えた（`x64/` は追跡0ファイルなので、clone 直後に Lv1〜Lv7 を叩くと全部 `FileNotFoundError` だった）
- [x] **T320【済み】**〔P1〕 `README.md:691` — 引き算が合っていない。`0x7c94cba8eb40 − 0x2a601 = 0x7c94cba6453f` で、書いてある `0x7c94cb400000` にならない。さらに 585-587 の leak と base の差は `0x68eb40` で、`0x2a601` は「libc の戻り先オフセット」（1629 行）なので puts リークから引く値ではない。3つの数値が同時に成立しない
  結果: Lv5 のリーク図の算数を実測値に置き換えた（`0xe614cc62a601 − 0x2a601 = 0xe614cc600000`。以前は `0x7c94cba8eb40 − 0x2a601` が `0x7c94cb400000` にならず、puts のオフセット `0x8eb40` と混ざっていた）。あわせて `tests/test_readme_arithmetic.py` を追加し、README の `A − B = C` を全部検算（ベースはページ境界であることも固定）
- [x] **T321【済み】**〔P1〕 `README.md:861,834` — 出力例の `syscall=` が実測と 0xF ずれ（861 は `0x4011c4` だが `nm x64/hello_srop` は `0x4011c2`、834 は `0x401825`）。同じ行の `stage`/`main`/`binsh` は一致。古い `gadgets.S` のビルドに対する値
  結果: 出力例の `syscall=` を実測に合わせた（Lv20 の static は `0x401834`（nm 実測）、Lv16 は `0x4011d3`）。以前は 0xF ずれていた
- [x] **T322【済み】**〔P2〕 `README.md:1159,1222,1241,1276,1341` — aarch64 のサンプルが旧マーカーのまま（T104 の列挙漏れ5箇所）。実際は `PWNED_LIBC_AARCH64_LV10` / `PWNED_ROP_AARCH64_LV11` / `PWNED_AARCH64_LV12` / `PWNED_ROP_AARCH64_LV14` / `PWNED_ROP_AARCH64_LV16`。Lv11 と Lv14 の出力例が字面同一になる
  結果: aarch64 の出力例のマーカーを実測に合わせた（Lv1 `PWNED_AARCH64_LV1` / Lv5 `PWNED_AARCH64_LV5` / Lv6 `PWNED_AARCH64_LV6` / Lv10 `PWNED_LIBC_AARCH64_LV10` / Lv11 `PWNED_ROP_AARCH64_LV11` / Lv12 `PWNED_AARCH64_LV12 OK` / Lv14 `PWNED_ROP_AARCH64_LV14 OK` / Lv16 `PWNED_ROP_AARCH64_LV16`。Lv12 と Lv14 は実測で確認）。`tests/test_readme_markers.py` を追加し、README の識別子が実在マーカーの**厳密な接頭辞**になっていたら落ちるようにした（`_LV<n>` 形はマーカーかソースに出てくる名前であることも固定）
- [x] **T323【済み】**〔P2〕 `README.md:584-588` — `--level Lv2` のリーク出力は再現しない。`lv02_aslr.run()` は `pop_shell()` だけを呼び、リーク経路は未接続。583 行で「Lv2 はリークを使いません」と書いた4行下でリークを表示している
  結果: 「Lv2 のリーク出力」の例を Lv5 の実測（`leaked canary = 0x1e15f87c16745200` / `libc base = 0xe614cc600000`）に置き換え、Lv2 自身はリークを出さないことを明記
- [x] **T324【済み】**〔P2〕 `README.md:1874-1878` — Lv14（SROP）の出力例が Lv17 のマーカー `PWNED_MPROTECT_X64`。Lv14 の正は `SROP_EXIT_42`
  結果: x64 Lv14（SROP）の出力例を `PWNED_MPROTECT_X64`（Lv17 のマーカー）から `SROP_EXIT_42` に分けた
- [x] **T325【済み】**〔P2〕 `README.md:945` — 素の `python3 exploit_x64.py --level=Lv22`。PATH 先頭の python3 は pwn 無しで `ModuleNotFoundError`（実測）。T94 は 439/446/941 のみ
  結果: `python3 exploit_x64.py --level=Lv22` を `/usr/bin/python3` に
- [x] **T326【済み】**〔P2〕 `README.md:488-494` — 言語指定なしのフェンス（`jmp rsp` の3段説明図）。T228/T232 の列挙漏れ
  結果: `jmp rsp` の説明図2つのフェンスに `text` を付けた（言語指定なしで等幅が崩れないように）
- [x] **T327【済み】**〔P2〕 `README.md:662-663` — `console` 指定なのにコマンドが無い（純出力）。`text` が適切
  結果: `console` 指定なのにコマンドが無い純出力のブロック（Lv4 の abort 出力）を `text` に
- [x] **T328【済み】**〔P2〕 `README.md:233-236,431-433` — checksec の出力例が実物と違う。checksec 2.6.0 は 12 列（`RPATH RUNPATH Symbols FORTIFY Fortified Fortifiable FILE`）を出すが README は 4 列
  結果: checksec の出力例を実測（12列）に直した。章2の簡略4列は「見たい4列だけ抜いた簡略表示」と注記
- [x] **T329【済み】**〔P2〕 `README.md:2055` — `< payload` の `payload` がどこでも作られていない。`-L` を足しても `No such file or directory`（T99 は `-L` 欠落のみ）
  結果: D.6 の `< payload` に payload の作り方を添えた（`build_frame` と `find_gadgets` で組んでファイルに書く）。**実測: その手順で `qemu-x86_64 -L … ./x64/hello_srop < payload` が rc=42**
- [x] **T330【済み】**〔P2〕 `README.md:502-510` — `python` ブロックが貼ると NameError（`process`/`flat`/`asm`/`shellcraft` の import 無し、`find_jmp_rsp` は `lv01_shellcode.py:36` の内部ヘルパ）
  結果: `python` 抜粋に「要点だけ抜いた抜粋で、そのまま貼っても動きません（`from .common import *` が供給する。`find_jmp_rsp` は段階の内部ヘルパ）」を明記
- [ ] **T331**〔P2〕 `README.md:24` — `make verify-all` の「実測 86 秒」は `QUICK=1` の値。QUICK 無しは **4分25秒**（実測 rc=0）。限定句が無い

### common.py / expect.py 横断（構造）

- [ ] **T332**〔P2〕 `preflight(expect=None)` の契約が3アーキで違う — `levels_x64/common.py:109-110` は `if not expect: return True`（docstring にも明記）、`levels_aarch64/common.py:40` / `levels_armhf/common.py:136` は同じ引数で `for k in expect` に到達し **TypeError / AttributeError**。`tests/` に `preflight` 呼び出しが 0 件なので誰も気づかない
- [ ] **T333**〔P2〕 `exploit_aarch64.py:89` / `exploit_x64.py:59` / `exploit_armhf.py:47` — `run_level()` を裸で呼ぶ。`levels_aarch64/expect.py:31` の `ELF(...)` が投げると traceback で `--all` のループごと落ち、以降の `RESULT:` が出ない
- [ ] **T334**〔P2〕 共通層が「3つの別実装」— `common.py` の共通名は 28 関数中 `preflight` の1個だけ。リーク読み（`read_for` / `recv_leak` / なし）、tty 設定（`set_tty` / なし / なし）、空白判定（直書き / `clean_addr` / `clean`）、1回実行（手書き / `make_payload`+`runs_code` / `expect.py`）。`preflight` は x64:103-127 と aarch64:30-47 がパス解決とメッセージだけ違う25行のコピー。`resource.setrlimit` ブロックが3ファイル末尾に3重複
- [ ] **T335**〔P2〕 x64 の7ファイルが `__all__` 無し star import の暗黙再輸出に依存（`lv02/lv04/lv05/lv06/lv07/lv17/lv21` が pty/os/time/sys/subprocess を未 import で使用）。`__all__` を入れると即死する。armhf は逆に `__all__` が `context`/`subprocess` を落としているため4ファイルが個別再 import。輸出面が「未定義（x64/aarch64）」「不完全（armhf）」の二重状態
- [ ] **T336**〔P2〕 `levels_aarch64/expect.py:1` と `README.md:1711` は適用範囲を「1/4/7/8/9」と書くが、`lv02_aslr.py:8` と `lv03_nx.py:6` も `run_simple` を通る（実装は 1,2,3,4,7,8,9）。Lv8 の判定は `expect.py:44`（`len=255` と rc のみ）/ `levels_x64/lv08_safe.py:34`（最長≤255・総和・rc・対照）/ `levels_armhf/lv08_safe.py:25`（文字列のみ）で3段階の厳しさ
- [ ] **T337**〔P2〕 同じ6行の IO 定型（`spawn → sendline → shutdown → recvall(timeout) → poll → close`）が47箇所に手書き。`recvall` の timeout が 6 種（8×18 / 5×14 / 6×8 / 4×4 / 3×2 / 10×1）。遅いホストで LvX だけ落ちる種
- [ ] **T338**〔P2〕 例外処理の置き場所が3流儀（x64 11/21 がレベル内 try、aarch64 3/22、armhf 6/22）。`find_gadget` の `RuntimeError` はレベルで捕まえず CLI まで抜ける
- [ ] **T339**〔P2〕 `levels_x64/` の13ファイルで module docstring が死んでいる（1行目が `"""exploit_fmt.py の段階。"""`、本来の説明は `# -*- coding` の後ろに式文として置かれ `help()` から見えない）。lv02, lv04, lv06, lv07, lv13, lv15, lv16, lv17, lv18, lv19, lv20, lv21
- [ ] **T340**〔P2〕 tty 設定が3流儀 — `set_tty`（呼び出し0）、`set_tty_canonical`（4ファイル）、`lv04_default_prot.py:50-54` だけ `openpty`+`termios` 直書き
- [ ] **T341**〔P2〕 import の作法 — `levels_armhf/common.py:14` だけ「文 → import」の順、`context` 初期化が3流儀（`context.clear(arch,os,log_level)` / 属性2回代入 / `context.clear(arch,os)`）、`levels_aarch64/common.py:6,8` の `fmtpayload`/`PIPE`/`p16` はどこからも参照なし

### 外部リンク・出典

- [ ] **T342**〔P2〕 `README.md:2080`（＋282）— PaX の Wikipedia リンクが `Executable-space protection#PaX` へ merge 済み（200 だが転送）。転送先には「NX エミュレーション」しかなく、282 の「ASLR の先駆け」を裏づける記述が無い。切れていないのでリンクチェッカでは拾えない種類のズレ
- [ ] **T343**〔P2〕 `README.md:308` — CFG の初出が 1 年ずれ。一次情報は Windows 8.1 Update 3（KB3000850, 2014-11）で、8.1 RTM では無効。行の年代（2012-13）と矛盾
- [ ] **T344**〔P2〕 `README.md:2079` — `http://phrack.org/...` が http のまま（https でも 200 を確認）。他の15本は https。269 の byline「Aleph One」は Phrack 索引表記「Aleph1」
- [ ] **T345**〔P2〕 `README.md:1897` — 「gcc と libc6-dev-arm64-cross が同リリース」が曖昧。gcc は `4:15.2.0-5ubuntu1`、libc は `2.43-2ubuntu2cross1`。「同じ resolute にある」に直すのが安全
- 記録: 外部 URL 16本は**全部 200**。CWE-787/120 の表記、docs.pwntools.com、ROPgadget、ropper、pwndbg、Morris worm、CFI、Windows NT、XNU、glibc の `dl-trampoline.S` の reloc_arg 計算は原典と一致


## 48人レビュー — 第10波（陰性対照 / CVE 対応 / 日本語 / 検索性）

第1〜9波の T48〜T345 に続く分。**まだ着手していない**（T346 は修正済み）。

### 陰性対照（negative control）

- [ ] **T347**〔P2〕 `levels_armhf/common.py:151-165` / `lv02_pie_contrast.py:28-31` / `lv03_nx_contrast.py:25-28` — `runs_code` が `rc != 7` を全部「止まった」と扱う。実測で `hello_armhf_safe` は rc=0（正常終了）でも False、`hello_armhf_nx` は -11 で False。つまり「scanf が入力を切って普通に終わった」「タイムアウト」「SIGABRT」も PIE/NX が効いた証拠になる。aarch64（`lv03_nx.py:52` の `st == -11 and not marker_in`）と同じ形にすべき
- [ ] **T348**〔P2〕 `levels_aarch64/lv15_got_overwrite.py:47-48,109-113` — Full RELRO の対照が fail-open。対照は「シェルが取れなかった」だけで合格するので、リーク解釈の失敗・ペイロード長 >256・空白混入で**一度も書き込みを試さずに**合格し得る。3値（未試行／書いて SIGSEGV／突破）を返し `st == -11` を要求
- [ ] **T349**〔P2〕 `README.md:1540-1541` vs `levels_x64/lv02_aslr.py:51-75` / `lv03_nx.py:13-14` — x64 には PIE/NX の陰性対照が無いのに、README の対応表が「対照あり」と書く。`registry.py:28` の desc も「NX の対照＋その答え」だが実装は答えのみ
- [ ] **T350**〔P2〕 `levels_aarch64/lv02_aslr.py:10-48` — PIE の対照であって ASLR の対照ではない（固定 0x400e4c を PIE 版に撃って SIGSEGV を見るだけ）。実測ではベースは 4/4 変化するが、それは段階の外の観測。armhf は「PIE の効果であって ASLR ではない」と明記済みで非対称
- [ ] **T351**〔P2〕 `levels_aarch64/expect.py:88-94` / `levels_armhf/lv04_default_defenses.py:38-49` / `levels_x64/lv04_default_prot.py:36-71` — 文言は「Canary/PIE/NX/RELRO で届かない」だが観測は canary abort のみ。canary を外した1フラグ差ビルドで「次に何が止めるか」を見せるか、主張を限定する
- [ ] **T352**〔P2〕 `levels_aarch64/lv22_fortify.py:52-66` / `levels_x64/lv22_fortify.py:53-67` / `levels_armhf/lv22_fortify.py:47-58` — Lv22 に非 FORTIFY の A/B が無い。同じ入力が `hello_*_fmt` でそのメッセージを出さないことを1ショット足せば因果を言い切れる（armhf は追加ビルド不要）
- [ ] **T353**〔P2〕 `levels_aarch64/expect.py:33-48,50-59` / `levels_armhf/lv08_safe.py:16-32` / `lv09_global.py:18-33` — Lv8/Lv9 に対照ビルドが無い（x64 は canary 付き `hello` に同じ 300B を流して abort を見ている）。aarch64 Lv9 は `rc == 0` だけで「溢れた」ことすら判定していない
- [ ] **T354**〔P2〕 `levels_x64/lv15_got_overwrite.py:112-118` — 対照が `"uid=" not in out` のみで rc を検査していない。`README.md:788` は「対照は rc=-11 で 10/10」と書くがコードは見ていない
- [ ] **T355**〔P2〕 `levels_armhf/lv04_default_defenses.py:38-49` — abort をメッセージだけで判定（`rc == -6` を見ていない）
- [ ] **T356**〔P2〕 `levels_x64/lv04_default_prot.py:84` — 台帳 marker「シェルには到達できない」を `if ok:` の外で出している。marker 単体では制御になっていない
- [ ] **T357**〔P2〕 `levels_aarch64/lv17_mprotect.py:28-68` / `levels_x64/lv17_mprotect.py` — mprotect を呼ばない対照が無い。armhf（`lv17_mprotect.py:57-67` が `rc == -11` を要求）が模範
- [ ] **T358**〔P2〕 `README.md:1325` — 「armhf の Lv11 と同じ切り分け」が誤り。armhf Lv11 は ROP チェーン、Full RELRO は静的テスト（`tests/test_relro_control.py:59-61`）
- [ ] **T359**〔P2〕 `levels_armhf/lv21_dlresolve_blocked.py:67-70` — SKIP の根拠が `MIN_GAP = 0x1fcd4`（130KB）だけでは足りない（2^31 より十分小さい）。`built is None` と SIGSEGV のどちらを根拠にするか書き分け、機序を再導出

### CVE 対応

- [ ] **T360**〔P2〕 README 全体 — **CVE の引用が 0 件**（全 2084 行、リポジトリ全体でも 0）。CWE は 3 箇所（787×2、120×1）のみ。段階 ↔ 実例の対応表を `README.md:1574` の後（3アーキ対応表の後）に追加する。**CVE が立つのは書式文字列と古典スタック溢れの2クラスだけ**で、残りは「代表 CVE なし＋手法論文」と書く列が必要（無理に貼ると誤りになる）
- [ ] **T361**〔P2〕 `TASKS.md` の T315 — **Sasser の CVE が誤り**。T315 は `CVE-2004-0206` と書いたが、これは NetDDE の unchecked buffer。Sasser は **CVE-2003-0533**（NVD が "as exploited by the Sasser worm" と明記）。他の3件（Code Red=CVE-2001-0500、Slammer=CVE-2002-0649、Blaster=CVE-2003-0352）は一致。**T315 をそのまま実装すると README に誤情報が入る**
- [ ] **T362**〔P2〕 `README.md:871-891,1415-1440,2071-2083` — ret2dlresolve に原典（Nergal, Phrack 58 §5, 2001-12-28）への帰属が無い。CVE ではなく論文を引く段階
- [ ] **T363**〔P2〕 `README.md:1265-1310,2036-2069` — SROP に原論文（Bosman & Bos, IEEE S&P 2014, DOI 10.1109/SP.2014.23）が無い
- [ ] **T364**〔P2〕 `README.md:2079` — Morris Worm の出典を Wikipedia から RFC 1135 へ（主張自体は正確なので格上げ）
- 記録: CVE-2015-7547（glibc `getaddrinfo`）はクラスの実例として引用可だが、**「実悪用あり」とは書けない**（glibc 告知が「この脆弱性を使った既知の攻撃は無い」と明記）

### 日本語

- [ ] **T365**〔P3〕 `README.md:456` — 「aarch64 では同じ手順が**そのままは**通りません」→「そのまま**では**」。全 2084 行で唯一の同型
- [ ] **T366**〔P3〕 `README.md:264` — 「W^X（**書込**と実行の排他）」→「書き込み」。`書き込` 80 回に対し `書込` はこの1回だけ
- [ ] **T367**〔P3〕 `README.md:31,84,227,1529` vs `:57,1399,2040` — `しだい`/`次第` が 4:4。31 と 57 は同型構文が 26 行差で割れている。見出し `1529` と目次 `84` は同時に直す
- [ ] **T368**〔P3〕 敬体／常体が章単位で反転（第0〜4章・第6章は敬体、**第5章と付録B/D は常体**。第5章は敬体2/常体19）。段落内混在が `:910` / `:545` / `:987` の3箇所
- [ ] **T369**〔P3〕 戻り先の呼称が3系統（`戻り先` 48 / `リターンアドレス` 24 / `戻りアドレス` 1）。定義は `:94-96` で「リターンアドレス」なのに以降は `戻り先` が主。レベル1節は同一節内で 7:3 に割れている
- [ ] **T370**〔P3〕 `canary`/`カナリア` の混在（見出し `:893,1249` も）。`levels_x64/lv06_read_leak.py:64` は「**カナリア leak**: …を**漏らす**」で1行に和英と和語が三重
- [ ] **T371**〔P3〕 `levels_x64/lv04_default_prot.py:85` — 「(real な leak 口 = …」は英形容詞＋「な」＋英語名詞。ユーザー向けログなので目立つ
- [ ] **T372**〔P3〕 数字＋助数詞の空白が不統一（`8 バイト` 28 / `8バイト` 1、`1 回目` 6 / `1回目` 18、`2 段目` 14 / `2段目` 21）
- [ ] **T373**〔P3〕 `levels_x64/lv01_shellcode.py:27,66` — `保存RBP` だけ空白無し（他は `保存 RIP` 28 / `保存 rbp` 17）
- [ ] **T374**〔P3〕 段階番号の表記が3系統（`レベル N` 72 / `LvN` 519 / `L1:`〜`L6` 10）。`L1` は CLI が受け付けない存在しない識別子（`:1633-1641,1689-1693`）
- [ ] **T375**〔P3〕 全角／半角括弧の混在（同一ファイル内で割れている例: `lv05_fmt_leak.py:121` vs `:36,47,50`、`lv02_aslr.py:44,49,85` vs `:61`、`Makefile:33,46,58` vs `:67,70,73`）
- [ ] **T376**〔P3〕 `。）` が5箇所だけ（`:218,333,418,466,736`）。他253箇所は `）。`
- [ ] **T377**〔P3〕 「載る」「爆発する」の比喩が不自然（`gadgets_armhf.S:51`、`hello_aarch64_pivot.c:36`、`README.md:448`）
- [ ] **T378**〔P3〕 `エクスプロイト` が1回だけ（`levels_x64/lv01_shellcode.py:7`）。他は 154 回 `exploit`／「攻撃コード」
- [ ] **T379**〔P3〕 `README.md:1312` — リンクの表示文が `hello_aarch64_fmt_lazy` なのに href が `./Makefile`。`make lint` はファイル存在しか見ないので通る

### 検索性

- [x] **T346**〔P2〕 `README.md:82` — 第4章の目次リンクが GitHub 上で死んでいる。実アンカーは `#4-x86_64-を攻略するlv1lv22lv10-...`（`・` が落ちる）だが href は `・` を残していた。原因は `tools/check_readme.py:36-41` の `slug()` が U+30FB を保持するのに GitHub は削除するため。**修正済み**（slug から 30FB だけ除外、README の href も修正。`make lint` 緑、`test_readme_counts.py` 11 passed）
- [x] **T380【済み】**〔P1〕 `tools/check_readme.py:119` — フェンス内の `#` 行を見出しとして数えている（`README:238,389,1632,1638,1643` のシェルコメント5行が slug 集合に入り、実見出し85+幻5=90）。死んだリンクがシェルコメントの slug に当たって偽 PASS し得る
  結果: 見出しの抽出をフェンス対応にした（`headings_of()`）。実測で 92 → 87（GitHub の実 id 数と一致）。幻の見出しに当たって死んだリンクが偽 PASS する余地が消えた
- [ ] **T381**〔P2〕 `README.md:1011-1510` — 第5章 29 節に入口が1本も無い（`](#5` が 0）。`:1015` の散文「Lv11〜Lv21 は 5.16〜5.26」でしか辿れず、`:1441` の 5.27 対応表は左列（x64）にしかリンクが無い
- [ ] **T382**〔P2〕 `README.md:847,893,1265,1381` — 節番号と段階番号の衝突（5.19 = Lv14、Lv19 = 5.24）。第4章の「レベル 10」（= Lv16）と `Lv10`（欠番）も同型
- [ ] **T383**〔P2〕 `README.md:423-990,1458-1467` — アンカーが日本語見出し文言に完全依存（36 本中 30 本、最長 61 文字）。見出しを1字直すと最大3箇所の修正が要る（`49e77fa` で22節分が一斉に移動した実績）
- [ ] **T384**〔P2〕 `README.md:398` — 第4章見出し「Lv1〜Lv22」だが節は16（Lv1–6, 11–13, 15, 16, 18–22）。Lv14 は D.6 だけ、Lv17 は D.1 の箇条書きだけ
- [ ] **T385**〔P2〕 `README.md:2036` — SROP の本文が「実行環境をまたぐ」付録Dの中。grep の初着地は `:60,68` の状態箇条書きで定義でも手順でもない
- [ ] **T386**〔P2〕 `README.md:1762-1822` — 付録C は 50 項目・小見出し0・「正体」14/50。症状から引く索引になっていない（SROP だけで5項目が離れて散る）
- [ ] **T387**〔P2〕 `README.md:36-54,403-412,1441-1467,1531-1560` — 対応表が4つ、列の意味がそれぞれ違う。Lv17 の説明を探すのに4表＋付録B を巡回する
- [ ] **T388**〔P2〕 `README.md:1575-1589` — 「入口は3つある」の表が9行（verify-native / verify-all / --quick / --repeat / stress / clone-check / list / list-by-arch / tools）
- [ ] **T389**〔P2〕 `README.md:75-76` vs `:14,29` — 目次の順序が本文と逆（目次は「学べること→5分で試す」、本文は逆）。目次自体も `:73`（2節の後）にある
- [ ] **T390**〔P2〕 `README.md:25` vs `:360-364` — 依存パッケージ一覧が2つで内容が違う（`:25` は `qemu-user` を含み `gdb`/`ropgadget` を欠く、`:360` は逆）
- [ ] **T391**〔P2〕 `README.md:128-155` — 用語集が序盤3節だけで、RELRO/SROP/ret2dlresolve/pivot/FORTIFY/ret2libc を引けない


## 48人レビュー — 第11波（テストの盲点 / 段階追加の手数 / 緩和策と成果物 / 時間劣化）

第1〜10波の T48〜T391 に続く分。**まだ着手していない**。

### リントは緑だが実際は壊れている

- [x] **T392【済み】**〔P1〕 `tools/check_readme.py:34-41` — `slug()` の正解が GitHub と一致することを誰も見ていない（`tests/test_readme_ladder.py:46-48` は同じ関数を同じ README に通すだけで、判定器＝被判定器）。GitHub の実レンダリング85 id と突き合わせると**見出し3本で不一致**: `README.md:438,468,498` の `①②③`（Python の `\w` は通すが GitHub は落とす）。T346 は `・` の個別例で、これは別の穴
  結果: GitHub の実レンダリングから id を10件採取して golden fixture にした（`tests/test_lint_metatests.py`）。① は落ちる・`・` は落ちる・`（）` は落ちる・空白は `-` になる、を固定。id の重複検査も追加
- [x] **T393【済み】**〔P1〕 `tools/check_readme.py` の `main()` に**メタテストが無い**（`grep -rn check_readme tests/` は import 2箇所のみ）。TOC アンカーを1本壊すと lint は `EXIT=1` になるが readme 系テストは 16 passed。verify は T2、verify_all.sh は T35 でメタテスト済みなのに、**最初に走るゲートの lint だけ抜けている**
  結果: `main()` を `(readme, root)` で差し替え可能にし、メタテスト7件を追加（健全で 0 / アンカー1本・ファイルリンク1本・段階数・目次欠落でそれぞれ 1）。壊した箇所が出力に出ることも固定
- [x] **T394【済み】**〔P1〕 `tools/check_readme.py:161-164,176` — 目次から章を落としても `目次に無い章 1 件（警告）` を print するだけで **EXIT=0**（`missing` が戻り値に入っていない）。章が目次から消える退行は CI で検出不能
  結果: 目次の欠落を「警告」から失敗に変えた（戻り値に `missing` を入れた）。章を1つ落としても EXIT=0 だった穴が塞がった

### 結合テストの欠如

- [x] **T395【済み】**〔P1〕 `.github/workflows/verify.yaml` を読むテストが 0 件（`grep -rn yaml tests/` = 0）。CI が呼ぶ入口は全部「文字列の約束」: `make lint`/`make test`/`make verify-native`、`./verify_x64.sh`、`SKIP_LEVELS: "14"`、artifact の `/tmp/hello-verify-*`。YAML をパースして Makefile のターゲット実在・verify スクリプト実在・`SKIP_LEVELS` と registry の一致・artifact path と LOGDIR 命名の一致を固定する
  結果: `tests/test_ci_workflow.py` を追加（8件）。YAML を読んで `make <target>` の実在・`./verify_*.sh` の実在と実行ビット・SKIP_LEVELS の妥当性と `--assert-skips`・artifact の path が各 LOGDIR を拾えること・QUICK が push で 1 / 夜間で 0・timeout と concurrency を固定
- [x] **T396【済み】**〔P1〕 `Makefile:355-359` — shellcheck が無ければ「スキップ」して成功扱い（fail-open）。CI は shellcheck を apt に入れておらず（`verify.yaml:82-87` に無い）ランナー同梱の 0.9.0 に依存、手元は 0.11.0。**同じ「lint 緑」が別のルール集合**を意味する
  結果: `tools/check_shell.sh` に切り出して **shellcheck が無ければ失敗**するようにした（fail-open をやめた）。走ったときは `shellcheck: 0 件（版）` を出す。workflow の apt に shellcheck を明示（ランナー任せにしない）。テスト3件（PATH から外すと失敗・契約行が出る・Makefile が直接持たない）
- [x] **T397【済み】**〔P1〕 `make test` がビルド非依存 — クリーン clone で **283 passed / 12 skipped**、手元は 295 passed / 0 skip。同じコマンドで守備範囲が12件違う。CI で skip が出ないのは `warncheck` が先にある偶然で、順序を固定するテストが無い
  結果: `make test` が成果物の欠落を名指しするようにし（黙って守備範囲を縮めない）、ビルド込みの `make test-full` を追加。`tests/test_artifact_skips.py` が「ビルド済みなら成果物が要るテストは 1 件も skip しない」を固定（未ビルド側の分岐もテスト）

### テストの判定が緩い

- [ ] **T398**〔P2〕 `tests/test_readme_chapter5.py:26-37` — 全見出しを連結して `\bLvN\b` を探すだけ。1つの節見出しに「Lv22 と対比」と書けば Lv22 の節を消しても緑。節と段階の1:1、5.27 対応表との一致は未検査
- [ ] **T399**〔P2〕 `tests/test_readme_files.py:35-38` — ファイル名の部分文字列一致のみ（`n not in readme`）。フェンス内・文中の1回の言及で通る（`entropy.py` は `README.md:1477` の1言及のみ）
- [ ] **T400**〔P2〕 `tests/test_levels_x64_wiring.py:14-15` — `sorted(ORDER) == sorted(LEVELS)` だけなので**任意の順列で緑**。ORDER は `--all` と `make list` の実行順そのもの。aarch64/armhf は明示リストで固定しており非対称
- [ ] **T401**〔P2〕 `entropy.py` / `entropy_aarch64.py` にテストが 0 件（README:1477-1501 が実測値を載せているのに import も実行もされない。`--arch` 分岐が壊れても数値が反証不能）

### 段階を1つ追加する手数（引き継ぎ）

- [ ] **T402【済み・実測を更新】** 段階追加の最小構成は **5ファイル**（新 module / `registry.py` / `lessons.py:19-38` / `tests/test_levels_wiring.py:16` の `range(1,23)` / `verify.sh:62` の `seq 1 22`）。module と registry だけ足すと**5テストが落ちる**（実測）。実行・ドキュメントまで通すと **9〜11ファイル / 15〜20箇所**（Makefile の変数・規則・`AARCH64_BINS`、`.gitignore`、C 題材、README の新節・5.27表・6章表・段階数5箇所・付録B）。**2026-11-17 に Lv23 を実際に足して確定: 24ファイル / +584 行**（内訳は下の「Lv23 を足した記録」）
- [ ] **T403**〔P2〕 `tests/test_lessons.py:48` の `assert len(gaps()) == 0` により、**単一アーキの段階追加が原理的にできない**（`{"aarch64":"Lv23","x64":None,"armhf":None}` を足すと `['x64','armhf']` で落ちる。実測）。「1段階足す」は3アーキ分（SKIP スタブ込み）かテスト修正の二択
- [x] **T404【済み】** `README.md:1709` — 「段階を足すときは実装モジュールと `registry.py` の2か所（取りこぼしは `test_levels_wiring.py` が捕まえる）」は**実測と違う**。**2026-11-17 に実測つきの手順（触る場所の一覧と、取りこぼしを捕まえるテスト）に書き換えた**
- [ ] **T405**〔P2〕 5.27 対応表（`README.md:1441-1473`）を読むコードが 0 件（`grep -rn 'バイナリ | 実測結果' tests/ tools/` = 0）。段階を足し忘れても `make test` も `make lint` も緑
- [ ] **T406**〔P2〕 `README.md:1469` の「レベル1〜6 → Lv1〜Lv6 …」の全対応段落が無検査。x64 に1段階足すと必ず古くなる
- [ ] **T407**〔P2〕 registry ↔ Makefile の突き合わせが未検査。`registry` の `binary` が `AARCH64_BINS` に無いと `make aarch64` は成功し、`make verify` の preflight で初めて FAIL する
- [ ] **T408**〔P2〕 `levels_aarch64/__init__.py:3`（「Lv1 … Lv21」）/ `exploit_aarch64.py:5-25`（`--level 21` で終わり Lv22 が無い）— 段階一覧を持つ docstring が既に腐っており、新段階を足す人がここを雛形にする
- [ ] **T409**〔P2〕 推奨: `tools/add_stage.py`（registry から module/verify/Makefile/.gitignore/README の雛形と検査を出す）を作る。**2026-11-17 時点で未着手**（README は実測手順に書き換えたが、雛形生成のツールはまだ無い）

### 緩和策と成果物の突き合わせ（実測）

- 記録: registry の `expect` と実バイナリは **65段階 × 5キーで不一致 0**（checksec と readelf の両方、HEAD からの再ビルドでも 0）。Lv15 の3本は `printf@got` が RELRO 外（aarch64 `0x20030` vs 終端 `0x20000` など）で実際に書けることも確認。FORTIFY は Lv22 の3本だけ `__printf_chk` を import
- [x] **T410【済み】**〔P1〕 `levels_armhf/registry.py:95` / `Makefile:159` vs `README.md:1547` — armhf Lv9 だけ canary が付いている（`-fstack-protector-all`、実測で `__stack_chk_fail`）。README は「グローバル配列にはカナリアが付かない」を3アーキ共通の行として掲げ、aarch64/x64 は expect も実測も `canary:no`。armhf 列だけ主張と成果物が食い違う
- [ ] **T411**〔P2〕 静的リンク3本で FORTIFY の見え方がツール依存（readelf は libc.a の `__memcpy_chk` を拾って yes、checksec は no）。`levels_armhf/common.py:91` の `elf_facts` は `__printf_chk` 限定なので今は無害だが、判定条件を `__printf_chk` に固定すべき

### 時間と共に劣化する

- [x] **T412【済み】**〔P1〕 `verify.sh:111,124-134` ほか — 確率系を **10/10 完全成功**で要求。1run の失敗率 0.1% でも夜間緑は 80%（約5夜に1回赤）、0.5% で 33%、1% で 11%。22グループあるので、**0 許容のしきい値は数ヶ月で必ず破れる**（T49 の 9/10 はこの機構の実例）
  結果: 合格線を 10/10 固定から `MIN_OK`（既定 9/10）に変更。0 許容は数ヶ月で必ず破れる（1run 0.1% でも夜間緑は 80%）ので、「フレークを握りつぶす」のではなく「証拠を残して 1 回は許す」にした。夜間で厳しく見るときは `MIN_OK=10`
- [x] **T413【済み】**〔P1〕 `.github/workflows/verify.yaml:16-17` — 公開リポジトリは**60日間リポジトリ活動が無いと scheduled workflow が自動無効化**される（GitHub Docs）。再有効化は cron 文字列の変更コミットか手動のみで、通常の push では戻らない。夜間だけが `QUICK=0` なので、停止＝10回集計と `--repeat 2` の証拠が消える。cache も7日未使用で evict され、再開初回は「apt だけで14分」に戻る
  結果: README の CI 節に注記を追加（公開リポジトリは60日で scheduled が無効化され、**通常の push では戻らない**。`gh workflow enable verify` か cron 行を触るコミット。確認は `gh workflow list --all` の `verify` が `active` か。実測: いま `verify  active  390612820`）
- [ ] **T414**〔P2〕 `verify.sh:84,127,143` / `verify_x64.sh:72,101,162` / `verify_armhf.sh:64,113`（120s）、`:133`（180s） — 段階ごとの固定 wall-clock 上限。この箱の実測の写経で、**余裕度の定義が無い**（armhf Lv8 は実測2〜3秒に対し180秒＝60〜90倍）。ランナーの負荷が変わると偽 FAIL
- [ ] **T415**〔P2〕 `verify.yaml:91-97` / `:6,50-53` — `ubuntu-26.04` ラベルはツールチェーン版を固定しない。版は echo するだけで照合せず、期待値表は現行 gcc/glibc のスナップショット。**ドリフト検知ゲートが無い**（`dependabot.yml` も無い）
- [ ] **T416**〔P2〕 `verify.sh:82,93` / `verify.yaml:156,165` — `timings.tsv` を書くが**読むコードがゼロ**。整数秒なので 0〜1秒に潰れ、120s 上限への接近を検知できない
- [ ] **T417**〔P2〕 `README.md:1603-1604,1612` — 「281秒/99秒/304→23秒」「2026-10-22〜10-29 の8日連続 success」は絶対値と日付の主張で、`readme_facts`（バイナリ由来）も `check_readme`（段階数・リンク）も見ない。日付は翌日から陳腐化する


## 48人レビュー — 第12波（教材の正確さ / コードレビュー / 用語 / CI とローカルの差）

48人の最終波。T48〜T417 に続く。**→ 済み** はこの波で同時に直したもの。

### 教材の技術的正確さ

- [x] **T418【済み】**〔P1〕 `README.md:148-152,666-667,723` — 「リークが無ければ（カナリア・NX・PIE・ASLR を）一枚も剥がせない」は誤り。**(a) NX は情報漏えいでは剥がれない**（迂回するのはコード再利用で、リークは飛び先解決の都合）。aarch64 Lv3 自身が「.text の固定ガジェットなので NX 無関係」で leak なしに通っている。**(b) リーク不要の突破が同じ教材に4つある**: Lv13 fork canary 総当たり、Lv18 部分書き換え、Lv21 ret2dlresolve、Lv7 ret2win。§0 の一般則が本文と矛盾するので「リークは最も一般的な突破口だが必須ではない」に弱める
  結果: 本文3か所（§0 の 🔑 / Lv4 / Lv5）を「リークは最も一般的な突破口だが必須ではない」に弱め、リークを使わない4段階（Lv7/Lv13/Lv18/Lv21）と「NX はリークでは外れない」を併記
- [x] **T419【済み】**〔P1〕 `README.md:1490` — 総当たりの算数が3〜4桁ずれ。「2^33 ページ、1秒に100万回でも年単位」→ 実際は **2.4時間**（年単位になるのは約270回/秒以下）。併せて `:1481` の「ページ換算レンジ」は200サンプルの min–max 幅でエントロピーではなく、上限がサンプル数で決まる
  結果: `2^33 / 10^6 = 8590 秒（≒2.4時間）` を明記し、「非現実的なのは桁ではなく1回あたりのコスト」に直した。`ページ換算レンジ` はエントロピーではなくサンプルの最大−最小であることも追記
- [x] **T420【済み】**〔P1〕 `README.md:957,1524` — 位置指定引数の「1 ずれる」の機序が**逆向きに誤り**。主張は「glibc の位置指定は書式自身を数に入れる」。実測では `hello_aarch64_fmt` で **41個目の `%p` と `%41$p` が同値**（`0xacf2d4a28ea7b700`）、`hello_fmt` でも 39個目 = `%39$p`。本当の差は**ビルド差**（`-O1` の `hello_fmt_fortify`=38番目、`-O0` の `hello_fmt`=39番目、aarch64 fortify=40、aarch64 -O0=41）。別バイナリの2つの測定を「同じ引数の別表記」として比べていた
  結果: 同一プロセスで実測（`%41$p` == 41番目の `%p`、`%39$p` == 39番目）→「glibc が書式自身を数に入れる」は誤り。40/41・38/39 の差は -O1（FORTIFY）と -O0 のフレーム差。README 2か所とコードのコメント2本を訂正
- [x] **T421【済み】**〔P1〕 `README.md:1200,995` — 「カナリアはスタックの配列専用」は既定ビルドで偽。実測（`-O0`、`fs:0x28`）: `-fstack-protector`=char 配列のみ／**`-strong`（Ubuntu 既定）=アドレスを取ったスカラも対象**／`-all`=全関数。`:284` で自ら「distro は `-strong` を既定化」と書いているのに `:1200` は断定。結論（グローバル配列に付かない）は正しいが**理由が違う**（フレームを守るので隣接グローバルは対象外）
  結果: 「カナリアは配列専用」を訂正（カナリアはフレームの戻り先を守る仕組み）。この箱で実測した3段階の表を追加: `-fstack-protector`=配列のみ / `-strong`（Ubuntu 既定）=配列＋アドレスを取ったスカラ / `-all`=全関数
- [x] **T422【済み】**〔P1〕 `README.md:134-136,1169` — PIE と ASLR の混同。`:134` は PIE が「配置を毎回ランダム化」と書くがランダム化はカーネル ASLR の仕事、`:135` の ASLR 行は実行ファイルを含めていない。`:1169` の見出し「ASLR が効くのは PIE のときだけ」は一般には偽（PIE でなくてもスタック・libc・heap は動く。Lv2/Lv13 の成立自体がそれ）
  結果: 用語集の PIE / ASLR を役割分担で書き直し（配置をランダム化するのは ASLR、PIE は位置独立にするだけ）。5.13 の見出しを「固定アドレスを殺しているのは PIE（ASLR ではない）」に直し、「ASLR は Non-PIE でもスタック・libc・ヒープを動かす」を追記
- [x] **T423【済み】**〔P1〕 `README.md:954-956,1525` — FORTIFY の効果範囲を断定しすぎ。`__printf_chk` の `%n` 検査は**書式文字列が書き込み可能領域にあるとき**だけ。実測（`-O1 -D_FORTIFY_SOURCE=2`）: `.rodata` の書式 `printf("A%n", &x)` は **x=1・abort せず**、スタック上の書式だけ `*** %n in writable segments detected ***`。また FORTIFY は溢れ自体は止めない（Lv22 は canary 併用なので、止めたのがどちらか切り分けられない）
  結果: 「`%n` が止まるのは書式が書き込み可能なメモリにあるときだけ」を明記（実測: `.rodata` の `printf("A%n", &x)` は x=1・rc=0 で通る、スタックの書式は abort）。FORTIFY は溢れ自体は止めないことも追記
- [x] **T424【済み】**〔P1〕 `README.md:337` — 「保存 LR を溢れで上書きできる点は x86 と同じ」が自著の実測と矛盾。`stp x29,x30,[sp,#-272]!` では保存ペアは**バッファより低い**アドレスで、同一関数内の上方向溢れでは届かない（`:456-465` と `:1029` が正しくそう書いている）
  結果: 「保存 LR を溢れで上書きできる点は x86 と同じ」を訂正（`stp x29,x30,[sp,#-272]!` では保存 x30 が buf より下。同じ関数内の上方向の溢れでは届かない）
- [x] **T425【済み】**〔P2〕 `README.md:30,417` — 「1個の同じバグ」「ソースには一切手を加えず」は Lv5 以降で崩れる（`printf(buf)`, `read`, global, `win` と題材が変わる）。緩和策だけを変えた対比ではなく**脆弱性クラスを変えている**ので、「緩和策しだいで結果が変わる」の結論が交絡する
  結果: 「1個の同じバグ」を「1つの出発点」に直し、途中からはバグの種類も差し替わること（緩和策の対比とバグ種類の対比を混ぜない）を明記。レベル1〜4 はソース無変更、レベル5 以降はバグ差し替え、と書き分けた
- [x] **T426【済み】**〔P2〕 `README.md:1347,1360` — 「NX は実行時に外せる」が mprotect(PROT_EXEC) の拒否環境（PaX MPROTECT、SELinux execmem）を無視。同じ README の `:282,331` でそれらを挙げている
  結果: 「NX は実行時に外せる」に条件を追加（PaX MPROTECT / SELinux execmem / Hardened Runtime のように `mprotect(PROT_EXEC)` を拒否する環境では外せない）
- [x] **T427【済み】**〔P2〕 `README.md:768` vs `:1321` — 「`system` は6バイト値なので2バイトずつ」→ 3回のはずが「4回」。実装は `halves_of(value, 4)` で4回（上位2バイトを0で上書き）。aarch64 Lv15 は「3ハーフワード」で不統一
  結果: `%hn` の回数を実装に合わせた（6バイト値でも 4 ハーフワードで書き、上位2バイトは 0 を書く）
- [x] **T428【済み】**〔P2〕 `README.md:1956` — アーキ間のオフセット比較が別段階・別目的の数値を混ぜている（72 は Lv13/Lv18 の fork 用 saved RIP、272 は Lv11 のシェルコード開始位置）。Lv1 の対応値は x64=264 / aarch64=264
  結果: 別段階の値を並べていた箇所を訂正（x64 Lv1 は 264 / aarch64 Lv1 も 264。72 は Lv13/Lv18 の fork 題材の buf→canary、272 は Lv11 の read 版の戻り先）

### コードレビュー（他人のコードとして）

- [x] **T429【済み】** `levels_armhf/common.py:69,90,118` / `lv21_dlresolve_blocked.py:24` — `subprocess.run` に **timeout が無かった**（aarch64 と x64 は `timeout=20`）。cross ツールが固まると preflight が無期限に待ち、外側の `timeout 120` だけが発火して「段階が落ちた」形になり理由が消える。`elf_facts` は preflight 1回で readelf を5回起動するので待たされる確率も5倍。**timeout=20 を追加し、checksec は `TimeoutExpired` を捕まえて readelf に落とす**ようにした
- [ ] **T430**〔P2〕 `levels_armhf/lv14_srop_blocked.py:29-30` — ここだけ `qemu-arm` を自前起動（他21段階は `armhfqemu` 経由）。(a) PATH 解決なので `qemu-arm-static` しか無い環境で `FileNotFoundError`、(b) sysroot 直書きで `armhfqemu.LIB` と二重管理、(c) **この段階の SKIP の根拠そのもの**（`errno=513` の `-strace` 出力）が helper の外の前提に乗る
- [x] **T431【済み】**〔P1〕 `levels_x64/lv04,05,06,07,02` — `p.kill()` が18箇所、`p.wait()` が0箇所。実測で **5個中5個が `Z`**（`del` 後も1個残る）。lv05 は1段階で最大20 attempt、`--all`/`--repeat` は同一プロセスなので同時ゾンビが数十になり、Lv13 の fork サーバと重なると pid 上限で `EAGAIN` → 原因と無関係な FAIL
  結果: `levels_x64/common.py` に `reap(p)` を追加し、`p.kill()` の24箇所（lv02 3 / lv04 1 / lv05 7 / lv06 6 / lv07 1 / lv23 4 / common 2）を置き換えた。実測: `kill()` のみ 10 個 → **ゾンビ 10/10**、`kill()` + `wait(timeout=5)` → **ゾンビ 0**。Lv5/Lv23 の PASS を確認
- [x] **T432【済み】**〔P1〕 `levels_aarch64/common.py:13` / `levels_x64/common.py:29` — import 時の global `context` 書き換え。実測: `levels_armhf.common` の後に `levels_x64.common` を import すると `asm("svc #0")` が **PwnlibException: no such instruction**、逆順では `asm("jmp rsp")` が unknown mnemonic。防御しているのは `levels_armhf/common.py:57` の `context.local` だけ。現状2アーキを1プロセスで import する経路は無いので**潜在**だが、横断ランナーを足した瞬間に落ちる
  結果: **段階を走らせる直前に固定する方式にした。** import 時の `context.clear(arch=…)` をやめ（`context.log_level` だけ）、`use_arch()` を各 `common.py` に置いて **`run_level()` の1か所**から呼ぶ。import 順でアセンブラ・語長が入れ替わると、実測で3種類の壊れ方をする: `no such instruction: 'svc'`（armhf のシェルコード）/ `flat()` が int を **4 バイトで詰めて** x64 の Lv3/Lv5/Lv6/Lv21 が落ちる / `ROP()` が `pack(): number does not fit within word_size` で例外。`asm()` 5箇所と `flat_arch()` も context.local で囲んだ。`tests/test_context_isolation.py`（9件）が「import がグローバルを汚さない」「走らせる直前の arch が正しい」「3アーキを交互に回しても正しい」を固定
- [x] **T433【済み】**〔P1〕 `levels_x64/common.py:69-70,80` — `read_for` の期限が `time.time()`（wall clock）。NTP のステップで時計が進むとリーク読みが途中で打ち切られ偽 FAIL、戻ると `t` 以上に粘る。`time.monotonic()` にすべき
  結果: `levels_x64/common.py` の `read_for` を `time.monotonic()` に（3箇所）。`time.time()` は NTP 補正で飛ぶので、待ち時間が伸び縮みする（過去に戻ると実質無限待ち）
- [x] **T434【済み】**〔P1〕 `levels_aarch64/lv13_fork_canary.py:29-41` / `levels_armhf/lv13_fork_canary.py:41-58` — fork 上限が無い（x64 だけ `MAX_FORKS = 4000`）。aarch64 は `recvline(timeout=3)` なのでサーバが沈むと最悪 **1,792 × 3秒 ≒ 89分**
  結果: aarch64/armhf の Lv13 に `MAX_FORKS = 4000` の上限を追加（x64 と揃えた）。aarch64 は `ForkLimit` を投げて `log.failure` + `return False`、armhf は `send` が None を返して既存の失敗経路に乗る。上限が無いと、サーバが子を reap しないビルドに変わったとき pid を使い切って「canary を確定できなかった」という無関係な失敗になる
- [x] **T435【済み】**〔P1〕 `levels_x64/lv18_pie_partial.py:69-77` — T39 型の取り違えが残る。`recvline` が空だと `verdict=None` のまま次へ進み、**前の候補の `child signal/exit` 行を次の候補の応答として読む**（当たった候補番号の表示がずれる）
  結果: `levels_x64/lv18_pie_partial.py` — 応答が返らなかった候補を「当たり」に数えないようにした（`verdict=None` のまま次へ進むと、前の候補の `child …` 行を次の候補の応答として読み、当たり番号が1つずれる）。判定も `hit and "exit 0" in verdict` に厳密化。実測: Lv18 PASS のまま
- [ ] **T436**〔P2〕 `levels_aarch64/expect.py:42` — `io.close()` が Lv8 経路にしか無い（Lv9/Lv7/Lv1-4 と per-stage ガジェットは close せず return）。CPython の参照カウント頼みで、トレースバックがフレームを保持すると qemu が残る
- [ ] **T437**〔P2〕 `levels_x64/lv04_default_prot.py:50-62` / `lv06_read_leak.py:57-111` / `lv07_ret2win.py:42-58` — pty master の try/finally 不在（T277 は lv05 のみ）。master は int fd なので GC では閉じない

### 用語・概念の対応

- [x] **T438【済み】** `levels_x64/registry.py:131` / `exploit_x64.py:7` — 「実行順（verify_x64.sh と同じ並び）」が**偽**。`ORDER` は番号順 `Lv1…Lv9, Lv11…Lv22`、`verify_x64.sh:115-146` は教育順 `Lv1,2,…,7,17,14,15,19,8,9,11,12,20,16,21,13,18,22`（Python で比較して False）。コメントを「番号順で、verify_x64.sh の教育順とは違う」に修正した
- [ ] **T439**〔P2〕 `lessons.py:5-6` / `README.md:1535` — 「armhf の Lv15 は FORTIFY / Full RELRO の陰性対照」が誤り。実体は `lv15_got_overwrite`（FORTIFY は Lv22、Full RELRO の陰性対照は Lv4）。しかも同じ §6 の表 `README.md:1553` は「部分 RELRO の GOT 書き換え | Lv15 | Lv15 | Lv15」と正しく書いており**同一節内で矛盾**
- [x] **T440【済み】** `verify_armhf.sh:99-102` — 10回集計の説明が旧番号（「Lv7 canary+書式文字列で GOT」「Lv8 fork 総当たり」「Lv10 GOT を %s で読む」）。現行は Lv7=ret2win、Lv8=safe %255s、Lv10=ret2libc。ループは `1 5 7 10` のままなので**4行中3行が実行内容と食い違い**。実際の段階に合わせて書き直した
- [ ] **T441**〔P2〕 `exploit_aarch64.py:3,40-43` — docstring が存在しないパッケージ名を指す（`exploit.py` / `exploit_aslr.py --nx` / `levels/`）。実体は `exploit_x64.py` と `levels_aarch64/lvNN_*.py`。新規読者がここを雛形にすると迷う
- [ ] **T442**〔P2〕 `skip` キーが3アーキで3つの意味を持つ: x64 Lv1（実行して成功時だけ SKIP 表示・失敗時は FAIL）／armhf Lv14/18/21（`*_blocked` を実行して「不可能」を実証、成功＝SKIP）／aarch64（キー自体が無く、飛ばすのは `SKIP_LEVELS`）。README も `:1539` と `:1562-1566` で2義に使い、`:1595` では全アーキ共通のように書く
- [ ] **T443**〔P2〕 「デフォルト防御フル」の構成が3通り（`:41-43` は RELRO なし／`:713` は Full RELRO で ASLR あり／`:51` は FORTIFY 込みで ASLR なし）。さらに Lv1 は「緩和策を全部外す」だが checksec は `Partial RELRO`（`:433`）で、台帳も `relro: partial`
- [ ] **T444**〔P2〕 「GOT」が `.got` / `.got.plt` / pwntools の `elf.got` を混同。実測（Partial RELRO）: aarch64 の `.got` 0x1ffb0–0x1ffe8 は RELRO 範囲 0x1fdb0–0x20000 の**内側**、書けるのは `.got.plt` 側の 0x20030。x64 も同様（`.got` 0x3fc0–0x3fe8 は内側、`printf@got` 0x4010 が外）。armhf だけ `.got` 全体が RELRO 外
- [x] **T445【済み】** `Makefile:46-49` vs `README.md:1312` — GOT が書ける理由が逆。Makefile は「Ubuntu の gcc は既定で `-z relro`」、README は「既定で `-z now`」。実測は **`-z now`**（既定=Full RELRO、`-z lazy` で Partial）。`-z relro` 単独では `.got.plt` は元々書ける。Makefile のコメントを `-z now` に直し、`.got.plt` と書き分けた
- [ ] **T446**〔P2〕 `lessons.py:27` / `README.md:1549` — 講義名「ROP チェーンで syscall を組む」が x64/armhf では syscall を組んでいない（x64 Lv11 は `puts` を呼んで main へ戻る、armhf も libc の `puts`）。**2/3 は libc 呼び出し**
- [ ] **T447**〔P2〕 `levels_x64/registry.py:4` — 「`aslr` は段階の前提（ASLR を**切って**走らせるか）」が実装と逆（`aslr: True` → `no_aslr=False` = ASLR **有効**）
- [ ] **T448**〔P2〕 `levels_aarch64/registry.py:7` — 「`marker` が None の段階は『落ちないこと』を見る」だが、全22段階が文字列 marker を持つ。`verify.sh:74-80` は空 marker を FAIL にするので None は契約として成立しない（`expect.py:13-25` の旧設計の残骸）
- [ ] **T449**〔P2〕 `README.md:1750` — 「両アーキで同じ規則」表が aarch64 の `ORDER` を落としている（T46 で追加済み）。見出しの「両アーキ」も3アーキ目を同じ規則に含める `:1749` と不整合
- [ ] **T450**〔P2〕 `expect` が2概念（registry の「緩和策の期待値」と、`levels_aarch64/expect.py` の「段階ランナー」）。`--list` や台帳を読む人には同じ語で別物

### CI とローカルの差

- [x] **T452【済み】** `Makefile:360` — `compileall` の対象が `*.py tests/ tools/` で **`levels_*/` が抜けていた**。lint 単体の緑は「3アーキの段階実装が構文を通る」を意味しない（露見は `make test` の import まで）。3ディレクトリを追加した
- [ ] **T453**〔P2〕 `tools/verify_all.sh:28-54` — CI はこのスクリプトを**一度も呼ばない**（`grep -n verify_all .github/workflows/verify.yaml` = 0）。3並列・`FAIL=[1-9]` 集約・`.verify-all/*.log` というローカル主入口のロジックは CI の守備外で、壊れても CI は緑
- [ ] **T454**〔P2〕 `Makefile:411-429` — `make tools`（`sigframe_dump.c` / `_x64.c` / `_armhf.c`）はどの目標からも依存されず、CI は `cet_probe.c` だけ直接ビルド（`verify.yaml:149-150`、しかも `continue-on-error`）。3本のコンパイル退行は lint/test/verify を全部すり抜ける
- [ ] **T455**〔P2〕 `Makefile:354-362` — workflow YAML の静的検査が無い（actionlint/yamllint の参照0件）。parse 不能だと run が作られず「赤」にならないので、壊れた検証経路が無言で残る
- [ ] **T456**〔P2〕 `Makefile:342-351` — `warncheck` にメタテストが無い（`grep -rn warncheck tests/` = 0）。T14 の再発防止が人力のみ
- [ ] **T457**〔P2〕 `verify_armhf.sh:19-31` — `QUICK` 環境変数を見るのは `verify.sh:39` と `verify_x64.sh:54` だけで armhf は引数のみ（`grep -c QUICK` = 0）。CI は引数で渡すので露見せず、ローカルで `QUICK=1` を env で渡すと10回集計まで走る
- [ ] **T458**〔P2〕 `levels_x64/lv18_pie_partial.py:1-20` — docstring の前提「ベースはプロセスごとに変わる／20回で11通り」は qemu 越しでは成立しない（実測 `qemu-x86_64` で `&main` が 3/3 `0x555555557149`、bits12-15=0）。armhf は同じ制約を skip 理由に明記するが x64 は無言 → **ローカル緑は native の証拠にならない**（CI の x86_64 脚だけが前提を満たす）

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
- [x] **T459【済み】**〔P1〕 `x64qemu.py` / `aarch64qemu.py` / `armhfqemu.py` の `read_guest()` — 「2 回続けて同じ値」で*安定*を待つだけなので、**ローダがまだ GOT を書き換えていない瞬間**のリンク時の値を「安定した値」として返す。実測: 負荷の高いとき（verify の並走中）に x64 の `fflush@got` が `0x1070`（書き換え後は `0x555555557070` = base + PLT スタブ）になり、Lv23 が偽の FAIL。`read_guest_when(pid, addr, n, ok)`（条件が成り立つまで読み直す）を3アーキに追加し、Lv23 は `v >= base` を条件にした。`tests/test_qemu_api_parity.py` にも登録
  結果: 3アーキとも Lv23 PASS（x64/aarch64/armhf）。`make test` 337 passed
- [x] **T460【済み】**〔P1〕 `tests/test_verify_metatests.py` の `_run()` — verify スクリプトを走らせるのに `LOGDIR` を渡していなかったので、既定の `/tmp/hello-verify-<arch>` を**手元の verify 実行と共有**していた。実測: `make test` を回したときに `test_x64_verify_passes_when_every_marker_appears` が1回だけ落ちた（同じ `Lv*.log` を両者が上書きする）。テストごとのコピーの中（`<tmp>/_logs`）に隔離した
  結果: `LOGDIR=$cwd/_logs` を渡すように変更。メタテスト10件は 3 回連続で緑、共有ディレクトリは触られなくなった
