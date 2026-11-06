# タスク台帳（hello-exploit）

開いているタスクだけここに載せる。片付いたら「済み」に移し、結果を1行で残す（番号は使い回さない）。
review で見つかった穴（2026-10-31 の2周目）を T1〜 として起票したもの。

| 番号 | 件名 | 状態 | 依存 |
|---|---|---|---|
| T1 | aarch64 のマーカーを段階ごとに固有にする | **済み** | — |
| T2 | verify スクリプトのメタテスト（わざと壊して FAIL することを固定） | **済み** | — |
| T3 | aarch64 章の不足節（Lv4 / Lv7 / Lv9）を書く | **済み** | — |
| T4 | モジュールの成否判定を `MARKER` 定数に統一 | **済み（aarch64）** | T1 |
| T5 | qemu 依存の注意を付録D.5 に集約し、各節から参照 | **済み** | — |
| T6 | 夜間 cron（`--repeat 2` 経路）の初回観測 | **済み** | — |
| T7 | x64 / armhf の判定文字列も台帳から引く（verify 側の直書きも含む） | **済み** | T4 |
| T8 | 送信文字列の echo と「None は成功」で隠れていた偽陽性を潰す | **済み** | T7 |
| T9 | 残り11モジュールの 「None は成功」を bool に揃える（Lv4 の無条件 marker も） | **済み** | T8 |
| T10 | 攻撃側が送る文字列にマーカーを裸で入れている経路（x64 Lv2）を潰す | **済み** | T7 |
| T11 | x64 の pty 設定の二重管理を解消し、死んだ `main()` を消す | **済み** | T8 |
| T12 | 検証で溜まった core（782 本 7.3GB）の掃除と、再発防止 | **済み** | — |
| T13 | 夜間 CI の aarch64 が `--quick` のまま回っている（`QUICK=0` が効かない） | **済み** | — |
| T14 | `make warncheck` がビルド失敗を「警告0件」と誤認する | **済み** | — |
| T15 | `verify.sh` の clean build が 17 本中 13 本しか消していない | **済み** | — |
| T16 | aarch64 / armhf の10回集計が終了コードだけで marker を見ていない | **済み** | — |
| T17 | marker が取れないと判定が「終了コードだけ」に退化する（x64 は空 grep で全一致） | **済み** | — |
| T18 | x64 Lv1 の失敗が SKIP に降格される（ネイティブでも） | **済み** | — |
| T19 | 段階側の細かい判定穴（aarch64 Lv22 の None 成功、armhf Lv22 の rc 未確認、対照段階の `st == -11` だけ） | **済み** | — |
| T20 | 付録D.3 の armhf 対応表が振り直し前の番号のまま | **済み** | — |
| T21 | 第4章の「レベル N」と CLI の `LvN` の対応が章内に無い | **済み** | — |
| T22 | `hello_armhf_fmt_full` の対照が誰にも実行されていない | **済み** | — |
| T23 | 付録・本文の小粒の文書ズレ（D.2 の `Lv1b`、付録A の SIGSEGV、付録B の `--leak` 等） | **済み** | — |
| T24 | Makefile の `fmt_fortify` 二重レシピと、`make clean` が `.verify-all` / `*.core` を消さない | **済み** | — |
| T25 | aarch64 の台帳に `ORDER` と `skip` が無く、`exploit_aarch64.py` の skip 処理が死んでいる | **済み** | — |
| T26 | verify スクリプトの段階リストと台帳を突き合わせるテストが無い（1段階消しても緑） | **済み** | — |
| T27 | CI の観測性（ログの置き場所・所要時間・pwntools の版・timeout / concurrency） | **済み** | — |
| T28 | ruff 由来の掃除（F401 14 件・F841 5 件・RUF100 78 件） | **済み** | — |

## T1 aarch64 のマーカーを段階ごとに固有にする（済み）

`PWNED_AARCH64` を Lv1/Lv2/Lv3/Lv5/Lv6/Lv12、`PWNED_ROP_AARCH64` を Lv11/Lv14/Lv16、
`uid=` を Lv10/Lv15 が共有している。`verify.sh` は台帳の `marker` が出力に出たかで PASS/FAIL を
決めるので、共有マーカーは「別段階の出力でも通る」余地になる。

- やったこと: `gadgets_aarch64.S` に `stage_cmd` / `stage_exec` マクロを足し、段階ごとに
  `cmd_lvN` / `argv_lvN` / `gadget_exec_cmd_lvN` を生成（マーカーは `PWNED_AARCH64_LVn`、
  ROP 系は `PWNED_ROP_AARCH64_LVn`、Lv10 は `PWNED_LIBC_AARCH64_LV10`）。モジュールは
  自分の段階のシンボルとマーカーを使う。`tests/test_markers_unique.py` で3アーキの一意性を固定
- 結果: aarch64 の重複 0（`PWNED_AARCH64`×6 / `PWNED_ROP_AARCH64`×3 / `uid=`×2 を解消）、
  `./verify.sh` は ALL PASS（skip=0）

## T2 verify スクリプトのメタテスト（済み）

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

## T3 aarch64 章の不足節（Lv4 / Lv7 / Lv9）（済み）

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

## T4 モジュールの成否判定を `MARKER` 定数に統一（aarch64 は済み）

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
- 残り: x64 / armhf は T7（モジュールの文字列に加えて `verify_x64.sh` の `run "LvN" "MARKER"` も
  直書きで、台帳と三重管理になっている）

## T5 qemu 依存の注意を付録D.5 に集約（済み）

「qemu では〜」という注記が本文のあちこちに散っている（execstack が効かない、ASLR が固定、
スタックのアドレスが maps に出ない、rt_sigreturn が実装されていない…）。付録D.5 を正にして、
各節からは1行で参照する。

- やったこと: D.5 の冒頭に「この節が『qemu では〜』の正」と明記し、**armhf（`qemu-arm`）の制約**を
  追加（ネイティブ実行不可 / ゲストの ASLR が効かない / スタックが maps に出ない / `rt_sigreturn` 未実装 /
  ランナーの `checksec` が ARM32 を読めない版がある）と、**aarch64 を qemu で**の節（Lv14 だけ 3/3 失敗）を
  追加。本文にあった測定値（ゲスト PIE が `0x555555556000` に固定、Lv15・Lv18 への影響）は D.5 に寄せ、
  該当2節（x64 Lv5・Lv13）と 5.28 の測定節、D.3 の冒頭は1行の参照に置き換えた
- 結果: `make lint` は内部リンク 90 見出しすべて解決、段階数も一致

## T6 夜間 cron（`--repeat 2` 経路）の初回観測（済み）

`workflow_dispatch` の `full=true` では検証済み（run 41129592638）。schedule（18:00 UTC）では
まだ回っていないので、初回の結果を確認して所要時間と SKIP の数を記録する。

- 初回: run 41242671401（`schedule`）。**作成 21:14:43 UTC / 完了 21:20:03 UTC ＝ 5分20秒**。
  cron は 18:00 UTC なので**約3時間15分遅れて開始**（GitHub 側のスケジュール遅延。ワークフローの不具合ではない）
- aarch64 ジョブ（21:14:49 → 21:19:11 / 4分22秒）: ネイティブ `ALL PASS (skip=0)` 23 秒、
  x64 を qemu（`--repeat 2`）`PASS=20 FAIL=0 SKIP=1` 2分43秒、armhf（`--repeat 2`）`PASS=19 FAIL=0 SKIP=3` 44 秒
- x86_64 ジョブ（21:14:47 → 21:20:00 / 5分13秒）: ネイティブ `PASS=21 FAIL=0 SKIP=0`、
  armhf（`--repeat 2`）`PASS=19 FAIL=0 SKIP=3` 50 秒、反対アーキ（aarch64 を qemu）`ALL PASS (skip=1)` 3分25秒
- 見立て: `--repeat 2` を足しても 1 発勝負の段階（Lv21/Lv6）の取りこぼしは出ていない（FAIL=0）

## T7 x64 / armhf の判定文字列も台帳から引く（済み）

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

## T8 送信文字列の echo と「None は成功」で隠れていた偽陽性を潰す（済み）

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

## T9 「None は成功」の後始末（済み）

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

## T10 攻撃側が送る文字列にマーカーを裸で入れている経路（済み）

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

## T11 x64 の pty 設定の二重管理を解消（済み）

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

## T12 core だまりの掃除と再発防止（済み）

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

### T13 夜間 CI の aarch64 が quick のまま（済み）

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

### T14 `make warncheck` がビルド失敗を「警告0件」と誤認（済み）

- やったこと: 各アーキのビルド出力と終了コードを先に見て、失敗なら `$arch: ビルド失敗` を出して
  `fail=1`。警告数はビルドが成功したときだけ数える。workflow の `AARCH64_CC` を job env に移した
- 実測: `make -B warncheck AARCH64_CC=false` → `aarch64: ビルド失敗` で Error 1（以前は「警告 0 件」で通過）。
  通常の `make warncheck` は 3アーキ 0 件・exit 0


- 根拠: `Makefile:329-334` は `$(MAKE) -B $arch 2>&1 | grep -c "warning:"` の数だけ見る。ビルドが落ちても 0 件
- さらに: `AARCH64_CC` は workflow の「反対アーキ」ステップにしか無い（`verify.yaml:102`）。x86_64 ランナーの
  `aarch64: 警告 0 件` は aarch64 を組めていない（レビュー側の実測ではこの行が 0.13 秒で完了）
- 受け入れ: ビルド失敗時に `warncheck` が非0で落ちる。`AARCH64_CC` を job env に移す

### T15 `verify.sh` の clean build が 17 本中 13 本しか消さない（済み）

- やったこと: 名前の列挙をやめ、`hello_aarch64*` を glob で消す（`.c` は残す）。段階を足しても消し漏れない
- 実測: clean build 後に `hello_aarch64*` のバイナリが 17 本そろって再生成され、`QUICK=1 ./verify.sh` は
  ALL PASS (skip=0)


- 根拠: `verify.sh:45-48` の `rm -f` は 13 本、`Makefile:308-312` の `AARCH64_BINS` は 17 本。
  消し漏れは `_static` / `_dl` / `_piebrute` / `_fmt_fortify`
- 実測（レビュー側）: rm 後に make せず verify を回すと Lv18/20/21/22 が PASS する
- 受け入れ: 消すリストを `AARCH64_BINS` から生成し、両者の一致を pytest で固定

### T16 10回集計が終了コードだけ（済み）

- 根拠: `verify.sh:102`、`verify_armhf.sh:96` は `>/dev/null 2>&1` で rc だけ。x64 の `run10` は marker も見る
  （`verify_x64.sh:131-132`）ので3アーキで規則が揃っていない
- やったこと: aarch64 と armhf の10回集計を、本判定と同じ「rc と台帳 marker」で数えるようにした（x64 の `run10` に揃えた）。`/dev/null` に捨てていた出力を一時ファイルに取り、`grep -qF -- "$marker"` を通す
- 受け入れ: 「rc=0 だが marker を出さない」退行は 10/10 にならない（同じ条件を本判定と共有している）

### T17 marker が取れないと判定が退化する（済み）

- 根拠: `verify.sh:65,70` と `verify_armhf.sh:49-50,57-58` は marker が空だと marker 要求を丸ごと落とす。
  `verify_x64.sh:49,52` は `grep -q ""` が常に一致する
- やったこと: 3つの verify スクリプトで、台帳から marker を取れなければ FAIL（黙って rc 判定に退化させない）。`grep` は `-qF --` に統一し、`[ -z "$marker" ] ||` の抜け道を削除
- 実測: armhf は SKIP_ 接頭辞の段階があるため、空判定を SKIP_ 除外より前に置く必要があった（最初に逆順で書いて Lv14/Lv18/Lv21 が FAIL した）。修正後は `PASS=19 FAIL=0 SKIP=3`、x64 は `PASS=20 FAIL=0 SKIP=1`

### T18 x64 Lv1 の失敗が SKIP に降格（済み）

- 根拠: `verify_x64.sh:81-87` は「PASS しなければ SKIP」。ネイティブの期待値は SKIP 0（CI 実績あり）
- やったこと: `uname -m` が x86_64/amd64 のときは FAIL（ログ付き）、それ以外は従来どおり SKIP。
- 実測: aarch64 ホスト（qemu 経路）では `SKIP Lv1` のままで `PASS=20 FAIL=0 SKIP=1`（従来と同じ）

### T19 段階側の細かい判定穴（済み）

- aarch64 Lv22: `rc in (0, None)` でハングを成功扱い（`levels_aarch64/lv22_fortify.py:44`）
- armhf Lv22: abort のメッセージだけで rc を見ていない（`levels_armhf/lv22_fortify.py:49-55`）
- aarch64 Lv2/Lv3 の対照: `st == -11` だけで判定（`levels_aarch64/lv02_aslr.py:41`、`lv03_nx.py:50`）
- やったこと: (1) aarch64 Lv22 の `rc == 0`（None＝タイムアウトは失敗）、(2) aarch64 Lv2/Lv3 の対照は SIGSEGV だけでなく「marker が出ていない」ことも条件に、(3) armhf Lv22 の abort 判定に `rc == -6` を追加
- 実測: aarch64 ALL PASS (skip=0)、armhf `PASS=19 FAIL=0 SKIP=3`

### T20 付録D.3 の armhf 対応表が古い（済み）

- 根拠: README.md:1880 は Lv12 を「部分 RELRO の GOT」とするが、実体は `g_flag`（`levels_armhf/registry.py:49`）。
  README.md:1883 の「Lv15 Full RELRO の陰性対照」という段階は現存しない。README.md:1926 は静的リンクを Lv11 と
  書くが実際は Lv20。実行例の `PASS=*** FAIL=0` も SKIP=3 が抜けている
- やったこと: 表を Lv1〜Lv22 の順に並べ直し、Lv12（`g_flag` の書き換え）と Lv15（部分 RELRO の GOT）を台帳どおりに修正、本文の「Lv12（部分 RELRO の GOT）」「Lv11（静的リンク）」の番号も直した。実行例も `PASS=19 FAIL=0 SKIP=3` に更新
- 再発防止: `tests/test_armhf_table.py`（23 件）。表の「題材」列を台帳の `binary` と突き合わせる

### T21 第4章の「レベル N」と `LvN` の対応（済み）

- 根拠: README.md:382 の章題は「Lv1〜Lv15＋番外」だが `### レベル 16`（:933）まである。見出しと本文のコマンドが
  食い違う（:705「レベル 7」の節で :727 は `--level Lv15`）。断りは 5.27（:1426）にしかない
- やったこと: 章の頭に「レベル1〜16 ⇔ `Lv1`〜`Lv22`」の対応表を追加（`Lv10` は欠番で `Lv3` が兼ねる旨も明記）。見出しは変えていない —— 見出しを変えると目次のアンカーが全部ずれるため、対応表で解くほうが安全だと判断した

### T22 `hello_armhf_fmt_full` の対照が未実行（済み）

- 根拠: `Makefile:145` でビルドされるが `levels_armhf/` からの参照は 0 件。README.md:1932 は「撃つ」と現在形
- 判断: Full RELRO 版は PIE なので、同じペイロードを撃つのにベースを漏らし直す必要がある。実行の対照を足すより、**静的性質**（`.got` が `PT_GNU_RELRO` の範囲に入る＝起動時に読み取り専用）で示すほうが確実
- やったこと: `tests/test_relro_control.py` を追加。部分 RELRO 版では `.got` が範囲外（書ける）、Full RELRO 版では範囲内（書けない）を readelf で突き合わせる。README の記述も「撃つ」から「静的性質で示す」に修正

### T23 付録・本文の小粒の文書ズレ（済み）

- 付録D.2 の `--level Lv1b` は現行 CLI で通らない（実測: `未知の段階: Lv1b`）、パスも `././exploit_x64.py`
- 付録A の `hello_global 5000 # SIGSEGV` は実測 exit 0（20000 で `malloc(): corrupted top size`）
- 付録B の `--leak` / `--nx` は段階分割で消えたオプション。台帳の「x64 の `aslr`・`expect` は未使用」も誤り
- 5.29 の「Lv8（`%hn` で戻り先）」は aarch64 では Lv12
- 6章の `RESULT: Lv18 SKIP` は `Lv14` の誤り。`levels_armhf/registry.py:3` の「いまは Lv1 だけ」も古い

### T24 Makefile の二重レシピと `make clean` の穴（済み）

- 根拠: `Makefile:158-159` は同一コマンドが2行（`hello_armhf_fmt_fortify` を2回コンパイル）。
  `clean`（`Makefile:250-254`）は `.verify-all/` と `*.core` を消さない（T12 の再発防止が片手落ち）

### T25 aarch64 の台帳に `ORDER` と `skip` が無い（済み・一部見送り）

- やったこと: `exploit_aarch64.py` の `skip` 分岐を「表示だけして実行する」から「本当に飛ばす」に修正
- 見送り: `ORDER` は足していない。aarch64 は Lv1〜Lv22 の連番で、`sorted()` の結果が意図した順と一致することを`tests/test_levels_wiring.py:16` が固定している。順序を二重に持つほうが事故になる

### T26 verify の段階リストと台帳の突き合わせ（済み）

- 根拠: `verify_x64.sh:89-120` は手書き、`verify_armhf.sh:43` は文字列、`verify.sh:55` は `seq 1 22`。
  段階を台帳に足して verify 側を忘れても緑のまま（`PASS` の期待値検査も無い）
- やったこと: `tests/test_verify_coverage.py`。`verify.sh` の `seq 1 N`、`verify_x64.sh` の `run "LvN"` と Lv1 の特別扱い、`verify_armhf.sh` の `LEVELS="..."` を読み取り、3アーキとも台帳のキー集合と完全一致することを固定（足りない段階・台帳に無い段階の両方を検出）

### T27 CI の観測性（済み）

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

### T28 ruff 由来の掃除（一部だけ実施）

- 実測（`ruff check --select F401,F841,RUF100`）: F401 14 件 / F841 5 件 / RUF100 84 件、計 103 件
- やったこと: `__import__("x64qemu")` の2箇所を `binary()` に置き換え（Lv15 は PASS を実測）
- **見送り**: F401 / RUF100 の一括修正。`from .common import *` で再輸出している名前（`argparse` など）を「未使用」と判定して消す恐れがある。やるなら先に `__all__` を入れて再輸出を明示し、そのうえで自動修正する

### T29 x64 の ASLR 前提が spawn の既定で無効になっていた（済み）

- 根拠: `x64qemu.py:50` の `def spawn(name, no_aslr=True)`。既定は `setarch -R`／`aslr=False` で **ASLR を切る**
- 実測: 引数なしで `spawn()` していたのは Lv2 / Lv8 / Lv9 / Lv11 / Lv12 / Lv22 の6段階。台帳はどれも `aslr: True`
- Lv2 のコメントは「★ aslr=False を付けない = ASLR 有効のまま」と**逆**で、ASLR の段階が ASLR を切って走っていた
- やったこと: 6段階すべて `no_aslr=False` を明示。Lv2 のコメントも実態に合わせた
- 実測: `./exploit_x64.py --level` で Lv2 / Lv8 / Lv9 / Lv11 / Lv12 / Lv22 すべて `RESULT: ... PASS`

### T30 armhf の SKIP 3本の docstring が旧番号（済み）

- 実測: `lv14_srop_blocked.py:1` が「Lv18」、`lv18_pie_partial_blocked.py:1` が「Lv19」、`lv21_dlresolve_blocked.py:1` が「Lv20」
- やったこと: それぞれ Lv14 / Lv18 / Lv21 に修正（ファイル名と台帳に合わせた）

### T31 aarch64 の `gadget_set_x0` の説明が実装と違う（済み）

- 実測（`objdump -d hello_aarch64`）: `gadget_set_x0` は `ldp x0, x30, [sp], #16`。`[sp, #8]!` なのは `gadget_set_x0_aligned`
- `gadgets_aarch64.S` の冒頭コメントと README 5.12 が「`gadget_set_x0` は `[sp, #8]!` で8足して境界を合わせる」と書いていた
- Lv10 の実装（`lv10_ret2libc.py:55-57`）は「sp は buf+280 で16バイト境界に乗っているので素の `ldp` でよい」と正しく、ドキュメントだけが古い
- やったこと: 2箇所を実装どおりに修正。`gadget_set_x0_aligned` の存在と用途も明記

### T32 aarch64 Lv20 の canary 説明（済み）

- 実測: 台帳 `levels_aarch64/registry.py:108` は `canary: yes`、docstring は「canary は -fno-stack-protector で切ってある」
- 実際は libc.a の `__stack_chk_fail` を checksec が拾っているだけで、main / vuln のフレームに canary は無い
- やったこと: docstring をその旨に書き換え（教材としては「checksec の表示と実際のフレームは別」という学びになる）

### T33 aarch64 Lv15 の `LIBC_OFF` の二重管理（済み）

- 実測: `levels_aarch64/lv15_got_overwrite.py` の2関数に `LIBC_OFF = 0x22f1c` が重複し、`common.LIBC_RET_OFF` と同値
- やったこと: ローカル定義をやめて `LIBC_OFF = LIBC_RET_OFF` に（コメントで「同じ戻り先を指す」と明示）。Lv15 PASS を実測

### T34 `exploit_aarch64.py` の shebang が PATH 依存（済み）

- 実測: `#!/usr/bin/env python3` のため、PATH の python3 に pwntools が無い環境で
  `ModuleNotFoundError: No module named 'pwn'`。`./exploit_aarch64.py --level Lv10` が動かず、`/usr/bin/python3 exploit_aarch64.py` なら動く
- verify 3本は `PY=/usr/bin/python3` を明示しているので CI では露見しない。README の「`./exploit_aarch64.py` を叩く」手順だけが壊れる
- やったこと: shebang を `/usr/bin/python3` に（`exploit_x64.py` / `exploit_armhf.py` と同じ）。Lv10・Lv15 の PASS を実測

### T35 `verify_all.sh` が FAIL 行を見逃して緑になり得た（済み）

- 根拠: `tools/verify_all.sh:45-51` の grep が `FAIL=[1-9]|FAILED|Traceback` のみ。`FAIL Lv5 (...)` や `FAIL あり` は拾わない
- サブエージェントの実演: スタブ `verify.sh` が `FAIL あり` を出して exit 0 を返すと `verify_all` は `OK / exit=0`
- やったこと: パターンに `FAIL Lv` と `FAIL あり` を追加。ログの置き場が相対なので `cd "$(dirname "$0")/.."` を先頭に入れた
- 実測: `FAIL あり` / `FAIL Lv5 (rc=1)` / `FAIL あり (PASS=19 FAIL=1)` を検出、`PASS=20 FAIL=0 SKIP=1` は検出しない

### T36 10回集計に marker 空のガードが無かった（済み）

- 根拠: `verify.sh:107-130` と `verify_armhf.sh:96-131`。主ループには「marker が空なら FAIL」を入れてあったが、10回集計は入れ忘れていた
- 空 marker だと `grep -qF -- ""` が常に真になり、rc だけで 10/10 になる（`verify_x64.sh` の `run10` には最初から入っていた）
- やったこと: 3スクリプトすべてに同じガードを入れ、`tests/test_verify_coverage.py` に
  (a) 10回集計の段階リストが台帳に存在すること、(b) 3スクリプトに空 marker ガードがあること、の2テストを追加
- 実測: `pytest tests/test_verify_coverage.py` 9 passed、`shellcheck` 警告 0

### T37 `verify_x64.sh` がビルドしないので古いバイナリで緑になり得た（済み）

- 根拠: `verify_x64.sh:1-16` は「先に `make x64` をしておくこと」と書くだけで、ビルドも鮮度チェックもしない。aarch64 の `verify.sh` と armhf は自前でビルドする
- `x64` は phony なので `make -q x64` では判定できない（実測 rc=1 が常）
- やったこと: `x64/hello_vuln` が無い、または `*.c` / `*.S` / `Makefile` がそれより新しければ `make x64` を実行し、失敗したら `FAIL` で止める
- 実測: ソースを触った直後の実行で `== ビルド ==` が走り、`PASS=20 FAIL=0 SKIP=1`。2回目はビルドを省略

### T38 端末層と判定の穴（済み）

第二波のレビューで出た3件。どれも「静かに待つ」「緩い条件で通す」「理由の書き方が事実と違う」類型。

- **親が pty の slave を持ち続けていた**（`levels_x64/lv05_fmt_leak.py` / `lv06_read_leak.py` / `lv07_ret2win.py`）。子が死んでも master に EOF/EIO が来ず、`select` が readable を返さないので `read_for` は自分のタイムアウトまで待つ（実測: 子の死後 180 秒ブロック）。`os.close(s)` を `Popen` の直後に移し、後片付け側の7/6/1 か所からは外した（二重 close は EBADF）。
  - 回帰: `tests/test_pty_slave_close.py` の5件。**機構そのものを実測する**（slave を閉じれば子の死で master が readable になり `b""`/EIO、閉じなければ readable にならない）＋3ファイルの構造チェック
  - 実測: `Lv5 PASS` / `Lv6 PASS` / `Lv7 PASS`
- **「ゲストのスタックが maps に出ない」は誤り**（README の D.3 と D.5）。実測するとゲストのスタックは `0x40001000-0x40801000 rw-p` の**名前の無い 8MB 匿名領域**の中にあり、ゲストの `sp=0x40800090` はその上端の内側だった。`[stack]` に見えるのはホストのもの。名前からアドレスを引けないだけで、領域自体は maps に載っている。書き方を実測に合わせ、Lv21 が成立しない理由は「`.rel.plt`/`.bss` の距離 `0x1fcd4`」と「pwntools が ROP を組めない」の2つに整理した
- **SKIP の距離判定が緩かった**（`levels_armhf/lv21_dlresolve_blocked.py`）。`dist > 0x10000` は実測 `0x1fcd4` に対して64KB でも通る。`MIN_GAP = 0x1F000` を定数にして下限を上げた（実測 130260 バイトの少し下）
  - 実測: `RESULT: Lv21 SKIP`（`dist=0x1fcd4` で条件を満たし、pwntools の `Could not satisfy setRegisters({'r0': 196720})` も再現）

### T39 fork サーバの時間切れを「外れ」と混ぜていた（済み）

- 根拠: `levels_x64/lv13_fork_canary.py:41-43` / `levels_armhf/lv13_fork_canary.py:29-33`。`recvline(timeout=5)` が空を返すと「その推測は外れ」と同じ扱い
- 危険: 1回の遅延で当たり値を飛ばすだけでなく、遅れて届いた `child exit 0` を**次の推測への応答**として読むと偽の当たりを確定する。死んだサーバでは `EOFError` が `run()` を貫通する（実測）
- やったこと: 時間切れ・`EOFError` を `None` で返し、`None` は「判定不能」として総当たりを打ち切って失敗にする（偽の当たりより、落ちて気づくほうがよい）。待ちは 5s/3s → 15s
- 実測: x64 `RESULT: Lv13 PASS`、armhf `RESULT: Lv13 PASS`

### T40 libc ベースの取得とリーク検算（済み）

- `levels_x64/lv05_fmt_leak.py:60` の `libc_ret >> 40 == 0x7FFF` は、0x7fff... でも `0x7f` になるので**常に偽**（実測）。「libc は非スタック」検査が死んでいた
- `lv05:63` / `lv06:72` は `libc_base()` の `None` を検査せず `libc.address` に入れて `TypeError` で落ちる（実測）
- やったこと: `None` は失敗として返す。リークした戻り先が maps から取った libc ベースの内側（`0 <= ret - base < 0x400000`）にあることを確かめる検算に置き換えた
- 実測: x64 `Lv5 PASS` / `Lv6 PASS`（検算を通っている）
- ついで: `exploit_armhf.py` が実行ビット無し（644）で `./exploit_armhf.py` が `Permission denied`。`chmod +x`（README に `./exploit_armhf.py` の記載は無く、`make armhflv` 経由が主）


### T41 Lv9 を ASLR 有効にしたら CI（x86_64 ネイティブ）で落ちた（済み）

- T29 で Lv2/8/9/11/12/22 を一括して `no_aslr=False` にしたが、**Lv9 だけは誤り**だった
- 実測（CI run `42186246848`、x86_64 ネイティブジョブ）: `4096 バイト → exit -11` で `RESULT: Lv9 FAIL`
- 原因: `hello_global` は PIE。ASLR 有効だと .bss の位置が変わり、4096 バイトの溢れが未マップ域に届く。
  手元（aarch64 ホスト + qemu-x86_64）では qemu の配置規則のせいで通ってしまい、**ネイティブでしか出ない**
- やったこと: Lv9 だけ `spawn()` 既定（ASLR オフ）に戻し、台帳の `aslr` を `False` に。理由をコードと台帳に書いた
- 題材の主張は「.bss だから canary が付かない」であって、ASLR 耐性ではない。他の5段階は ASLR 有効のまま通っている
- 実測: 手元（qemu 経由）`RESULT: Lv9 PASS`

### T42 README 第1〜4章の手順が実物と食い違っていた（一部だけ実施）

- `README.md:178` の `$ make` は **armhf のビルド**になっていた。Makefile の最初のターゲットが `armhf` で、それが既定ゴールだったため。`make` のあと `./hello` を叩く手順が成立しない（実測）
- `README.md:555` の「`--level Lv2` でリークを確認」は誤り。Lv2 の `run()` は固定ガジェットの経路だけで、`leak_libc()` は CLI から呼ばれない（実測）
- `README.md:428` の gdb 例が `$rsp`。`make hello_vuln` は aarch64 バイナリを作るので `$rsp` は無い
- `README.md:382` の章題が「Lv1〜Lv15＋番外」。実際は Lv1〜Lv22（Lv10 欠番）の21段階
- やったこと: Makefile に `.DEFAULT_GOAL := hello` を入れて `make` で `hello` が出るようにし（実測 `cc -Wall -o hello hello.c`）、README の3箇所を実装に合わせた
- 第5章の頭に「アドレスはビルド依存。`nm` / `readelf -s` で引き直す」注意書きを追加

### T43 README 第5章の実測値が軒並み古い（済み）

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

### T44 CI の concurrency が夜間フルを殺していた（済み）

- 根拠: `.github/workflows/verify.yaml:26-28` の `group: verify-${{ github.ref }}`。schedule も push も同じ `refs/heads/master` になるので、`cancel-in-progress: true` で**夜間フル（QUICK=0）が push 1 回で cancel される**。cancelled は failure にならないので誰も気づかない
- やったこと: group に `github.event_name` を足した（schedule と push を別グループに）
- さらに実測（run `42193952684`）: 後続 push が無いのに x86_64 ジョブが `Complete job` の段で cancelled になった。
  同じグループに複数の run が入ると、古いほうへの cancel が新しいほうに当たる競合が起きる
- ので `cancel-in-progress: false` にした。打ち消しはしない（push が続くと順番待ちになるが、静かに消えるよりよい）
- ついで: artifact が `if: failure()` だけだと cancelled / timeout でログが残らず、成功時の `timings.tsv` も捨てられるので `if: always()` に（T27 の「所要時間を残す」が半分死んでいた）

### T45 第4波で見つかった手順・安全性の穴（一部だけ実施）

- `README.md:992` の `exploit_aarch64.py` が引数なし。`--level` / `--all` / `--list` のどれかが必須なので、そのまま叩くと usage で止まる（実測）。`--level Lv1` に直した
- `README.md:68` の x64 の verify 説明が **AArch64 の bullet に連結**していた（bullet が1つ欠けていた）。x86_64 の bullet として分けた
- `tools/clone_check.sh:20,51` の `cd / && rm -rf "$DIR"` に、変数が空でないこと・ディレクトリであることの確認を入れた（`mktemp -d` が失敗した場合の保険）
- `levels_x64/common.py:94` の `base_of()` が `/proc/<pid>/maps` の初回 `OSError` で即 `None` を返していた（直後の `sleep` が死んでいた）。armhf 側と同じくリトライする。`entropy.py:49` の写経も同様

### T47 CI の 30 分上限を apt の遅さが食っていた（済み）

- 根拠（実測）: run `42211392304`（`f1e25d9`）の x86_64 ジョブが 11:35:35 に始まり **12:05:51 に cancelled**。中身は「依存を入れる」の途中で、`cpp-15-arm-linux-gnueabihf`（12.2MB）の取得に 5 分、`gcc-15-aarch64-linux-gnu`（26.3MB）に 11 分かかっていた。aarch64 ジョブは同じ run で 2 分で終わっている（cross のパッケージが少ない）
- つまり **30 分は「ハング除け」のつもりが、遅い apt の日に正常な実行を殺す**。cancelled は failure ではないので、色だけ見ていると気づかない
- やったこと: `timeout-minutes` を 30 → **45** にした（段階の検証自体は数分なので、遅い apt を吸収できる上限）。理由と実測を workflow のコメントに残した
- 実測: 同じ run を `gh run rerun --failed` で再実行したら **両ジョブ success**（apt が普通の速さだった）。つまりコード側の問題ではない
- **再発した**: run `42215982267`（`5cb1982`、timeout 45 分）では今度は **aarch64 ジョブが 12:13:17 → 12:58:38 で cancelled**（45分ちょうど）。x86_64 ジョブは同じ run で 2 分で終わっている。ミラーの遅さは日によってどちらのジョブにも当たる
- やったこと（追加）: `.deb` を `actions/cache` でキャッシュ（`~/aptcache` を `-o Dir::Cache::archives` に向ける）。2 回目以降はキャッシュから入るので、遅いミラーを待たない。あわせて `Acquire::Retries=5` / `Acquire::http::Timeout=30` を付け、上限は 60 分にした（初回だけは遅い日があり得るため）
- 注意: キャッシュのキーに workflow 自身のハッシュを入れているので、依存を変えたら自動で外れる。`restore-keys` で同一ランナー・同一アーキの古いキャッシュは拾う

### T46 第4波の残件（済み。LICENSE だけ持ち主待ち）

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
