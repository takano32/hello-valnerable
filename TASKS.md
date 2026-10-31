# タスク台帳（hello-exploit）

開いているタスクだけここに載せる。片付いたら「済み」に移し、結果を1行で残す（番号は使い回さない）。
review で見つかった穴（2026-10-31 の2周目）を T.1〜 として起票したもの。

| 番号 | 件名 | 状態 | 依存 |
|---|---|---|---|
| T.1 | aarch64 のマーカーを段階ごとに固有にする | **済み** | — |
| T.2 | verify スクリプトのメタテスト（わざと壊して FAIL することを固定） | **済み** | — |
| T.3 | aarch64 章の不足節（Lv4 / Lv7 / Lv9）を書く | **済み** | — |
| T.4 | モジュールの成否判定を `MARKER` 定数に統一 | 未着手 | T.1 |
| T.5 | qemu 依存の注意を付録D.5 に集約し、各節から参照 | 未着手 | — |
| T.6 | 夜間 cron（`--repeat 2` 経路）の初回観測 | 待ち（18:00 UTC） | — |

## T.1 aarch64 のマーカーを段階ごとに固有にする（済み）

`PWNED_AARCH64` を Lv1/Lv2/Lv3/Lv5/Lv6/Lv12、`PWNED_ROP_AARCH64` を Lv11/Lv14/Lv16、
`uid=` を Lv10/Lv15 が共有している。`verify.sh` は台帳の `marker` が出力に出たかで PASS/FAIL を
決めるので、共有マーカーは「別段階の出力でも通る」余地になる。

- やったこと: `gadgets_aarch64.S` に `stage_cmd` / `stage_exec` マクロを足し、段階ごとに
  `cmd_lvN` / `argv_lvN` / `gadget_exec_cmd_lvN` を生成（マーカーは `PWNED_AARCH64_LVn`、
  ROP 系は `PWNED_ROP_AARCH64_LVn`、Lv10 は `PWNED_LIBC_AARCH64_LV10`）。モジュールは
  自分の段階のシンボルとマーカーを使う。`tests/test_markers_unique.py` で3アーキの一意性を固定
- 結果: aarch64 の重複 0（`PWNED_AARCH64`×6 / `PWNED_ROP_AARCH64`×3 / `uid=`×2 を解消）、
  `./verify.sh` は ALL PASS（skip=0）

## T.2 verify スクリプトのメタテスト（済み）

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

## T.3 aarch64 章の不足節（Lv4 / Lv7 / Lv9）（済み）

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

## T.4 モジュールの成否判定を `MARKER` 定数に統一

現状は各モジュールが成功判定の文字列を直書きしていて、台帳の `marker` と二重管理になっている
（片方だけ直すと静かにずれる）。

- やること: 各モジュールが台帳の `marker` を参照して判定する形に寄せる（無理な段階は「なぜ違うか」をコメント）
- 依存: T.1（マーカーが一意になってから）

## T.5 qemu 依存の注意を付録D.5 に集約

「qemu では〜」という注記が本文のあちこちに散っている（execstack が効かない、ASLR が固定、
スタックのアドレスが maps に出ない、rt_sigreturn が実装されていない…）。付録D.5 を正にして、
各節からは1行で参照する。

## T.6 夜間 cron（`--repeat 2` 経路）の初回観測

`workflow_dispatch` の `full=true` では検証済み（run 41129592638）。schedule（18:00 UTC）では
まだ回っていないので、初回の結果を確認して所要時間と SKIP の数を記録する。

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
