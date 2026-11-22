# GNU Make 前提（.DEFAULT_GOAL / $(if ...) / $(filter ...) / $(shell ...) を使用）。
# *BSD や macOS で BSD make が既定の環境では `gmake` を使うこと（T266）。
.SUFFIXES:
CC ?= cc
CFLAGS ?= -Wall

# `clean` と他ターゲットの同時指定で `-j` 競合を起こさない（make -j clean aarch64 等、T168）。
ifneq ($(filter clean,$(MAKECMDGOALS)),)
.NOTPARALLEL:
endif

# `make` だけで `./hello` が出来るようにする。既定のゴールは最初のターゲットなので、
# これが無いと `make` は armhf のビルドになる（README の手順と食い違っていた）。
.DEFAULT_GOAL := hello

# x64 をビルドするコンパイラ。x86_64/amd64 ホストならホストの cc、それ以外は cross gcc（AARCH64_CC と対称）。
#   make x64 X64CC=cc
X64CC ?= $(if $(filter x86_64 amd64,$(shell uname -m)),cc,x86_64-linux-gnu-gcc)
# aarch64 をビルドするコンパイラ。ホストが aarch64/arm64 なら cc、それ以外は cross gcc（T143）。
AARCH64_CC ?= $(if $(filter aarch64 arm64,$(shell uname -m)),cc,aarch64-linux-gnu-gcc)
# armhf（32bit ARM・hard-float）。この箱の CPU は AArch32 を実行できないので実行は qemu-arm 越し。
ARMHF_CC ?= arm-linux-gnueabihf-gcc
ARMHF_BINS = hello_armhf hello_armhf_aslr hello_armhf_nx hello_armhf_read \
             hello_armhf_read_def hello_armhf_fmt hello_armhf_fmt_lazy hello_armhf_fork \
             hello_armhf_static hello_armhf_fmt_full hello_armhf_safe hello_armhf_global \
             hello_armhf_win hello_armhf_fmt_fortify hello_armhf_pivot hello_armhf_prot \
             hello_armhf_fmt_write hello_armhf_idx
QUICK ?=
# 検証に渡すフラグ。QUICK=1 は快速ゲート（確率系の10回集計を省く）、QUICK=0 は夜間と同じ
# 「全段階を2回ずつ」、未設定はフル（10回集計・repeat 1）。
# 注意: $(if $(QUICK),...) は「空か否か」しか見ないので QUICK=0 でも真になる（実測で踏んだ）。
# 値まで見るために $(filter) を通す。
VERIFY_FLAGS ?= $(if $(filter 1,$(QUICK)),--quick,$(if $(filter 0,$(QUICK)),--repeat 2))

TARGET = hello

# 検証用: 各種緩和策を外した「脆弱バイナリ」
#   -fno-stack-protector : スタックカナリア無効
#   -no-pie              : 位置独立を無効化（アドレス固定）
#   -z execstack         : 実行可能スタック（NX 無効）
#   -O0 -g               : 最適化なし・デバッグ情報あり
VULN = hello_vuln
VULN_CFLAGS = -fno-stack-protector -no-pie -z execstack -O0 -g

# ASLR 有効のまま攻略する検証用: hello.c + gadgets.S(ガジェット供給)
VULN_ASLR = hello_vuln_aslr

# ASLR に加えて NX も有効(= -z execstack を外す)にした検証用
VULN_NX = hello_vuln_nx
VULN_NX_CFLAGS = -fno-stack-protector -no-pie -O0 -g

# 書式文字列バグ版。デフォルト防御フル（Canary/NX/PIE/Full RELRO）のままビルドする。
FMT = hello_fmt
# Lv15 相当: 部分 RELRO（.got.plt が書ける）。Ubuntu/Debian の gcc は既定で -z now を
# 渡すので、-z lazy を明示して初めて遅延解決スロットが書き込み可能なまま残る
# （-z relro 単独では .got.plt は元々書ける）。
FMT_LAZY = hello_fmt_lazy
# Lv22: FORTIFY_SOURCE。Ubuntu の gcc は -O1 以上で _FORTIFY_SOURCE=2 を自動定義するが、
# 暗黙に任せず明示する（どの環境でも同じ意味になるように）。printf は __printf_chk になり、
# 書き込み可能な書式では %n と位置指定 %N$ の両方が abort になる（素の %p 連打は通る）。
FORTIFY = hello_fmt_fortify
# x64 の Lv12: 書式文字列の書き込み側（Full RELRO なので GOT ではなく戻り先を壊す）。
FMT_WRITE = hello_fmt_write

# 入力 API 違い: read(2) は NUL 終端しない → 安全な echo でも leak が起きる（デフォルト防御フル）
READ = hello_read
# 正しい書き方: scanf("%255s") で溢れない
SAFE = hello_safe
# Lv1 の qemu 用: NX を有効にしたまま、攻撃側が mprotect で実行時に外す段階。
# -z execstack を付けないので、スタックのシェルコードはそのままでは動かない。
MPROTECT = hello_mprotect
# x64 の SROP 段階: 2048 バイト読むのでフレーム込みのチェーンが入る
SROP =	      hello_srop
# Lv20: 静的リンク（libc.a を取り込む）。libc.so が無い前提で syscall を直に組む
STATIC = hello_static
STATIC_CFLAGS = -static -fno-stack-protector -no-pie -O0 -g
# Lv16: 保存 rbp を壊して leave; ret で .bss へピボットする
PIVOT = hello_pivot
PIVOT_CFLAGS = -fno-stack-protector -no-pie -O0 -g
# Lv13: fork サーバ（canary の総当たり用）。既定の防御（canary/PIE/NX）のまま
FORK = hello_fork
# Lv18: PIE の下位 2 バイトだけ書き換える（既定の PIE + NX、canary なし）
PIE = hello_pie
PIE_CFLAGS = -fno-stack-protector -O0 -g
# Lv21: ret2dlresolve（部分 RELRO + lazy binding + No PIE が前提）
DL = hello_dl
# -fcf-protection=none: IBT を切る。既定だと `.plt.sec` ができて PLT0 の形が変わり、
# ret2dlresolve が前提にする「PLT0 = push [got+8]; jmp [got+16]」が読みにくくなる。
DL_CFLAGS = -fno-stack-protector -no-pie -O0 -g -fcf-protection=none -Wl,-z,relro,-z,lazy
SROP_CFLAGS = -fno-stack-protector -no-pie -O0 -g
MPROTECT_CFLAGS = -fno-stack-protector -no-pie -O0 -g

# バックドア関数(ret2win)。固定アドレスにしたいので no-canary / no-pie
WIN = hello_win
# Lv23: 範囲検査の無い添字（CWE-129）。canary/NX/PIE 有効のまま攻略する。
# 未解決 GOT を書くので -z lazy（部分 RELRO）を明示する（Ubuntu の既定は -z now）。
IDX = hello_idx
WIN_CFLAGS = -fno-stack-protector -no-pie -O0 -g
# バッファをグローバル(.bss)に置いた版。カナリアは付かない(スタック専用)
GLOBAL = hello_global

# AArch64 ネイティブ検証用。x86_64 版の gadgets.S は AArch64 では組めないので専用ガジェットを使う。
# x86_64 ホストではビルドできないため、variants には含めず `make aarch64` で個別に叩く。
AARCH64 = hello_aarch64
# Lv3: NX を有効化（-z execstack を外す）。それ以外は Lv1/Lv2 と同じ。
AARCH64_NX = hello_aarch64_nx
# Lv4: デフォルト防御フル（Canary / PIE / NX / RELRO）。素のビルド。
AARCH64_PROT = hello_aarch64_prot
# Lv5: 書式文字列バグ（デフォルト防御フル）
AARCH64_FMT = hello_aarch64_fmt
# Lv6: 入力が read(0, buf, 512)（デフォルト防御フル）
AARCH64_READ = hello_aarch64_read
# Lv2 の対照: PIE だけを有効化した版（他は Lv1/Lv2 と同じ）。固定アドレスが効かなくなることの確認用。
AARCH64_PIE = hello_aarch64_pie
# Lv16: フレームポインタ経由のピボット（No PIE / canary なし / NX 有効）
AARCH64_PIVOT = hello_aarch64_pivot
# Lv18: PIE の下位 16 ビット書き換えを fork で総当たり（canary 無し・PIE 有効）
AARCH64_PIE_BRUTE = hello_aarch64_piebrute
# Lv20: 静的リンク（libc.a を内部に取り込む）。libc.so は無い・No PIE
AARCH64_STATIC = hello_aarch64_static
# Lv21: ret2dlresolve（部分 RELRO + lazy binding が前提。No PIE で読みやすくした）
AARCH64_DL = hello_aarch64_dl
# Lv15: 部分 RELRO（GOT が書ける）。他は Lv5 と同じ書式文字列バグ・防御フル。
AARCH64_FMT_LAZY = hello_aarch64_fmt_lazy
# Lv22: FORTIFY_SOURCE（x64 の hello_fmt_fortify と対）。-O1 以上で有効になる点に注意
AARCH64_FMT_FORTIFY = hello_aarch64_fmt_fortify
# Lv14: SROP 用（read の長さだけ 8192）。デフォルト防御フル。
AARCH64_BIG = hello_aarch64_big
# Lv13: fork サーバ（canary 総当たり用）。デフォルト防御フル。
AARCH64_FORK = hello_aarch64_fork
# 番外: 正しい書き方 / ret2win / グローバル変数
AARCH64_SAFE = hello_aarch64_safe
AARCH64_WIN = hello_aarch64_win
AARCH64_GLOBAL = hello_aarch64_global
# Lv23: 範囲検査の無い添字（hello_idx.c を共有。-DMARKER で差し替え）
AARCH64_IDX = hello_aarch64_idx

# 検証で使う全バイナリをまとめてビルド
VARIANTS = $(VULN) $(VULN_ASLR) $(VULN_NX) $(MPROTECT) $(SROP) $(STATIC) $(PIVOT) $(DL) $(FORK) $(PIE) $(FMT) $(FMT_LAZY) $(FORTIFY) $(FMT_WRITE) $(READ) $(SAFE) $(WIN) $(GLOBAL) $(IDX)

# armhf: 緩和策なし（-z execstack, -fno-stack-protector, -no-pie）。
# gadgets_armhf.S の `bx sp` を経由してスタック上のシェルコードへ飛ばす題材。
armhf: $(ARMHF_BINS)

# armhf: 題材ごとに 1 規則にする。以前は 15 目標を 1 レシピにまとめていたため、
# (a) 題材の .c を直しても再ビルドされない（前提が hello.c と gadgets だけ）、
# (b) make -B で 15 行 × 15 目標 = 225 回コンパイルされていた（実測）。
hello_armhf: hello.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -z execstack -no-pie -O0 -g -o $@ hello.c gadgets_armhf.S
hello_armhf_aslr: hello.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -z execstack -fPIE -pie -O0 -g -o $@ hello.c gadgets_armhf.S
hello_armhf_nx: hello.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -no-pie -O0 -g -o $@ hello.c gadgets_armhf.S
hello_armhf_read: hello_armhf_read.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -no-pie -O0 -g -o $@ hello_armhf_read.c gadgets_armhf.S
hello_armhf_fmt: hello_armhf_fmt.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fstack-protector-all -fPIE -pie -O0 -g -o $@ hello_armhf_fmt.c gadgets_armhf.S
hello_armhf_read_def: hello_armhf_read.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fstack-protector-all -fPIE -pie -O0 -g -o $@ hello_armhf_read.c gadgets_armhf.S
hello_armhf_fmt_lazy: hello_armhf_fmt.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -no-pie -Wl,-z,relro,-z,lazy -O0 -g -o $@ hello_armhf_fmt.c gadgets_armhf.S
hello_armhf_fork: hello_armhf_fork.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fstack-protector-all -no-pie -Wl,-z,relro,-z,lazy -O0 -g -o $@ hello_armhf_fork.c gadgets_armhf.S
hello_armhf_static: hello.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -static -no-pie -O0 -g -o $@ hello.c gadgets_armhf.S
hello_armhf_fmt_full: hello_armhf_fmt.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -no-pie -Wl,-z,relro,-z,now -O0 -g -o $@ hello_armhf_fmt.c gadgets_armhf.S
hello_armhf_safe: hello_armhf_safe.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fstack-protector-all -fPIE -pie -O0 -g -o $@ hello_armhf_safe.c gadgets_armhf.S
hello_armhf_global: hello_armhf_global.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fstack-protector-strong -fPIE -pie -O0 -g -o $@ hello_armhf_global.c gadgets_armhf.S
# この題材だけ -marm。armhf の gcc は既定で Thumb を出すので、戻り先に置く win の
# アドレスが Thumb ビット付き（奇数）になり、ret2win のときに扱いが紛れる。
hello_armhf_win: hello_armhf_win.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -marm -fno-stack-protector -no-pie -O0 -g -o $@ hello_armhf_win.c gadgets_armhf.S

# Lv15: FORTIFY_SOURCE（x64/aarch64 の Lv22 と対）。-O1 以上でないと __printf_chk にならない。
hello_armhf_fmt_fortify: hello_armhf_fmt.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fstack-protector-all -fPIE -pie -O1 -D_FORTIFY_SOURCE=2 -g -o $@ hello_armhf_fmt.c gadgets_armhf.S
hello_armhf_pivot: hello_armhf_pivot.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fno-stack-protector -no-pie -O0 -g -o $@ hello_armhf_pivot.c gadgets_armhf.S

# Lv4: 既定の防御をフル装備（canary + PIE + NX + Full RELRO）で「勝てない」ことを示す題材。
hello_armhf_fmt_write: hello_armhf_fmt_write.c gadgets_armhf.S Makefile
	# No PIE にしてある: qemu-arm のこの題材では PIE のリークが取りにくく、
	# 講義の核（データを %hn で書き換える）には PIE が要らないため。RELRO は full のまま。
	$(ARMHF_CC) -Wall -fstack-protector-all -no-pie -Wl,-z,relro,-z,now -O0 -g -o $@ hello_armhf_fmt_write.c gadgets_armhf.S

hello_armhf_prot: hello_armhf_prot.c gadgets_armhf.S Makefile
	$(ARMHF_CC) -Wall -fstack-protector-all -fPIE -pie -Wl,-z,relro,-z,now -O0 -g -o $@ hello_armhf_prot.c gadgets_armhf.S


all: $(TARGET)
variants: $(VARIANTS)

# x86_64 版を `x64/` にクロスビルドする（ホストの aarch64 版を壊さないように別ディレクトリ）。
# aarch64 ホストでは qemu-x86_64 -L /usr/x86_64-linux-gnu で実行する。verify_x64.sh 参照。
X64BINS = $(TARGET) $(VARIANTS)

x64:
	@set -e; d=$$(mktemp -d .x64build.XXXXXX); trap 'rm -rf "$$d"' EXIT; \
	mkdir -p x64; \
	cp *.c *.S Makefile "$$d/"; \
	$(MAKE) -C "$$d" CC="$(X64CC)" variants hello; \
	for f in $(X64BINS); do cp -f "$$d/$$f" "x64/$$f.tmp" && mv -f "x64/$$f.tmp" "x64/$$f"; done
	@echo "built: $$(ls x64 | tr '\n' ' ')"

.PHONY: x64 verify-all verify-native stress test lint facts lv x64lv armhflv tools tools-native list list-by-arch clone-check clean-verify

$(TARGET): hello.c Makefile
	$(CC) $(CFLAGS) -o $@ $<

$(VULN): hello.c Makefile
	$(CC) $(VULN_CFLAGS) -o $@ $<

$(VULN_ASLR): hello.c gadgets.S Makefile
	$(CC) $(VULN_CFLAGS) -o $@ hello.c gadgets.S

$(SROP): hello_srop.c gadgets.S Makefile
	$(CC) $(SROP_CFLAGS) -o $@ hello_srop.c gadgets.S

$(STATIC): hello_static.c gadgets.S Makefile
	$(CC) $(STATIC_CFLAGS) -o $@ hello_static.c gadgets.S

$(PIVOT): hello_pivot.c gadgets.S Makefile
	$(CC) $(PIVOT_CFLAGS) -o $@ hello_pivot.c gadgets.S

$(DL): hello_dl.c gadgets.S Makefile
	$(CC) $(DL_CFLAGS) -o $@ hello_dl.c gadgets.S

$(FORK): hello_fork.c Makefile
	$(CC) $(CFLAGS) -O0 -g -o $@ hello_fork.c

$(PIE): hello_pie.c Makefile
	$(CC) $(CFLAGS) $(PIE_CFLAGS) -o $@ hello_pie.c

$(MPROTECT): hello_mprotect.c gadgets.S Makefile
	$(CC) $(MPROTECT_CFLAGS) -o $@ hello_mprotect.c gadgets.S

$(VULN_NX): hello.c gadgets.S Makefile
	$(CC) $(VULN_NX_CFLAGS) -o $@ hello.c gadgets.S

$(FMT): hello_fmt.c Makefile
	$(CC) $(CFLAGS) -o $@ $<

$(FMT_LAZY): hello_fmt.c Makefile
	$(CC) $(CFLAGS) -Wl,-z,relro,-z,lazy -o $@ $<

$(FORTIFY): hello_fmt.c Makefile
	$(CC) $(CFLAGS) -O1 -D_FORTIFY_SOURCE=2 -o $@ $<

$(FMT_WRITE): hello_fmt_write.c Makefile
	$(CC) $(CFLAGS) -o $@ $<

$(READ): hello_read.c Makefile
	$(CC) $(CFLAGS) -o $@ $<

$(SAFE): hello_safe.c Makefile
	$(CC) $(CFLAGS) -o $@ $<

$(WIN): hello_win.c Makefile
	$(CC) $(WIN_CFLAGS) -o $@ $<

# Lv23: 範囲検査の無い添字（CWE-129）。canary/NX/PIE 有効。未解決 GOT を書くので -z lazy。
# 3 アーキで hello_idx.c を共有し、マーカーだけ -DMARKER で差し替える。
$(IDX): hello_idx.c Makefile
	$(CC) -Wall -fstack-protector-all -fPIE -pie -z lazy -O0 -g -DMARKER='"PWNED_IDX_X64_LV23"' -o $@ $<

$(AARCH64_IDX): hello_idx.c Makefile
	$(AARCH64_CC) -Wall -fstack-protector-all -fPIE -pie -z lazy -O0 -g -DMARKER='"PWNED_IDX_AARCH64_LV23"' -o $@ $<

hello_armhf_idx: hello_idx.c Makefile
	$(ARMHF_CC) -Wall -marm -fstack-protector-all -fPIE -pie -z lazy -O0 -g -DMARKER='"PWNED_IDX_ARMHF_LV23"' -o $@ $<

$(GLOBAL): hello_global.c Makefile
	$(CC) $(CFLAGS) -o $@ $<

clean-verify:
	@for d in /tmp/hello-verify-*; do \
	  [ -d "$$d" ] || continue; \
	  [ -L "$$d" ] && continue; \
	  pid=$$(cat "$$d/.owner" 2>/dev/null || true); \
	  if [ -n "$$pid" ] && kill -0 "$$pid" 2>/dev/null; then continue; fi; \
	  rm -rf -- "$$d"; \
	done

clean: clean-verify
	rm -f $(TARGET) $(VARIANTS) $(AARCH64_BINS) $(ARMHF_BINS)
	rm -rf $(TOOLDIR)
	rm -rf x64 .x64build .x64build.*
	rm -rf .verify-all .tmp .pytest_cache .ruff_cache __pycache__ tests/__pycache__ tools/__pycache__
	rm -f core *.core
	@find levels_aarch64 levels_x64 levels_armhf -name __pycache__ -type d -prune -exec rm -rf {} + 2>/dev/null || true

$(AARCH64): hello_aarch64.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(VULN_CFLAGS) -o $@ hello_aarch64.c gadgets_aarch64.S

$(AARCH64_NX): hello_aarch64.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(VULN_NX_CFLAGS) -o $@ hello_aarch64.c gadgets_aarch64.S

$(AARCH64_PIE): hello_aarch64.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) -fno-stack-protector -z execstack -fPIE -pie -O0 -g -o $@ hello_aarch64.c gadgets_aarch64.S

# 既定防御（Canary + PIE + NX + Full RELRO）は Ubuntu 既定任せにせず -fstack-protector-strong -fPIE -pie -Wl,-z,relro,-z,now を明示する（T248）。
AARCH64_DEF_CFLAGS = $(CFLAGS) -fstack-protector-strong -fPIE -pie -O0 -g -Wl,-z,relro,-z,now

$(AARCH64_BIG): hello_aarch64_big.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(AARCH64_DEF_CFLAGS) -o $@ hello_aarch64_big.c gadgets_aarch64.S

$(AARCH64_FORK): hello_aarch64_fork.c Makefile
	$(AARCH64_CC) $(AARCH64_DEF_CFLAGS) -o $@ hello_aarch64_fork.c

$(AARCH64_PROT): hello_aarch64.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(AARCH64_DEF_CFLAGS) -o $@ hello_aarch64.c gadgets_aarch64.S

$(AARCH64_FMT): hello_aarch64_fmt.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(AARCH64_DEF_CFLAGS) -o $@ hello_aarch64_fmt.c gadgets_aarch64.S

$(AARCH64_DL): hello_aarch64_dl.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) -Wall -fno-stack-protector -no-pie -O0 -g -Wl,-z,relro,-z,lazy -o $@ hello_aarch64_dl.c gadgets_aarch64.S

$(AARCH64_STATIC): hello_aarch64_static.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) -Wall -fno-stack-protector -no-pie -O0 -g -static -o $@ hello_aarch64_static.c gadgets_aarch64.S

$(AARCH64_PIE_BRUTE): hello_aarch64_piebrute.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) -Wall -fno-stack-protector -fPIE -pie -O0 -g -o $@ hello_aarch64_piebrute.c gadgets_aarch64.S

$(AARCH64_PIVOT): hello_aarch64_pivot.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) -Wall -fno-stack-protector -no-pie -O0 -g -o $@ hello_aarch64_pivot.c gadgets_aarch64.S

$(AARCH64_FMT_LAZY): hello_aarch64_fmt.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(AARCH64_DEF_CFLAGS) -Wl,-z,relro,-z,lazy -o $@ hello_aarch64_fmt.c gadgets_aarch64.S

# FORTIFY は -O1 以上でしか効かない（-O0 では _chk 系に置き換わらない）ので -O1 にする
$(AARCH64_FMT_FORTIFY): hello_aarch64_fmt.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(CFLAGS) -fstack-protector-strong -fPIE -pie -O1 -D_FORTIFY_SOURCE=2 -g -o $@ hello_aarch64_fmt.c gadgets_aarch64.S

$(AARCH64_READ): hello_aarch64_read.c gadgets_aarch64.S Makefile
	$(AARCH64_CC) $(AARCH64_DEF_CFLAGS) -o $@ hello_aarch64_read.c gadgets_aarch64.S

$(AARCH64_SAFE): hello_aarch64_safe.c Makefile
	$(AARCH64_CC) $(AARCH64_DEF_CFLAGS) -o $@ hello_aarch64_safe.c

$(AARCH64_WIN): hello_aarch64_win.c Makefile
	$(AARCH64_CC) -Wall -fno-stack-protector -no-pie -O0 -g -o $@ hello_aarch64_win.c

$(AARCH64_GLOBAL): hello_aarch64_global.c Makefile
	$(AARCH64_CC) $(CFLAGS) -fPIE -pie -O0 -g -o $@ hello_aarch64_global.c

# aarch64 の生成物（clean が漏れないよう1か所にまとめる）
AARCH64_BINS = $(AARCH64) $(AARCH64_NX) $(AARCH64_PIE) $(AARCH64_PROT) $(AARCH64_FMT) \
               $(AARCH64_READ) $(AARCH64_FMT_LAZY) $(AARCH64_FMT_FORTIFY) $(AARCH64_PIVOT) \
               $(AARCH64_PIE_BRUTE) \
               $(AARCH64_STATIC) $(AARCH64_DL) $(AARCH64_BIG) $(AARCH64_FORK) \
               $(AARCH64_SAFE) $(AARCH64_WIN) $(AARCH64_GLOBAL) $(AARCH64_IDX)

aarch64: $(AARCH64_BINS)

# 単段階だけ回す。aarch64: make lv LV=12 / x64: make x64lv LV=Lv15
lv:
	@test -n "$(LV)" || { echo "LV= を指定すること（例: make lv LV=12）" >&2; exit 2; }
	/usr/bin/python3 exploit_aarch64.py --level="$(LV)"

x64lv:
	@test -n "$(LV)" || { echo "LV= を指定すること（例: make x64lv LV=Lv15）" >&2; exit 2; }
	/usr/bin/python3 exploit_x64.py --level="$(LV)"

armhflv:
	@test -n "$(LV)" || { echo "LV= を指定すること（例: make armhflv LV=Lv5）" >&2; exit 2; }
	/usr/bin/python3 exploit_armhf.py --level="$(LV)"

# 3アーキをビルドし直して、コンパイラの警告が 0 件であることを確かめる。
# 題材は「わざと溢れさせる」ものが多いので、警告は各ファイルで pragma を当てて抑制し、
# 新しく警告が出たらここで落とす（抑制の理由は各ファイルのコメントに書いてある）。
# ビルドが落ちたときに「警告 0 件」と言わない。以前は出力を grep していただけなので、
# コンパイル失敗（警告 0 件）で素通りしていた（実測: x86_64 ランナーの aarch64 がこれ）。
warncheck:
	@fail=0; for arch in aarch64 x64 armhf tools; do \
	  out=$$($(MAKE) -j1 -B $$arch 2>&1); rc=$$?; \
	  if [ "$$rc" -ne 0 ]; then \
	    echo "$$arch: ビルド失敗 (exit $$rc)"; echo "$$out" | tail -20; fail=1; continue; \
	  fi; \
	  n=$$(echo "$$out" | grep -c "warning:"); \
	  echo "$$arch: 警告 $$n 件"; \
	  if [ "$$n" -ne 0 ]; then echo "$$out" | grep "warning:" | head -10; fail=1; fi; \
	done; exit $$fail

# 静的な自己点検: シェル・Python の構文、README の内部リンク、C の警告
# shellcheck は tools/check_shell.sh が担当する（**無ければ失敗する**。以前は黙って
# 飛ばしていたので、入っていない環境ではシェル検査が丸ごと消えていた）。
lint:
	./tools/check_shell.sh
	/usr/bin/python3 -m compileall -q *.py tests/ tools/ levels_aarch64/ levels_x64/ levels_armhf/
	/usr/bin/python3 tools/check_readme.py
	/usr/bin/python3 tools/readme_facts.py
	/usr/bin/python3 -c 'import importlib.util, pathlib; p = pathlib.Path(".github/workflows/verify.yaml"); assert p.is_file(); spec = importlib.util.find_spec("yaml"); spec and __import__("yaml").safe_load(p.read_text(encoding="utf-8"))'

# README の実測値（.space / ガジェット / サイズ / svc）をバイナリと照合する。
# ビルドが要るので lint とは別に持ち、--require-all で未ビルドによるスキップも許さない（T84）。
facts:
	/usr/bin/python3 tools/readme_facts.py --require-all

# fmtpayload など、段階から切り出した部品の単体テスト（要 python3-pytest）
# python3-pytest-xdist が入っていれば -n auto で並列実行する（PYTEST_FLAGS= で直列に戻せる）。
PYTEST_FLAGS ?= $(shell /usr/bin/python3 -c 'import xdist; print("-n auto")' 2>/dev/null)
# 大量のファイルコピーを伴う pytest 一時領域は tmpfs (/tmp) や /var ではなく repo/.tmp を使う
PYTEST_TMPDIR := $(if $(filter /tmp /tmp/% /var /var/%,$(TMPDIR)),$(CURDIR)/.tmp,$(or $(TMPDIR),$(CURDIR)/.tmp))
# 単体テスト。**ビルド成果物が無いと 12 件が skip する**（README の実測値・relro・
# armhf の配線はバイナリを読むため）。黙って守備範囲が縮まないよう、足りない成果物を
# ここで名指しする。ビルド込みで必ず 0 skip にしたいときは `make test-full`。
test:
	@missing=""; \
	for f in $(AARCH64) $(ARMHF) x64/hello; do [ -e "$$f" ] || missing="$$missing $$f"; done; \
	if [ -n "$$missing" ]; then \
	  echo "注意: 成果物が無いので一部のテストが skip する:$$missing"; \
	  echo "      （make aarch64 armhf x64 でビルドするか、make test-full）"; \
	fi
	@mkdir -p "$(PYTEST_TMPDIR)"
	TMPDIR="$(PYTEST_TMPDIR)" /usr/bin/python3 -m pytest -q $(PYTEST_FLAGS) tests/

# ビルド込みの単体テスト（CI と同じ 0 skip）。ローカルの速いループは `make test` のまま。
test-full:
	$(MAKE) aarch64 armhf x64
	@mkdir -p "$(PYTEST_TMPDIR)"
	TMPDIR="$(PYTEST_TMPDIR)" /usr/bin/python3 -m pytest -q $(PYTEST_FLAGS) tests/

# clean build から全段階の期待結果を検証する（要 checksec / python3-pwntools）
verify:
	./verify.sh $(VERIFY_FLAGS)

# ホストのアーキテクチャで、そのアーキの段階をネイティブに回す（CI と手元の共通入口）。
#   aarch64 ホスト … そのまま verify.sh
#   x86_64 ホスト  … x64 をホストの cc でビルドして verify_x64.sh（qemu を通さない）
verify-native:
	@case "$$(uname -m)" in \
	  aarch64|arm64) \
	    echo "== native: aarch64 =="; ./verify.sh $(VERIFY_FLAGS) ;; \
	  x86_64|amd64) \
	    echo "== native: x86_64 =="; $(MAKE) x64 X64CC=cc && ./verify_x64.sh $(VERIFY_FLAGS) ;; \
	  *) echo "未対応のアーキテクチャ: $$(uname -m)" >&2; exit 1 ;; \
	esac

# まっさらな clone で「読者の初回体験」が通るか（git への入れ忘れを捕まえる）。
# 手元の作業ツリーでは絶対に出ない事故なので、出す前に1回回す。
clone-check:
	@# プロファイル HOME は .home なので、指定が無ければ実行ユーザの agent ソケットを探す（T144）
	SSH_AUTH_SOCK=$${SSH_AUTH_SOCK:-$$(ls -t "$${HOME}/.ssh/agent/"*.agent.* 2>/dev/null | head -1)} ./tools/clone_check.sh

# 3アーキの段階を1枚の表にして出す（README とは独立に registry から直に読む）。
list:
	/usr/bin/python3 tools/list_stages.py

# アーキごとの縦一覧（題材・緩和策・説明つき）
list-by-arch:
	/usr/bin/python3 tools/list_stages.py --by-arch

# 計測用の道具（段階ではない）。README に書いてある手順をターゲットにしただけのもの。
# アーキごとに正しいクロスコンパイラで作り、`tools/` に置く（生成物は gitignore）。
TOOLDIR = tools/bin
SIGDUMP_A64 = $(TOOLDIR)/sigframe_dump
SIGDUMP_X64 = $(TOOLDIR)/sigframe_dump_x64
SIGDUMP_ARMHF = $(TOOLDIR)/sigframe_dump_armhf
CETPROBE = $(TOOLDIR)/cet_probe

$(TOOLDIR):
	@mkdir -p $(TOOLDIR)

tools: $(SIGDUMP_A64) $(SIGDUMP_X64) $(SIGDUMP_ARMHF) $(CETPROBE)
	@echo "built: $(SIGDUMP_A64) $(SIGDUMP_X64) $(SIGDUMP_ARMHF) $(CETPROBE)"

tools-native:
	@case "$$(uname -m)" in \
	  aarch64|arm64) $(MAKE) $(SIGDUMP_A64) ;; \
	  x86_64|amd64) $(MAKE) $(SIGDUMP_X64) $(CETPROBE) X64CC=cc ;; \
	  *) echo "未対応のアーキテクチャ: $$(uname -m)" >&2; exit 1 ;; \
	esac

$(SIGDUMP_A64): sigframe_dump.c Makefile | $(TOOLDIR)
	$(AARCH64_CC) -Wall -O0 -o $@ $<

$(SIGDUMP_X64): sigframe_dump_x64.c Makefile | $(TOOLDIR)
	$(X64CC) -Wall -O0 -o $@ $<

$(SIGDUMP_ARMHF): sigframe_dump_armhf.c Makefile | $(TOOLDIR)
	$(ARMHF_CC) -Wall -O0 -o $@ $<

# CET は x86_64 の CPU 機能なので、x86_64 向けにビルドする（動かすのは x64 ホスト上）。
$(CETPROBE): cet_probe.c Makefile | $(TOOLDIR)
	$(X64CC) -Wall -O0 -o $@ $<

# 3アーキをまとめて回す。ビルドは先に済ませ、検証は tools/verify_all.sh が並列で走らせる
# （3つは独立なので直列に並べる理由がない。ログは .verify-all/<arch>.log）。
verify-all: aarch64 x64 armhf
	./tools/verify_all.sh $(VERIFY_FLAGS)

# 夜間 cron と同じ条件をローカルで回す（全段階を2回ずつ＋確率系は10回）。
# 1発勝負の段階に残るタイミング依存の取りこぼしを炙り出すための、重いほうの通し。
stress: aarch64 x64 armhf
	./tools/verify_all.sh --repeat 2

.PHONY: verify

.PHONY: all variants aarch64 armhf clean warncheck
