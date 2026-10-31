@ armhf（32bit ARM）用の固定ガジェット。
@ この箱の CPU は AArch32 を実行できないので、実行は必ず qemu-arm 越しになる。
@ 題材は -no-pie でビルドするので、この中のシンボルのアドレスは固定になる。
@ アドレスは `arm-linux-gnueabihf-nm hello_armhf` で確認できる（levels_armhf/common.py が照合する）。

	.syntax unified
	.arm
	.text

@ `bx sp`。関数の戻り先（pc）を sp に差し替えて、スタック上のシェルコードへ飛ばす。
@ aarch64 の `br x16` に当たる役割。lr をそのまま使うと bx lr で自分に戻ってくるので、
@ 「戻り先アドレスを書けない」場面（scanf の空白バイト制約）ではこの形が要る。
	.global armhf_jump_sp
	.type armhf_jump_sp, %function
	.p2align 2
armhf_jump_sp:
	bx	sp
	.size armhf_jump_sp, .-armhf_jump_sp

@ ---- Lv9（静的リンクで syscall を ROP で叩く）用 --------------------------------
@ `pop {r0, r1, r2, r7, pc}` … syscall の引数と番号をまとめて積める。
@ レジスタ番号とpc の組み合わせが空白バイト（0x09-0x0d, 0x20）を作らないかは
@ ビルド後に levels_armhf/lv09_static_syscall.py が検算する。
	.global armhf_pop_syscall
	.type armhf_pop_syscall, %function
	.p2align 2
armhf_pop_syscall:
	pop	{r0, r1, r2, r7, pc}
	.size armhf_pop_syscall, .-armhf_pop_syscall

@ `svc #0 ; pop {r0, r7, pc}` … syscall を撃ってから続きのチェーンへ。
@ 関数呼び出しと違って lr を汚さないので、多段のチェーンが組める。
	.global armhf_svc_continue
	.type armhf_svc_continue, %function
	.p2align 2
armhf_svc_continue:
	svc	#0
	pop	{r0, r7, pc}
	.size armhf_svc_continue, .-armhf_svc_continue

@ ---- Lv16（mprotect で NX を外す）用 -------------------------------------------
@ `pop {r1, r2, r7, pc}` … r0 を保ったまま、mprotect の残りの引数と番号を積む。
@ `pop {r0, r1, r2, r7, pc}` だと r0（ページアドレス）を潰してしまうので分けてある。
	.global armhf_pop_r1r2r7
	.type armhf_pop_r1r2r7, %function
	.p2align 2
armhf_pop_r1r2r7:
	pop	{r1, r2, r7, pc}
	.size armhf_pop_r1r2r7, .-armhf_pop_r1r2r7

@ `mov r0, sp ; bic r0, r0, #0xfff` … いま自分が載っているページを r0 に入れる。
@ これがあるので、スタックのアドレスをリークしなくても mprotect を呼べる
@ （qemu のゲストスタックは /proc/<pid>/maps に出ないので、リーク手段が無い）。
	.global armhf_sp_page
	.type armhf_sp_page, %function
	.p2align 2
armhf_sp_page:
	mov	r0, sp
	@ ARM の即値は 0xfff を直接エンコードできない（invalid constant after fixup）ので、
	@ 12 ビット右シフトしてから戻す。下位 12 ビットが 0 になる = ページ境界。
	lsr	r0, r0, #12
	lsl	r0, r0, #12
	pop	{pc}
	.size armhf_sp_page, .-armhf_sp_page

@ ---- Lv17（フレームを壊してピボット）用 --------------------------------------
@ `pop {r0, pc}` … ピボット先（.bss の stage）を受け取る。
	.global armhf_pop_r0
	.type armhf_pop_r0, %function
	.p2align 2
armhf_pop_r0:
	pop	{r0, pc}
	.size armhf_pop_r0, .-armhf_pop_r0

@ `mov sp, r0 ; pop {r4, r5, r6, r7, pc}` … sp を攻撃者の用意した領域へ移す。
@ 移した先に「2段目のチェーン」を置いておく（aarch64 の `leave; ret` 相当）。
	.global armhf_pivot
	.type armhf_pivot, %function
	.p2align 2
armhf_pivot:
	mov	sp, r0
	pop	{r4, r5, r6, r7, pc}
	.size armhf_pivot, .-armhf_pivot

@ 出力の証拠にする文字列（バイナリ内なので固定アドレスで指せる）。
	.global armhf_msg_lv20
armhf_msg_lv20:
	.asciz "PWNED_ARMHF_LV20"

	.global armhf_msg_lv11
armhf_msg_lv11:
	.asciz "PWNED_ARMHF_LV11"

	.global armhf_msg_lv9
armhf_msg_lv9:
	.asciz "PWNED_ARMHF_LV9"
