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

@ 出力の証拠にする文字列（バイナリ内なので固定アドレスで指せる）。
	.global armhf_msg_lv9
armhf_msg_lv9:
	.asciz "PWNED_ARMHF_LV9"
