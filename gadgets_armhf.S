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
