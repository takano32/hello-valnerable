/*
 * AArch64 用のガジェット供給。
 * 現実のプログラムなら必ず持っている epilogue 相当を、教材用に明示的に置く。
 *
 *   gadget_exec_cmd: execve("/bin/sh", {"/bin/sh","-c",cmd,NULL}, NULL)
 *       libc のアドレスを知らなくても、固定アドレスだけでコマンドを実行できる。
 *
 *   gadget_jmp_sp: mov x16, sp ; br x16
 *       スタック上に置いたコードへ飛ぶ。NX の有無だけを切り分けるための対照実験に使う。
 *
 *   gadget_set_x0: ldp x0, x30, [sp, #8]! ; ret
 *       [sp+8] -> x0（第1引数）、[sp+16] -> x30（ret の飛び先）。
 *       前置きの +8 はスタックの 16 バイト境界を合わせるため。vuln の epilogue 直後の
 *       sp は buf+280 で 16 バイト境界から 8 ずれているので、そのまま ret すると
 *       呼び先の関数が alignment 違反の状態で走ってしまう。
 *
 *   binsh / cmd: 文字列。PIE 無効なのでアドレスは固定。
 *
 * 注意: scanf("%s") は空白文字（0x09-0x0d, 0x20）で入力を切る。
 * ペイロードに埋めるアドレスは、そのバイトを含まないものを選ぶ必要がある。
 * （実際 0x40000009bf90 のような libc アドレスは 0x09 を含むため切られた）
 */

.text
.global gadget_jmp_sp
.type gadget_jmp_sp, %function
gadget_jmp_sp:
    add x16, sp, #0        /* mov x16, sp */
    br  x16
.size gadget_jmp_sp, . - gadget_jmp_sp

.global gadget_set_x0
.type gadget_set_x0, %function
gadget_set_x0:
    ldp x0, x30, [sp, #8]!
    ret
.size gadget_set_x0, . - gadget_set_x0

/*
 * 0x674 バイトの詰め物。
 * scanf("%s") は空白文字で入力を切るので、飛び先アドレスの下位バイトに
 * 0x09-0x0d / 0x20 が入ると届かない。
 * ベースはページ境界なので、オフセットの下位 2 バイトがそのままアドレスに出る。
 * 詰め物なしだと 0xa08（2 バイト目が 0x0a）、0x100 ずらすと 0xb08（0x0b）で
 * どちらも空白文字になるため、ここで 0x67c ずらして
 * 非 PIE 版 0xe08 / PIE 版 0x1084 に置いている。
 * x86 で 0x0a を含むアドレスを避けるのと同じ理由（ARM は 0x0b も食らう）。
 */
.space 0x674

.global gadget_exec_cmd
.type gadget_exec_cmd, %function
gadget_exec_cmd:
    adrp x0, binsh
    add  x0, x0, :lo12:binsh
    adrp x1, argv
    add  x1, x1, :lo12:argv
    mov  x2, xzr
    mov  x8, #221          /* __NR_execve */
    svc  #0
.size gadget_exec_cmd, . - gadget_exec_cmd

.data
.global binsh
.type binsh, %object
binsh:
    .asciz "/bin/sh"
.size binsh, . - binsh

.global dashc
dashc:
    .asciz "-c"

.global cmd
.type cmd, %object
cmd:
    .asciz "id; uname -m; echo PWNED_AARCH64"
.size cmd, . - cmd

.global argv
.type argv, %object
argv:
    .quad binsh
    .quad dashc
    .quad cmd
    .quad 0
.size argv, . - argv
