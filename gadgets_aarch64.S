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
 *   gadget_set_x0: ldp x0, x30, [sp], #16 ; ret
 *       [sp] -> x0（第1引数）、[sp+8] -> x30（ret の飛び先）。
 *       vuln の epilogue 直後の sp は buf+280 で 16 バイト境界に乗っているので、
 *       この形でそのまま system を境界どおりに呼べる（Lv10 が使う）。
 *
 *   gadget_set_x0_aligned: ldp x0, x30, [sp, #8]! ; ret
 *       sp が 16 バイト境界から 8 ずれている場面向け。前置きの +8 で境界を合わせる。
 *
 *   binsh / cmd: 文字列。PIE 無効なのでアドレスは固定。
 *
 * 注意: scanf("%s") は空白文字（0x09-0x0d, 0x20）で入力を切る。
 * ペイロードに埋めるアドレスは、そのバイトを含まないものを選ぶ必要がある。
 * （実際 0x40000009bf90 のような libc アドレスは 0x09 を含むため切られた）
 */

.text
/* 4 バイトの詰め物。scanf("%s") は空白文字で切るので、ペイロードに埋める
 * ガジェットのアドレスの下位バイトが 0x09-0x0d / 0x20 だと送れない。
 * ここで全体を 4 バイトずらして、gadget_exec_cmd の下位バイトを 0x10 系に逃がす。 */
.space 4
.global gadget_jmp_sp
.type gadget_jmp_sp, %function
gadget_jmp_sp:
    add x16, sp, #0        /* mov x16, sp */
    br  x16
.size gadget_jmp_sp, . - gadget_jmp_sp

.global gadget_set_x0
.type gadget_set_x0, %function
gadget_set_x0:
    ldp x0, x30, [sp], #16
    ret
.size gadget_set_x0, . - gadget_set_x0

/*
 * Lv10 (ret2libc) 用。vuln の epilogue 直後の sp は 16 バイト境界から 8 ずれているので、
 * 前置きの +8 で境界を合わせてから ret する。ROP チェーンでは使わない。
 */
.global gadget_set_x0_aligned
.type gadget_set_x0_aligned, %function
gadget_set_x0_aligned:
    ldp x0, x30, [sp, #8]!
    ret
.size gadget_set_x0_aligned, . - gadget_set_x0_aligned

/*
 * ROP チェーン用。aarch64 の ret は x30 を見るので、各ガジェットが
 * 「設定したいレジスタ」と「次に飛ぶ先 (x30)」を同時にスタックから取る形になる。
 * x86 の pop rdi ; ret の感覚で繋ぐと、x30 を更新し忘れて暴走する。
 */
.global gadget_set_x1
.type gadget_set_x1, %function
gadget_set_x1:
    ldp x1, x30, [sp], #16
    ret
.size gadget_set_x1, . - gadget_set_x1

.global gadget_set_x2
.type gadget_set_x2, %function
gadget_set_x2:
    ldp x2, x30, [sp], #16
    ret
.size gadget_set_x2, . - gadget_set_x2

.global gadget_set_x8
.type gadget_set_x8, %function
gadget_set_x8:
    ldp x8, x30, [sp], #16
    ret
.size gadget_set_x8, . - gadget_set_x8

.global gadget_syscall
.type gadget_syscall, %function
gadget_syscall:
    svc #0
    ret
.size gadget_syscall, . - gadget_syscall

/*
 * SROP の入口。x8 = 139 (__NR_rt_sigreturn) にして svc すると、
 * カーネルが sp の指す rt_sigframe から全レジスタを復元する。
 * aarch64 は syscall 番号が x8 なので、この1命令で足りる。
 */
.global gadget_sigreturn
.type gadget_sigreturn, %function
gadget_sigreturn:
    mov x8, #139
    svc #0
.size gadget_sigreturn, . - gadget_sigreturn

/*
 * 0x64c バイトの詰め物。
 * scanf("%s") は空白文字で入力を切るので、飛び先アドレスの下位バイトに
 * 0x09-0x0d / 0x20 が入ると届かない。
 * ベースはページ境界なので、オフセットの下位 2 バイトがそのままアドレスに出る。
 * 詰め物なしだと 0xa08（2 バイト目が 0x0a）、0x100 ずらすと 0xb08（0x0b）で
 * どちらも空白文字になるため、ここで 0x64c ずらして
 * 非 PIE 版 0xe14 / PIE 版 0x1290 に置いている（実測: nm で確認。
 * 数値を変えたら tools/readme_facts.py が README と突き合わせる）。
 * x86 で 0x0a を含むアドレスを避けるのと同じ理由（ARM は 0x0b も食らう）。
 */
.space 0x64c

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
    .asciz "id; echo GADGET_EXEC_UNEXPECTED "
.size cmd, . - cmd

.balign 8
.global argv
.type argv, %object
argv:
    .quad binsh
    .quad dashc
    .quad cmd
    .quad 0
.size argv, . - argv

/* ROP チェーン段階（Lv11）用のコマンドと argv */
.global cmd_rop
.type cmd_rop, %object
cmd_rop:
    .asciz "id; uname -m; echo PWNED_ROP_AARCH64"
.size cmd_rop, . - cmd_rop

.balign 8
.global argv_rop
.type argv_rop, %object
argv_rop:
    .quad binsh
    .quad dashc
    .quad cmd_rop
    .quad 0
.size argv_rop, . - argv_rop

/* 段階ごとの固有マーカー。
 * verify は台帳の marker が出力に出たかで PASS/FAIL を決めるので、段階ごとに
 * 違う文字列を出させる（共通マーカーだと「別の段階の出力でも通る」余地が残る）。
 * 空白は ${IFS} で送るので、シェルが動いた時だけ "PWNED_... OK" に展開される。 */
.macro stage_cmd name, text
.global cmd_\name
.type cmd_\name, %object
cmd_\name:
    .asciz "\text"
.size cmd_\name, . - cmd_\name
.balign 8
.global argv_\name
.type argv_\name, %object
argv_\name:
    .quad binsh
    .quad dashc
    .quad cmd_\name
    .quad 0
.size argv_\name, . - argv_\name
.endm

stage_cmd lv10, "id;uname${IFS}-m;echo${IFS}PWNED_LIBC_AARCH64_LV10${IFS}OK"
stage_cmd lv11, "id;uname${IFS}-m;echo${IFS}PWNED_ROP_AARCH64_LV11${IFS}OK"
stage_cmd lv14, "id;uname${IFS}-m;echo${IFS}PWNED_ROP_AARCH64_LV14${IFS}OK"
stage_cmd lv16, "id;uname${IFS}-m;echo${IFS}PWNED_ROP_AARCH64_LV16${IFS}OK"

/* 段階ごとの execve ガジェット（argv だけ差し替え）。
 * 固定マーカーを共有すると「その段階の出力か」を verify が見分けられないので、
 * 段階ごとに cmd/argv/gadget を分ける。 */
.macro stage_exec name
.section .text
.balign 4
.global gadget_exec_cmd_\name
.type gadget_exec_cmd_\name, %function
gadget_exec_cmd_\name:
    adrp x0, binsh
    add  x0, x0, :lo12:binsh
    adrp x1, argv_\name
    add  x1, x1, :lo12:argv_\name
    mov  x2, xzr
    mov  x8, #221
    svc  #0
.size gadget_exec_cmd_\name, . - gadget_exec_cmd_\name
.endm

stage_cmd lv1,  "id;uname${IFS}-m;echo${IFS}PWNED_AARCH64_LV1${IFS}OK"
stage_cmd lv2,  "id;uname${IFS}-m;echo${IFS}PWNED_AARCH64_LV2${IFS}OK"
stage_cmd lv3,  "id;uname${IFS}-m;echo${IFS}PWNED_AARCH64_LV3${IFS}OK"
stage_cmd lv5,  "id;uname${IFS}-m;echo${IFS}PWNED_AARCH64_LV5${IFS}OK"
stage_cmd lv6,  "id;uname${IFS}-m;echo${IFS}PWNED_AARCH64_LV6${IFS}OK"
stage_cmd lv12, "id;uname${IFS}-m;echo${IFS}PWNED_AARCH64_LV12${IFS}OK"

stage_exec lv1
stage_exec lv2
stage_exec lv3
stage_exec lv5
stage_exec lv6
stage_exec lv12

/* Lv17 用: svc の直後に sp へ飛ぶ。
 * aarch64 の ret は br x30 なので、`svc; ret` の形だと svc を呼んだのと同じ
 * アドレスに戻ってきて無限ループになる（x30 は svc では変わらない）。
 * そこで svc の後に sp へ分岐して、スタック上のコードへ渡す。 */
/* Lv21 用: x3/x4/x5 を積む（mmap の引数を揃えるため） */
.section .text
.balign 4
.global gadget_set_x3
.type gadget_set_x3, %function
gadget_set_x3:
    ldp x3, x30, [sp], #16
    ret
.size gadget_set_x3, . - gadget_set_x3

.section .text
.balign 4
.global gadget_set_x4
.type gadget_set_x4, %function
gadget_set_x4:
    ldp x4, x30, [sp], #16
    ret
.size gadget_set_x4, . - gadget_set_x4

.section .text
.balign 4
.global gadget_set_x5
.type gadget_set_x5, %function
gadget_set_x5:
    ldp x5, x30, [sp], #16
    ret
.size gadget_set_x5, . - gadget_set_x5

/* Lv21 用: x16 を積む。aarch64 の動的リンカは x16 から relocation index を作る。 */
.section .text
.balign 4
.global gadget_set_x16
.type gadget_set_x16, %function
gadget_set_x16:
    ldp x16, x30, [sp], #16
    ret
.size gadget_set_x16, . - gadget_set_x16

.section .text
.balign 4
.global gadget_svc_jmp_sp
.type gadget_svc_jmp_sp, %function
gadget_svc_jmp_sp:
    svc #0
    add x16, sp, #0        /* mov x16, sp */
    br  x16
.size gadget_svc_jmp_sp, . - gadget_svc_jmp_sp

/* Lv17 用: svc の後に x30 をスタックから1つだけ拾って続行する。
 * `svc; ret` だと x30 が変わらないので同じ場所に戻って無限ループになる。
 * ldr（post-index）なので 8 バイトだけ進み、次のガジェットへ渡せる。 */
.section .text
.balign 4
.global gadget_svc_next
.type gadget_svc_next, %function
gadget_svc_next:
    svc #0
    ldp x30, xzr, [sp], #16    /* SP は 16 バイト境界を保つ（8 だけ動かすと SIGBUS） */
    ret
.size gadget_svc_next, . - gadget_svc_next

/* Lv20（静的リンク）用: 独自マーカーを出すコマンド */
.section .data
.balign 8
.global cmd_static
.type cmd_static, %object
cmd_static:
    .asciz "id; uname -m; echo PWNED_STATIC_AARCH64"
.size cmd_static, . - cmd_static

.balign 8
.global argv_static
.type argv_static, %object
argv_static:
    .quad binsh
    .quad dashc
    .quad cmd_static
    .quad 0
.size argv_static, . - argv_static
