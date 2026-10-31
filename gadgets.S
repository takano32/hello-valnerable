/*
 * gadgets.S — ASLR 突破の学習用に、最小限の ROP ガジェットを供給する。
 *
 * 極小の hello.c をコンパイルしただけのバイナリには `pop rdi; ret` のような
 * 引数設定ガジェットが含まれない（__libc_csu_init も glibc 2.34+ で廃止）。
 * 現実のある程度の規模のプログラムにはこの種のガジェットがいくらでも存在するので、
 * 「リークして ret2libc する」という手法そのものを学べるよう、ここで補う。
 *
 * hello.c には一切手を加えていない点に注意（これは別途リンクするだけ）。
 */
    .intel_syntax noprefix
    .text

    .globl  gadget_pop_rdi
# Lv11（引数を積んで libc の関数を呼ぶ）用の文字列
    .globl gadget_msg_lv11
gadget_msg_lv11:
    .asciz "PWNED_X64_LV11"

gadget_pop_rdi:
    pop     rdi
    ret

    .globl  gadget_pop_rsi
gadget_pop_rsi:
    pop     rsi
    ret

    /* jmp rsp: 実行可能スタック上のシェルコードへ、スタックアドレスを知らずに飛ぶ。
       バイナリは -no-pie なのでこのアドレスは固定 → ASLR があっても使える。 */
    .globl  gadget_jmp_rsp
gadget_jmp_rsp:
    jmp     rsp

    /* NX 有効時の 2 段目受信用。stdio(scanf) は一度 EOF を踏むと sticky で
       読めなくなるので、生の read(2) syscall で fd 0 から直接読み込む。
       こうすれば stdio の EOF 状態に影響されず、かつ空白バイト制約も無い。 */
    .globl  gadget_pop_rax
gadget_pop_rax:
    pop     rax
    ret

    .globl  gadget_pop_rdx
gadget_pop_rdx:
    pop     rdx
    ret

    .globl  gadget_pop_rsp
gadget_pop_rsp:
    pop     rsp
    ret

    .globl  gadget_syscall
gadget_syscall:
    syscall
    ret

    .section .note.GNU-stack,"",@progbits

/* Lv1-qemu 用: スタックのページを rdi に置く（アドレスを知らなくても mprotect できる）。 */
    .text
    .globl  gadget_stack_page
gadget_stack_page:
    push    rsp
    pop     rdi
    and     rdi, -4096
    ret

/* Lv20（静的リンク）用: execve に渡す "/bin/sh -c <コマンド>"。
   -no-pie でリンクするので、どちらも絶対アドレスで埋め込まれる。

   コマンドを -c で渡すのは、入力が read(2) のループで EOF まで来ているため。
   stdin が閉じたあとの対話シェルは何も出来ないので、シェル自身に1回で
   仕事をさせる（判定用の文字列もシェル側の出力として出てくる）。 */
    .data
    .p2align 3
    .globl  binsh_cmd
binsh_cmd:
    .asciz  "/bin/sh"

    .globl  arg_dashc
arg_dashc:
    .asciz  "-c"

    .globl  arg_cmd
arg_cmd:
    .asciz  "id; echo STATIC_X64_OK"

    .p2align 3
    .globl  argv_exec
argv_exec:
    .quad   binsh_cmd
    .quad   arg_dashc
    .quad   arg_cmd
    .quad   0

/* Lv16（ピボット）用: 段階ごとに判定文字列を分けておくと、どのチェーンが走ったか
   出力だけで区別できる。 */
    .globl  arg_cmd_pivot
arg_cmd_pivot:
    .asciz  "id; echo PIVOT_X64_OK"

    .p2align 3
    .globl  argv_exec_pivot
argv_exec_pivot:
    .quad   binsh_cmd
    .quad   arg_dashc
    .quad   arg_cmd_pivot
    .quad   0
