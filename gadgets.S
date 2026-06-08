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

    .section .note.GNU-stack,"",@progbits
