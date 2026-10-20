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
