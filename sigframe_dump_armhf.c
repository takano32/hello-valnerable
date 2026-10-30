/*
 * armhf の `rt_sigreturn` が読むフレームのレイアウトを実測する道具。
 *
 * SROP を組むには「カーネルがどこから arm_pc を読むか」を正確に知る必要がある。
 * 構造体の定義（glibc の <sys/ucontext.h>）から offsetof を出し、さらに
 * 実際にシグナルを起こして**カーネルが組んだフレーム**を生のワードとして並べ、
 * ハンドラ時点の実レジスタと突き合わせる。
 *
 *   arm-linux-gnueabihf-gcc -Wall -O0 -o /tmp/sigframe_dump_armhf sigframe_dump_armhf.c
 *   qemu-arm -L /usr/arm-linux-gnueabihf /tmp/sigframe_dump_armhf
 */
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <ucontext.h>
#include <unistd.h>

static void handler(int sig, siginfo_t *info, void *ctx)
{
    unsigned long *w = (unsigned long *)ctx;
    unsigned long r0, sp, lr, pc, cpsr;

    (void)sig;

    /* ハンドラ時点の実レジスタ（フレームの中身と一致するはず） */
    __asm__ volatile("mov %0, r0" : "=r"(r0));
    __asm__ volatile("mov %0, sp" : "=r"(sp));
    __asm__ volatile("mov %0, lr" : "=r"(lr));
    __asm__ volatile("mov %0, pc" : "=r"(pc));
    __asm__ volatile("mrs %0, cpsr" : "=r"(cpsr));

    printf("sizeof(ucontext_t) = %zu\n", sizeof(ucontext_t));
    printf("offsetof(uc_mcontext) = %zu\n", offsetof(ucontext_t, uc_mcontext));
    printf("offsetof(sigcontext.arm_r0)   = %zu\n", offsetof(struct sigcontext, arm_r0));
    printf("offsetof(sigcontext.arm_sp)   = %zu\n", offsetof(struct sigcontext, arm_sp));
    printf("offsetof(sigcontext.arm_lr)   = %zu\n", offsetof(struct sigcontext, arm_lr));
    printf("offsetof(sigcontext.arm_pc)   = %zu\n", offsetof(struct sigcontext, arm_pc));
    printf("offsetof(sigcontext.arm_cpsr) = %zu\n", offsetof(struct sigcontext, arm_cpsr));
    printf("実際のレジスタ: r0=%#lx sp=%#lx lr=%#lx pc=%#lx cpsr=%#lx\n",
           r0, sp, lr, pc, cpsr);

    /* カーネルが組んだフレームを生のワードとして並べる（先頭 40 ワード） */
    printf("フレームの生ワード（先頭 40）:\n");
    for (int i = 0; i < 40; i++) {
        printf("  [%3lu] %#010lx%s\n", (unsigned long)i * 4UL, w[i],
               (w[i] == pc) ? "  <= pc と一致" :
               (w[i] == sp) ? "  <= sp と一致" :
               (w[i] == lr) ? "  <= lr と一致" : "");
    }
    fflush(stdout);
    _exit(0);
}

int main(void)
{
    struct sigaction sa = {0};

    setvbuf(stdout, NULL, _IONBF, 0);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }
    printf("SIGUSR1 を自分に送る（ucontext_t の %zu バイトを覗く）\n", sizeof(ucontext_t));
    raise(SIGUSR1);
    return 0;
}
