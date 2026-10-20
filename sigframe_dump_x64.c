/*
 * x86_64 版: カーネル（または qemu）が積む rt_sigframe をそのまま保存して調べる道具。
 *
 * SROP は「rt_sigreturn に食わせるフレーム」を自分で組み立てる攻撃なので、
 * 実物のレイアウトを知らないと 8 バイトずれたまま原因が分からないことがある
 * （aarch64 側で実際に踏んだ）。ここでは SIGUSR1 のハンドラで ucontext から
 * 128 バイト戻った位置をフレーム先頭とみなし、4608 バイト保存して
 * 主要なフィールドのオフセットを出す。
 *
 * qemu-user 越しに走らせると、qemu が合成するフレームを見ることになる。
 * ネイティブのカーネルと比べたいときは同じバイナリを x86_64 ホストで動かす。
 */
#define _GNU_SOURCE
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <ucontext.h>
#include <unistd.h>

#define FRAME_BYTES 4608
#define BACK 128

static unsigned char frame[FRAME_BYTES];

static void handler(int sig, siginfo_t *si, void *ctx)
{
    (void)sig;
    (void)si;
    ucontext_t *uc = (ucontext_t *)ctx;
    unsigned char *start = (unsigned char *)uc - BACK;

    memcpy(frame, start, FRAME_BYTES);

    printf("uc_off=%ld\n", (long)((unsigned char *)uc - start));
    printf("mc_off=%ld\n", (long)((unsigned char *)&uc->uc_mcontext - start));
    printf("rip=%#llx rsp=%#llx rax=%#llx\n",
           (unsigned long long)uc->uc_mcontext.gregs[REG_RIP],
           (unsigned long long)uc->uc_mcontext.gregs[REG_RSP],
           (unsigned long long)uc->uc_mcontext.gregs[REG_RAX]);
    printf("fpregs_ptr=%p\n", (void *)uc->uc_mcontext.fpregs);

    /* フレーム全体を hex で出す（Python 側でパースする） */
    printf("frame=");
    for (int i = 0; i < FRAME_BYTES; i++) {
        printf("%02x", frame[i]);
    }
    printf("\n");
    fflush(stdout);
    _exit(0);
}

int main(void)
{
    struct sigaction sa;

    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGUSR1, &sa, NULL) != 0) {
        perror("sigaction");
        return 1;
    }
    raise(SIGUSR1);
    return 0;
}
