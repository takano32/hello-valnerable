#include <stdio.h>
#include <signal.h>
#include <ucontext.h>
#include <stdint.h>
#include <string.h>

/* カーネルが実際に積んだ rt_sigframe を /tmp/frame.bin に丸ごと保存する。
 * ハンドラ入口の ucontext は frame + 128。x19/x20 に目印を入れて、
 * regs の位置を実測で確定する。 */

#define FRAME_LEN 4608

static void handler(int sig, siginfo_t *si, void *uc_)
{
    unsigned char *frame = (unsigned char *)uc_ - 128;
    FILE *fp = fopen("/tmp/frame.bin", "wb");
    fwrite(frame, 1, FRAME_LEN, fp);
    fclose(fp);
    printf("saved %d bytes\n", FRAME_LEN);

    for (size_t off = 0; off + 8 <= FRAME_LEN; off += 8) {
        uint64_t v;
        memcpy(&v, frame + off, 8);
        if (v == 0x1919191919191919ULL) printf("x19 at frame+%zu\n", off);
        if (v == 0x2020202020202020ULL) printf("x20 at frame+%zu\n", off);
    }
}

int main(void)
{
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGUSR1, &sa, NULL);

    register uint64_t x19 asm("x19") = 0x1919191919191919ULL;
    register uint64_t x20 asm("x20") = 0x2020202020202020ULL;
    asm volatile("" :: "r"(x19), "r"(x20));
    raise(SIGUSR1);
    return 0;
}
