#include <unistd.h>
#include <stdio.h>
#include <stdlib.h>

/*
 * armhf 版 Lv7（番外）: ret2win（Lv14 SROP-blocked の検証用にも使う）。
 *
 * canary 無し・No PIE なので、戻り先を `win()` の固定アドレスにすれば勝ち。
 * Lv5（canary + PIE でリークが要る）との対照で「防御が1つ減ると何が楽になるか」を示す。
 *
 * 入力は `scanf("%s")` ではなく `read(2)`。戻り先の 32bit アドレスは
 * `0x000105xx` のように必ず 0x00 を含むので、NUL で切れる scanf だと
 * 4 バイト目が書けず「動くこともある」不安定な段階になってしまう。
 */

/* 戻り先に置く固定アドレス。`-marm` でビルドするので Thumb ビットは付かない。 */
__attribute__((noinline, used)) static void win(void)
{
    puts("PWNED_ARMHF_LV7");
    fflush(stdout);
    exit(0);
}

static void vuln(void)
{
    char buf[256];
    ssize_t n;

    /* 256 バイトのバッファから 512 読むのが題材（意図的な溢れ）。 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overflow"
    while ((n = read(0, buf, 512)) > 0) {
#pragma GCC diagnostic pop
        if (write(1, buf, (size_t)n) < 0) {
            break;
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
