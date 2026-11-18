#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * armhf 版 Lv12: 書式文字列の「書き込み」でアプリのデータを書き換える。
 *
 * aarch64 の Lv12 / x64 の Lv12 と同じ講義。Full RELRO なので GOT は書けない。
 * 代わりに題材が自分で見ている `g_flag` を `%hn` で "NO" → "YES" に変えると `win()` に届く。
 */

/* `g_flag` を 0x30010 に置くための詰め物。0x30008 のままだと下位バイトが 0x08（空白）で、
 * `scanf("%s")` に書き込み先のアドレスを渡すときに切れてしまう（実測で踏んだ）。 */
__attribute__((used)) static char g_pad[8] = "PAD";   /* .data 側に置く（0x30008 の 0x08 を避ける） */
static char g_flag[8] = "NO";

__attribute__((noinline, used)) static void win(void)
{
    puts("PWNED_ARMHF_LV12");
    fflush(stdout);
    exit(0);
}

int main(void)
{
    char buf[256];

    setvbuf(stdout, NULL, _IONBF, 0);
    while (scanf("%s", buf) == 1) {
        /*
         * この題材は「書式文字列をそのまま渡す」のが目的なので、
         * `-Wformat-security` の警告は printf(buf) の箇所にだけ限定して抑える（T250）。
         */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wformat-security"
        printf(buf);
#pragma GCC diagnostic pop
        if (strcmp(g_flag, "YES") == 0) {
            win();
        }
    }
    return 0;
}
