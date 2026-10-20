#include <stdio.h>
#include <string.h>

/*
 * AArch64 版の「正しい書き方」。x86_64 版 hello_safe.c と同じで、
 * scanf("%255s") により buf[256] を超えない（最大 255 文字 + 終端 NUL）。
 *
 * 「溢れない」を口で言うだけにせず、実際に何文字読まれたかを出す。
 * 300 バイト流しても len は 255 で止まり、残りは次の scanf が読む。
 * ループを抜けたときの scanf の戻り値も出す（EOF で -1）。
 */
static void vuln(void)
{
    char buf[256];
    int n;

    while ((n = scanf("%255s", buf)) == 1) {
        printf("len=%zu %s\n", strlen(buf), buf);
    }
    printf("loop end: scanf returned %d (EOF=%d)\n", n, EOF);
}

int main(void)
{
    vuln();
    return 0;
}
