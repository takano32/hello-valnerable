#include <stdio.h>

/*
 * AArch64 版の「正しい書き方」。x86_64 版 hello_safe.c と同じで、
 * scanf("%255s") により buf[256] を超えない（最大 255 文字 + 終端 NUL）。
 */
static void vuln(void)
{
    char buf[256];

    while (scanf("%255s", buf) == 1) {
        printf("%s\n", buf);
    }
}

int main(void)
{
    vuln();
    return 0;
}
