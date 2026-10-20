#include <stdio.h>

/*
 * AArch64 版のグローバル変数版。x86_64 版 hello_global.c と同じで、
 * buf を .bss に置く。スタックカナリアはスタック上のローカルにしか付かないため、
 * この版にはカナリアが入らない（その代わりリターンアドレスにも届かない）。
 */

static char buf[256];

static void vuln(void)
{
    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }
}

int main(void)
{
    vuln();
    return 0;
}
