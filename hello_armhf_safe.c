#include <stdio.h>
#include <string.h>

/*
 * armhf 版 Lv12（番外）: 正しい書き方なら溢れない。
 *
 * scanf("%s") ではなく scanf("%255s") にして、buf[256] に対して 255 文字 + NUL で
 * 必ず収める。300 バイトでも 4096 バイトでも読み取りは 255 文字で切り詰められ、
 * canary にも保存レジスタにも届かない（aarch64 の Lv8 と同じ確認）。
 */

static void vuln(void)
{
    char buf[256];

    while (scanf("%255s", buf) == 1) {
        printf("len=%zu %s\n", strlen(buf), buf);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
