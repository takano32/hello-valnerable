#include <stdio.h>
#include <string.h>

/*
 * armhf 版 Lv13（番外）: 溢れる先がグローバル変数。
 *
 * `char gbuf[256]` がスタックではなく .bss に置かれるので、溢れてもカナリアにも
 * 保存レジスタにも届かない。aarch64 の Lv9 と同じ「溢れるが落ちない」例。
 * ただし .bss の後ろに壊すと困るものがあれば落ちるので、実測で確かめる。
 */

static char gbuf[256];

static void vuln(void)
{
    while (scanf("%s", gbuf) == 1) {
        printf("len=%zu\n", strlen(gbuf));
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
