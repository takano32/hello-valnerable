#include <stdio.h>

/*
 * バッファを「グローバル(.bss)」に置いた版。スタックカナリアはスタック上の
 * 配列しか守らないので、main にカナリアが入らない＝この溢れは検知されない。
 * その代わり溢れる先は隣接する .bss/.data で、最後は未マップ領域に当たって
 * SIGSEGV（カナリアの SIGABRT とは別物）。Full RELRO で GOT も書けない。
 */
char buf[256];

int main(void)
{
    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }
    return 0;
}
