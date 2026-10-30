#include <stdio.h>
#include <stdlib.h>

/*
 * armhf 版 Lv5: 書式文字列バグ（printf(buf)）。
 *
 * 防御は「canary 有効 / PIE / NX / 部分 RELRO」。aarch64 の Lv5（hello_aarch64_fmt）と
 * 同じ並びで、リークで canary と PIE ベースを取り、そのまま戻り先を書き換える。
 *
 * `win()` は aarch64 の gadget_exec_cmd に当たる「バックドア」。到達すると
 * PWNED_ARMHF_LV5 を書いて exit する。
 */

__attribute__((noinline)) static void win(void)
{
    puts("PWNED_ARMHF_LV5");
    fflush(stdout);
    exit(0);
}

static void vuln(void)
{
    char buf[256];

    /* 幅指定なし: 256 バイトを超える入力でスタックバッファオーバーフローする。
     * 同時に printf(buf) が書式文字列バグ（リークと書き込みの両方）。 */
    while (scanf("%s", buf) == 1) {
        printf(buf);
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
