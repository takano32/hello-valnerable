#include <stdio.h>

int main(void)
{
    char buf[256];

    /*
     * hello.c との違いはこの 1 行だけ:
     *   安全版 : printf("%s\n", buf);   ← buf は引数。書式は固定。
     *   この版 : printf(buf);           ← buf 自身が書式文字列。書式文字列バグ。
     *
     * 入力に %p / %n を仕込めば、スタック上のカナリア・PIE・libc のアドレスを
     * 読み出したり（リーク）、任意アドレスへ書き込んだりできてしまう。
     * デフォルト防御が全部有効でも「リークの口」が空くと一気に攻略可能になる例。
     */
    while (scanf("%s", buf) == 1) {
        printf(buf);
        putchar('\n');
    }

    return 0;
}
