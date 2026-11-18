#include <stdio.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wformat-security）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wformat-security"


int main(void)
{
    char buf[256];

    /*
     * hello.c との違いはこの 1 行だけ（CWE-134: 外部制御の書式文字列）:
     *   安全版 : printf("%s\n", buf);   ← buf は引数。書式は固定。
     *   この版 : printf(buf);           ← buf 自身が書式文字列。書式文字列バグ。
     *
     * 入力に %p / %s（CWE-125 情報漏えい）や %n / %hn（CWE-123 任意書き込み）を
     * 仕込めば、スタック上のカナリア・PIE・libc のアドレスを読み出したり、任意アドレスへ
     * 書き込んだりできてしまう。デフォルト防御が全部有効でも「リークの口」が空くと
     * 一気に攻略可能になる例。
     */
    while (scanf("%s", buf) == 1) {
        printf(buf);
        putchar('\n');
    }

    return 0;
}
