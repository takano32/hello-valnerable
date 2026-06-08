#include <stdio.h>

/*
 * 「正しい書き方」の検証用。hello.c のオーバーフローを塞いだもの。
 * どんなに長い入力を与えても buf を超えて書かないため、攻略は成立しない（はず）。
 *
 *   hello.c : scanf("%s",   buf)   ← 幅指定なし = 溢れる
 *   この版  : scanf("%255s", buf)  ← buf[256] に対し最大 255 文字 + 終端 NUL
 *
 * 参考: fgets(buf, sizeof(buf), stdin) でも安全（行単位でサイズを超えない）。
 */
int main(void)
{
    char buf[256];

    while (scanf("%255s", buf) == 1) {
        printf("%s\n", buf);
    }
    return 0;
}
