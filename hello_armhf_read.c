#include <stdio.h>
#include <unistd.h>

/*
 * armhf 版 Lv10 / Lv11 の題材: 入力 API が read(2)。
 *
 * scanf("%s") は空白（0x09-0x0d, 0x20）で入力を切るので、libc のアドレスを
 * そのまま書けない（環境によっては 0x0a や 0x0c が入る。CI では実際に
 * libc base = 0x41050000 になり puts の下位バイトが 0x0a になった）。
 * read(0, buf, 512) なら生バイトをそのまま置けるので、ret2libc のチェーンを組める。
 *
 * 防御は「NX 有効・canary 無し・No PIE」。フレームの形は hello.c と同じ
 * （buf[256] + 保存 lr が buf+260）なので、オフセットは Lv1 と共通。
 */

static void vuln(void)
{
    char buf[256];
    ssize_t n;

    /* 256 バイトのバッファに 512 読むのが題材（意図的な溢れ）。コンパイラの
     * 「溢れる」警告はここでは邪魔なので、この関数だけ抑制する。 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overflow"
    while ((n = read(0, buf, 512)) > 0) {
#pragma GCC diagnostic pop
        printf("%s\n", buf);
    }
}

int main(void)
{
    /* 出力を即座に届けたいので無バッファにする */
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
