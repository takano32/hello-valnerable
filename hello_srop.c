#include <stdio.h>
#include <unistd.h>

/*
 * x86_64 版 Lv-SROP: read(0, buf, 2048) でスタックを溢れさせる題材。
 *
 * SROP（sigreturn-oriented programming）は、rt_sigreturn に食わせるフレームを
 * 自分で組んで、全レジスタを一度に復元する。フレームは 250 バイト前後になるので、
 * 512 バイトしか読まない題材だとチェーンと合わせて溢れて切れる。ここは 2048 読む。
 *
 * NX は有効のまま（-z execstack を付けない）。シェルコードは使わない。
 */

int main(void)
{
    char buf[256];

    setvbuf(stdout, NULL, _IONBF, 0);
    if (read(0, buf, 2048) > 0) {
        printf("%s\n", buf);        /* NUL 終端しないので、そのまま漏れる */
    }
    return 0;
}
