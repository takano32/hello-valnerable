#include <stdio.h>

/*
 * x86_64 版 Lv1-qemu: NX を有効にしたまま、攻撃側が mprotect で実行時に外す段階。
 *
 * qemu-user はゲストのスタックを常に rw- でマップし、`-z execstack` の指定を見ない。
 * そのため「スタックに置いたシェルコードを走らせる」Lv1 は qemu 越しでは実演できない。
 * 代わりに、書き込み可能な .bss の `stage` を mprotect で実行可能にしてから
 * そこへ飛ぶ。No PIE なので `stage` のアドレスは固定で、リークも要らない。
 */

char stage[512];        /* 実行可能にしたい置き場（.bss、アドレス固定） */

int main(void)
{
    char buf[256];

    /* pty/パイプ越しに読みたいので、stdout を無バッファにする（バッファに溜まると
     * こちらに届くのが遅れ、exploit 側の読み取りと噛み合わない）。 */
    setvbuf(stdout, NULL, _IONBF, 0);

    /* 幅指定なし: 256 バイトを超える入力でスタックバッファオーバーフローする */
    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }

    return 0;
}
