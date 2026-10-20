#include <stdio.h>

/*
 * AArch64 版の題材（ファイル名も aarch64 に揃える）。
 *
 * x86_64 版との違い:
 *   gcc は main の保存 x29/x30 を [sp], [sp+8] に置き、buf を sp+0x10 から上に取る。
 *   つまり buf を上方向に溢れさせても「main 自身の」リターンアドレスには届かない
 *   （届くのは呼び出し元の保存ペアで、そこは libc が戻らず exit するため無意味）。
 *
 *   そこで main から vuln() を呼ぶ形にすると、vuln の溢れが main の保存 x30 を
 *   上書きでき、vuln → main と戻った後に PC を奪える。
 *   これが AArch64 でスタックオーバーフローを成立させる最小構成。
 */

static void vuln(void)
{
    char buf[256];

    /* 幅指定なし: 256 バイトを超える入力でスタックバッファオーバーフローする */
    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }
}

int main(void)
{
    vuln();
    return 0;
}
