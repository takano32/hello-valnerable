#include <stdio.h>
#include <stdlib.h>

/*
 * Lv23: 範囲検査の無い配列添字（CWE-129）。
 *
 * コンパイラの緩和策（canary・NX・PIE・ASLR）を全部有効にしたまま攻略できることを
 * 示すための題材。grid[i] の i は long で、誰も範囲を検査しないので、負の値や
 * 巨大な値で .bss の外（下にある .got）を 1 バイトずつ書ける。
 * 3 アーキで同じソースを使い、マーカーだけ -DMARKER で差し替える。
 *
 * 攻略の芯: i は相対オフセットなので PIE のベースで打ち消し合う（リーク不要）。
 * -z lazy（部分 RELRO）なら未解決の fflush GOT は自分の PLT に入ったままなので、
 * 下位バイトだけ書き換えて win に向けられる（ベースの上位バイトはそのまま）。
 * canary はリターンアドレスしか守らない、NX はコード再利用を止めない、
 * PIE は相対書き込みを止めない —— 範囲検査の欠如を止めるのは呼び出し側の検査だけ。
 */

char grid[64];   /* .bss。この表の bounds は誰も見ていない */

void win(void)
{
    puts(MARKER);
    exit(0);      /* _exit だと stdio バッファが残るので exit で吐かせる */
}

int main(void)
{
    long i, v;

    for (;;) {
        printf("index? ");
        if (scanf("%ld", &i) != 1)
            break;
        printf("value? ");
        if (scanf("%ld", &v) != 1)
            break;
        grid[i] = (char)v;   /* ← 負の i で .bss の下も書ける（CWE-129） */
        printf("stored %ld %ld\n", i, v);
    }
    fflush(stdout);   /* 最初に呼ぶのはここ。未解決のこの GOT が的 */
    return 0;
}
