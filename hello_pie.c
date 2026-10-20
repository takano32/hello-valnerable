#include <stdio.h>
#include <unistd.h>

/*
 * x86_64 版 Lv18: PIE の下位 2 バイトだけ書き換える。
 *
 * ベースが 64KB 境界に置かれる環境では、戻り先の下位 2 バイトを書き換えるだけで
 * 同じ 64KB 領域内の任意の関数へ飛べる（上位ビットは元の戻り先から引き継がれる）。
 * つまりリークが要らない。ベースが 4KB 境界までしか揃わない環境では、上位 4 ビットが
 * 不明なので 16 通り試す必要がある。どちらなのかは実行時に測る（exploit_pie.py）。
 *
 * aarch64 版（hello_aarch64_piebrute.c）は fork サーバで総当たりしたが、x64 では
 * 測定の結果 1 通りで決まるので、fork は要らない。
 *
 * ビルド: 既定（PIE + NX）＋ -fno-stack-protector -O0
 */

__attribute__((noinline)) static void win(void)
{
    write(1, "PWNED_PIE_X64\n", 14);
    _exit(0);
}

/* win を「使われていない関数」として消されないように、アドレスを volatile に置く。
   呼び出しはしない（呼ぶと攻撃前からマーカーが出てしまう）。 */
static void (*volatile keep_win)(void) = win;

__attribute__((noinline)) static void vuln(void)
{
    char buf[64];
    ssize_t n = read(0, buf, 128);

    if (n > 0) {
        write(1, buf, (size_t)n);      /* echo（判定には使わない） */
    }
}

int main(void)
{
    vuln();
    return 0;
}
