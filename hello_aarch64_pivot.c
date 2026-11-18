#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


/*
 * AArch64 版 Lv16: フレームポインタ経由のスタックピボット。
 *
 * vuln() は 72 バイトしか読まないので、保存 x29（buf+64）までは届くが
 * 保存 x30（buf+72）には届かない。つまり戻り先は書き換えられない。
 * 代わりに x29 を「2段目のチェーンを置いた .bss」に向けておくと、
 * outer() の epilogue（alloca のせいで `mov sp, x29` が出る）で sp が動き、
 * 戻り先を .bss 側から供給できる。x86 の leave; ret に近いが、
 * ARM は ldp で x29/x30 を同時に復元する点が違う。
 */

/* 2段目のチェーン置き場（.bss）。SP は 16 バイト境界でないと ldp が BUS_ADRALN になるので、
 * ここで明示的に 16 バイト境界に置く（0x...d8 のような 8 バイト境界だと SIGBUS）。 */
static char stage[512] __attribute__((aligned(16)));

__attribute__((noinline)) static void vuln(void)
{
    char buf[64];

    read(0, buf, 72);            /* 64 + 8: 保存 x29 まで。x30 には届かない */
    printf("%s\n", buf);
}

/* vuln の溢れでこの関数の保存 x29 が壊れる。middle 自身は普通の epilogue なので
 * x29 レジスタに偽の値が設定されたまま outer に戻り、outer の `mov sp, x29` で sp が偽スタックへ移る。 */
__attribute__((noinline)) static void middle(void)
{
    vuln();
}

__attribute__((noinline)) static void outer(void)
{
    size_t n = 64;
    char *dyn = alloca(n);       /* これで epilogue に mov sp, x29 が出る */

    dyn[0] = 0;
    middle();
    printf("%s\n", dyn);
}

int main(void)
{
    read(0, stage, sizeof stage);   /* 1回目: .bss にチェーンを置く */
    outer();
    return 0;
}
