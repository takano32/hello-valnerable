#include <stdio.h>
#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


/*
 * x86_64 版 Lv16: フレームポインタ経由のスタックピボット。
 *
 * vuln() は 72 バイトしか読まないので、保存 RIP（buf+72）には届かない。
 * 届くのは buf+64 の「保存 rbp」だけ。そこで rbp を「2段目のチェーンを置いた
 * .bss」に向けておくと、vuln の leave で rbp に偽の値が載り、呼び出し元
 * middle() の leave（mov rsp, rbp; pop rbp）で sp ごと .bss へ移る。
 * 戻り先は .bss 側から供給されるので、保存 RIP を触る必要が無い。
 *
 * aarch64 版は ldp で x29/x30 を同時に復元するので、outer() の `mov sp, x29` まで
 * 待つ必要があった。x86_64 は leave; ret がそのまま効くので middle で終わる。
 *
 * ビルド: -fno-stack-protector -no-pie -O0
 */

/* 2段目のチェーン置き場（.bss）。 */
static char stage[512] __attribute__((aligned(16)));

__attribute__((noinline)) static void vuln(void)
{
    char buf[64];

    read(0, buf, 72);            /* 64 + 8: 保存 rbp まで。保存 RIP には届かない */
    printf("%s\n", buf);
}

/* vuln の溢れでこの関数の保存 rbp（= vuln の保存 rbp）が壊れる。
 * middle 自身の epilogue の leave で sp が偽の rbp に移る。
 *
 * ここにローカル変数を置くのは意図的。ローカルが無いと gcc は epilogue を
 * `pop rbp ; ret` にしてしまい（rsp が rbp と等しいままなので leave が要らない）、
 * ピボットが起きない。実測: ローカル無しでは pivot せず exit 0 で終わった。 */
__attribute__((noinline)) static void middle(void)
{
    char pad[32];

    pad[0] = 0;
    vuln();
    printf("%s\n", pad);
}

int main(void)
{
    read(0, stage, sizeof stage);   /* 1回目: .bss に2段目のチェーンを置く */
    middle();
    return 0;
}
