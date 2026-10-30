#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * armhf 版 Lv17（ピボット）: 1回目の入力を .bss の `g_stage` に置き、2回目でスタックを溢れさせる。
 *
 * aarch64 の Lv16 / x64 の Lv16 と同じ「フレームを壊して sp を移す」段階。
 * ARM32 は `pop {lr}` で戻るので、保存 lr を「sp を移すガジェット」にすれば、
 * 2段目のチェーンは .bss（No PIE なのでアドレス固定）に置ける。
 *
 * 2回に分けたのは、**書ける場所を .bss に用意するため**。1回の溢れだけでは
 * スタックしか書けず、qemu のゲストスタックは /proc/<pid>/maps に出ないので
 * アドレスが分からない（狙い撃ちできない）。
 */

/* 2段目のチェーンを置く場所。No PIE なのでアドレスが固定。
 * 大きめに取るのは、ピボットした先で動的リンカ（_dl_fixup）が**下方向に**作業領域を
 * 使うため。256 バイトだと 0x2fffc（未マップ）を踏んで SIGSEGV した（実測）。 */
static char g_stage[4096];

__attribute__((noinline, used)) static void win(void)
{
    puts("PWNED_ARMHF_LV17");
    fflush(stdout);
    exit(0);
}

__attribute__((noinline)) static void vuln(void)
{
    char buf[256];
    ssize_t n;

    /* 2回目も read(2)。ここを scanf("%s") にすると、ピボット用ガジェットの
     * アドレスに空白バイト（0x08 / 0x0c など）が入った環境で入力が切れる
     * （実際に 0x10608 / 0x1060c になって踏んだ）。read なら任意のバイトが置ける。 */
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wstringop-overflow"
    while ((n = read(0, buf, 512)) > 0) {
#pragma GCC diagnostic pop
        if (write(1, buf, (size_t)n) < 0) {
            break;
        }
    }
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    /* 1回目: 2段目のチェーンを .bss に置く。`win` のアドレス（0x1050c）は 0x0c を
     * 含むので scanf("%s") では切れる。read(2) なら任意のバイトを置ける。
     * ちょうど 256 バイト読むので、2回目の入力と混ざらない。 */
    if (read(0, g_stage, sizeof(g_stage)) <= 0) {
        return 1;
    }
    vuln();
    return 0;
}
