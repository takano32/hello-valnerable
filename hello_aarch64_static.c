#include <stdio.h>
#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


/*
 * AArch64 版 Lv20: 静的リンク（libc を内部に取り込む）。
 *
 * 動的リンクの題材は「libc を漏らして system を呼ぶ」方向に伸びたが、静的リンクでは
 * libc.so が無いので ret2libc も GOT 書き換えも成立しない。代わりに libc.a のコードが
 * バイナリ内にあるので、svc #0（syscall）のガジェットは豊富にある。syscall を直に
 * 組み立てるしかない、という前提の変化を見せる段階。
 *
 * ビルド: -static -no-pie -fno-stack-protector -O0
 */

static void vuln(void)
{
    char buf[256];
    ssize_t n;

    while ((n = read(0, buf, 512)) > 0) {
        write(1, buf, n);       /* 生バイトをそのまま返す（NUL でも止まらない） */
    }
}

int main(void)
{
    vuln();
    return 0;
}
