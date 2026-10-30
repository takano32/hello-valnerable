#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


/*
 * x86_64 版 Lv20: 静的リンク（libc.a を内部に取り込む）。
 *
 * 動的リンクの題材は「libc を漏らして system を呼ぶ」方向に伸びたが、静的リンクでは
 * libc.so が無いので ret2libc も GOT 書き換えも %s のリークも成立しない。代わりに
 * libc.a のコードがバイナリ内にあるので、syscall のガジェットは豊富にある。
 * syscall を直に組み立てるしかない、という前提の変化を見せる段階。
 *
 * aarch64 版（hello_aarch64_static.c）と違い、x86_64 は main の保存リターンアドレスを
 * そのまま奪えるので helper を挟まない。入力は read(2) なので生バイトがそのまま入る
 * （scanf の空白制約が無い）。
 *
 * ビルド: -static -no-pie -fno-stack-protector -O0
 */

int main(void)
{
    char buf[256];
    ssize_t n;

    while ((n = read(0, buf, 512)) > 0) {
        write(1, buf, n);       /* 生バイトをそのまま返す（NUL でも止まらない） */
    }

    return 0;
}
