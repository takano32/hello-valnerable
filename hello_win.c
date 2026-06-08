#include <stdio.h>
#include <stdlib.h>

/*
 * バックドア関数（"ret2win" パターン）の検証用。
 * win() はプログラム中のどこからも呼ばれないが、オーバーフローで saved RIP を
 * win のアドレスに書き換えれば実行できてしまう。CTF 頻出の題材。
 *
 * win 内で目印を出してからシェルを起動するので、制御が奪えたことが一目で分かる。
 */
void win(void)
{
    puts("PWNED_RET2WIN");
    system("/bin/sh");
}

int main(void)
{
    char buf[256];

    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }
    return 0;
}
