#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

/*
 * AArch64 版の ret2win。x86_64 版 hello_win.c と同じく、
 * 呼ばれるはずのない win() をリターンアドレス経由で呼ばせる。
 * 固定アドレスにしたいので no-canary / no-pie でビルドする。
 */

__attribute__((noinline, used)) static void win(void)
{
    system("id; uname -m; echo PWNED_RET2WIN_AARCH64");
    _exit(0);   /* win から戻る先は無いので、ここで終わらせる */
}

static void vuln(void)
{
    char buf[256];

    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }
}

int main(void)
{
    vuln();
    return 0;
}
