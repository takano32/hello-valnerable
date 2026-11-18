#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * x64 版 Lv12: 書式文字列の「書き込み」側（CWE-134 / CWE-123: Write-what-where）。
 *
 * 読み出しだけの Lv19（CWE-125）に対して、こちらは書く段階。Full RELRO なので GOT は狙えない。
 * そこで**アプリケーションのデータ**（`g_flag`）を書き換える: `%hn` で "NO" を "YES" に
 * 変えると `gadget_exec_cmd()` に到達する。
 *
 * スタック上の戻り先を壊す aarch64 の Lv12 と同じ「書き込み」の段階だが、x64 では
 * フレームのアドレスを漏らさずに済む（PIE のリークだけで足りる）ぶん素直な題材。
 */

/*
 * この題材は「書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wformat-security）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wformat-security"

/* 書き換え対象。.data に置かれ、PIE のリークからアドレスが分かる。 */
static char g_flag[8] = "NO";

__attribute__((noinline, used)) static void gadget_exec_cmd(void)
{
    puts("PWNED_X64_LV12");
    fflush(stdout);
    exit(0);
}

int main(void)
{
    char buf[256];

    setvbuf(stdout, NULL, _IONBF, 0);
    while (scanf("%s", buf) == 1) {
        printf(buf);
        putchar('\n');
        if (strcmp(g_flag, "YES") == 0) {
            gadget_exec_cmd();
        }
    }

    return 0;
}
