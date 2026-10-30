#include <stdio.h>
#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


/*
 * AArch64 版 Lv6: 入力 API が read(2)。
 * x86_64 版 hello_read.c と同じく read(0, buf, 512) で buf[256] を越えて読む。
 *   - scanf("%s") は読み込んだトークンを必ず NUL 終端する
 *   - read は NUL 終端しない（生バイトをそのまま置く）
 * そのため「安全な echo」のままでも、buf の先（カナリア・保存レジスタ）まで
 * printf("%s") が読み出してリークする。入力 API の選択だけで漏れる例。
 * デフォルト防御（Canary / PIE / NX / RELRO）のままビルドする。
 */

static void vuln(void)
{
    char buf[256];
    ssize_t n;

    while ((n = read(0, buf, 512)) > 0) {
        printf("%s\n", buf);
    }
}

int main(void)
{
    /* リークを生バイトのまま受け取りたいので、stdout を無バッファにする。
     * バッファが溜まると届くのが遅れ、PTY 経由だと 0x0a が \r\n に化ける。 */
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
