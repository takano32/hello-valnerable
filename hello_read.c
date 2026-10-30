#include <stdio.h>
#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


int main(void)
{
    char buf[256];
    ssize_t n;

    /*
     * hello.c との違いは入力 API だけ:
     *   hello.c : scanf("%s", buf)   ← 読み込んだトークンを必ず NUL 終端する
     *   この版  : read(0, buf, 512)  ← NUL 終端しない（生バイトをそのまま置く）
     *
     * 出力 printf("%s\n", buf) は hello.c と同じ「安全な echo」のまま。
     * それでも read は NUL 終端しないため、buf の末尾に NUL を置かずに溢れさせると
     * printf("%s") が buf の先（カナリアや saved RIP=libc アドレス）まで読み出して
     * 漏らしてしまう。「入力 API の選択」だけで leak 口が開く例。
     */
    while ((n = read(0, buf, 512)) > 0) {
        printf("%s\n", buf);
    }
    return 0;
}
