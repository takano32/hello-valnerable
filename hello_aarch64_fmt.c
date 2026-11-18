#include <stdio.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wformat-security）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wformat-security"


/*
 * AArch64 版 Lv5: 書式文字列バグ（CWE-134）。
 * x86_64 版 hello_fmt.c と同じく、printf(buf) と書式を固定しない。
 * デフォルト防御（Canary / PIE / NX / RELRO）のままビルドする。
 *
 * 現実の悪用文脈: %p/%s の情報漏えい（CWE-125）で ASLR/カナリアを破り、%n/%hn（CWE-123）や
 * スタック溢れへ繋げるとサービス拒否・権限昇格・任意コード実行に至る（例: wu-ftpd CVE-2000-0573）。
 * ここでは区切り文字 0x09-0x0d / 0x20 を避ける制約を通じて、実プロトコルの入力パーサ制約も扱う。
 *
 * x86_64 版との違い: main から vuln() を呼ぶ形にしてある。
 * main 単体では保存 x30 が buf より下にあり、溢れでは届かないため。
 */

static void vuln(void)
{
    char buf[256];

    while (scanf("%s", buf) == 1) {
        printf(buf);      /* ← 書式文字列バグ */
        putchar('\n');
    }
}

int main(void)
{
    vuln();
    return 0;
}
