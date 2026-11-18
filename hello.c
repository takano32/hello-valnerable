#include <stdio.h>

int main(void)
{
    char buf[256];

    /* 幅指定なし: 256 バイトを超える入力でスタックバッファオーバーフローする (CWE-121 / CWE-120 / CWE-787 / CWE-676) */
    while (scanf("%s", buf) == 1) {
        printf("%s\n", buf);
    }

    return 0;
}
