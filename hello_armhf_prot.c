#include <stdio.h>
#include <stdlib.h>

/*
 * armhf 版 Lv4: 既定の防御をフル装備にした「勝てない」確認用の題材。
 *
 * aarch64 の Lv4 / x64 の Lv4 と同じ役割。canary + PIE + NX + Full RELRO が
 * そろっていると、Lv1（緩和なし）のペイロードでは**何も起きない**ことを示す。
 * 具体的には `scanf("%s")` でどれだけ溢れても、関数から戻る直前に
 * `*** stack smashing detected ***` で abort する（= 攻撃側の制御が届かない）。
 *
 * ここから先（Lv5 以降）で「1つずつ外していく」のが本編。
 */

/* 勝ったときだけ呼ばれる関数。戻り先を自由にできれば狙える、という目印。 */
__attribute__((noinline, used)) static void win(void)
{
    puts("PWNED_ARMHF_LV4");
    fflush(stdout);
    exit(0);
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
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
