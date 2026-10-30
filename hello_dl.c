#include <stdio.h>
#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


/*
 * x86_64 版 Lv21: ret2dlresolve 用の題材。
 *
 * libc のアドレスを漏らさずに、動的リンカ（_dl_runtime_resolve）へ system を
 * 解決させる段階。そのため
 *   - No PIE（PLT0 のアドレスを固定にする）
 *   - Partial RELRO（`-Wl,-z,relro,-z,lazy`。GOT も .dynamic も書ける状態）
 * が前提になる。1回目の read で偽の Elf64_Sym / Elf64_Rela / シンボル名を
 * stage（.bss）に置き、2回目の read で戻り先を PLT0 行きに差し替える。
 *
 * ビルド: -fno-stack-protector -no-pie -O0 -Wl,-z,relro,-z,lazy
 */

static char stage[1024] __attribute__((aligned(16)));

int main(void)
{
    char buf[256];

    read(0, stage, sizeof stage);   /* 1回目: 偽のリロケーション一式 */
    read(0, buf, 512);              /* 2回目: 戻り先の差し替え */
    printf("%s\n", buf);

    return 0;
}
