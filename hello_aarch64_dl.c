#include <stdio.h>
#include <unistd.h>

/*
 * この題材は「わざと溢れさせる / 書式文字列をそのまま渡す」のが目的なので、
 * コンパイラの警告（Wstringop-overflow）はここで抑制する。挙動は変えない。
 */
#pragma GCC diagnostic ignored "-Wstringop-overflow"


/*
 * AArch64 版 Lv21: ret2dlresolve。
 *
 * libc のアドレスを漏らさずに、動的リンカに `system` を解決させる。カギは
 * glibc の aarch64 版 _dl_runtime_resolve が relocation index をどう作るか。
 *
 *   1. PLT のエントリが x16 = &GOT[n] にして PLT0 に飛ぶ
 *   2. PLT0 は `stp x16, x30, [sp, #-16]!` で x16 を積み、
 *      x17 = GOT[1] の先（解決ルーチン）を呼ぶ
 *   3. _dl_runtime_resolve は積まれた &GOT[n] を取り出して
 *        reloc_arg = 3 * (&GOT[n] - &GOT[2]) - 24
 *      を計算し、_dl_fixup(link_map, reloc_arg) を呼ぶ
 *
 * つまり x16 に「偽の GOT スロットのつもり」の任意の 64 ビット値を渡せば、
 * reloc_arg を好きな値にできる。&GOT[n] は計算にしか使われず、参照はされない。
 *
 * stage は .bss の作業台。ここに偽の Elf64_Sym / Elf64_Rela / シンボル名を置く。
 * スタックに置くと st_name（32 ビット）が .dynstr との差で溢れるので、バイナリの
 * 近く（.bss）に置く必要がある。
 *
 * ビルド: -no-pie -fno-stack-protector -Wl,-z,relro,-z,lazy
 */

static char stage[1024];

static void vuln(void)
{
    char buf[256];

    /* 1 回目: 偽の構造体を .bss の stage に置く */
    if (read(0, stage, sizeof stage) <= 0) {
        return;
    }
    /* 2 回目: スタックを溢れさせて戻り先を奪う */
    if (read(0, buf, 512) <= 0) {
        return;
    }
    write(1, buf, 16);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    vuln();
    return 0;
}
