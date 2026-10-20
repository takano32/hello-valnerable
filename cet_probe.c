/* CET（Intel の Shadow Stack / IBT）がこの環境で効いているかを測るだけの道具。
 *
 *   x86_64-linux-gnu-gcc -O0 -o /tmp/cet_probe cet_probe.c && /tmp/cet_probe
 *
 * 出すもの:
 *   1. CPU が shstk / ibt を持っているか（cpuid。葉 7 の ECX bit7=SHSTK, bit5=IBT と、
 *      葉 7 サブリーフ 0 の EDX bit20=CET_SS, bit18=CET_IBT）
 *   2. カーネルがユーザ空間に公開しているか（getauxval(AT_HWCAP2) の
 *      HWCAP2_SHSTK(bit 2) / HWCAP2_IBT(bit 0)）
 *   3. この実行ファイル自身に GNU_PROPERTY の SHSTK/IBT が付いているか
 *      （_dl_x86_feature_1 相当は読めないので、/proc/self/auxv と
 *       arch_prctl(ARCH_SHSTK_STATUS) で「有効になっているか」を見る）
 *   4. 実行時に shadow stack が有効か（ARCH_SHSTK_STATUS = 0x5005。
 *      Linux 6.6+。戻り値の bit0 が SHSTK、bit1 が IBT）
 *
 * 「CPU がある」と「実際に守られている」は別なので、両方を出す。
 * 教材の段階にするかどうかは、この出力を見てから決める。
 */
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>
#include <sys/auxv.h>
#include <sys/syscall.h>
#include <unistd.h>

#ifndef ARCH_SHSTK_STATUS
#define ARCH_SHSTK_STATUS 0x5005
#endif
#ifndef ARCH_SHSTK_SHSTK
#define ARCH_SHSTK_SHSTK (1ULL << 0)
#endif
#ifndef ARCH_SHSTK_IBT
#define ARCH_SHSTK_IBT (1ULL << 1)
#endif

/* cpuid は gcc の組み込みで。x86_64 専用。 */
static void cpuid(uint32_t leaf, uint32_t sub, uint32_t *a, uint32_t *b,
                  uint32_t *c, uint32_t *d)
{
#if defined(__x86_64__) || defined(__i386__)
    __asm__ volatile("cpuid"
                     : "=a"(*a), "=b"(*b), "=c"(*c), "=d"(*d)
                     : "a"(leaf), "c"(sub));
#else
    *a = *b = *c = *d = 0;
#endif
}

int main(void)
{
    uint32_t a, b, c, d;
    int cpu_shstk = 0, cpu_ibt = 0;

    cpuid(0, 0, &a, &b, &c, &d);          /* 最大リーフ */
    uint32_t max_leaf = a;
    if (max_leaf >= 7) {
        cpuid(7, 0, &a, &b, &c, &d);
        cpu_ibt = (d >> 18) & 1;                       /* EDX bit18 = CET_IBT */
        int ss = (d >> 20) & 1;                        /* EDX bit20 = CET_SS */
        int ibt_c = (c >> 5) & 1;                      /* ECX bit5  = IBT */
        int shstk_c = (c >> 7) & 1;                    /* ECX bit7  = SHSTK */
        cpu_shstk = ss || shstk_c;
        cpu_ibt = ibt_c || cpu_ibt;
    }

    unsigned long hw2 = getauxval(AT_HWCAP2);
    int kern_shstk = (hw2 >> 2) & 1;      /* HWCAP2_SHSTK */
    int kern_ibt = (hw2 >> 0) & 1;        /* HWCAP2_IBT */

    unsigned long status = 0;
    long rc = syscall(SYS_arch_prctl, ARCH_SHSTK_STATUS, &status);
    int has_status_call = (rc == 0);
    int shstk_on = has_status_call && (status & ARCH_SHSTK_SHSTK);
    int ibt_on = has_status_call && (status & ARCH_SHSTK_IBT);

    printf("cpu:    shstk=%d ibt=%d\n", cpu_shstk, cpu_ibt);
    printf("kernel: HWCAP2 shstk=%d ibt=%d (hwcap2=%#lx)\n", kern_shstk, kern_ibt, hw2);
    if (has_status_call) {
        printf("runtime: arch_prctl(ARCH_SHSTK_STATUS)=ok status=%#lx → shstk有効=%d ibt有効=%d\n",
               status, shstk_on, ibt_on);
    } else {
        printf("runtime: arch_prctl(ARCH_SHSTK_STATUS) 失敗 errno=%d (%s)"
               " → カーネルが古いか未対応\n", errno, strerror(errno));
    }

    /* 判定: 「守られている」と言えるのは runtime で有効なときだけ。 */
    if (!cpu_shstk && !cpu_ibt) {
        printf("verdict: CPU に CET が無い → この環境では段階を作っても実演できない\n");
    } else if (!kern_shstk && !kern_ibt) {
        printf("verdict: CPU は持っているがカーネルが公開していない → 実演できない\n");
    } else if (!shstk_on && !ibt_on) {
        printf("verdict: CPU とカーネルは対応、このバイナリでは無効"
               "（-fcf-protection と glibc の有効化しだい）\n");
    } else {
        printf("verdict: 有効（shstk=%d ibt=%d）→ 緩和策として段階にできる\n", shstk_on, ibt_on);
    }
    return 0;
}
