#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/prctl.h>

/*
 * AArch64 版 Lv18: PIE の下位 16 ビットだけ書き換える。
 *
 * 戻り先の下位 12 ビットは「バイナリ内のオフセット」そのもの（PIE ベースはページ境界）。
 * だから下位 2 バイトを書けば、同じ 64KB ブロック内の狙った関数には着地する。
 * 一般には「64KB ブロック内のページ番号」の 4 ビットが不明なので候補は 16 通りになるが、
 * この箱のローダはベースを 64KB 境界に置く（実測 20/20 で下位 16 ビットが 0）ので、
 * ここでは 1 回目で当たる。16 通りになる環境では fork サーバで 16 回試せばよい（Lv13 と同じ形）。
 *
 * 入力は Lv13 と同じ「長さ 2 バイト（リトルエンディアン） + 本体」。
 * カナリアは無効（-fno-stack-protector）にして、PIE だけを見る題材にしてある。
 */

static int read_full(void *p, size_t n)
{
    unsigned char *q = p;
    size_t got = 0;

    while (got < n) {
        ssize_t r = read(0, q + got, n - got);
        if (r <= 0) {
            return 0;
        }
        got += (size_t)r;
    }
    return 1;
}

static void vuln(const unsigned char *data, size_t n)
{
    char buf[256];

    memcpy(buf, data, n);       /* ← 溢れる */
    printf("child ok\n");
}

/*
 * vuln の buf から上に溢れると、この outer の保存 x29/x30 に届く。
 * outer の x30 は main への戻り先＝バイナリ内のアドレスなので、
 * 下位 2 バイトを書き換えれば PIE 相対で狙いを定められる。
 */
__attribute__((noinline)) static void outer(const unsigned char *data, size_t n)
{
    vuln(data, n);
}

int main(void)
{
    unsigned char hdr[2];
    unsigned char data[1024];

    setvbuf(stdout, NULL, _IONBF, 0);
    /* 落ちるたびに core を apport へ流すと 1 クラッシュ 1 秒かかるので切る */
    prctl(PR_SET_DUMPABLE, 0);
    while (read_full(hdr, 2)) {
        size_t n = (size_t)hdr[0] | ((size_t)hdr[1] << 8);
        if (n > sizeof data) {
            break;
        }
        if (!read_full(data, n)) {
            break;
        }
        pid_t p = fork();
        if (p == 0) {
            outer(data, n);
            _exit(0);
        }
        int st = 0;
        waitpid(p, &st, 0);
        if (WIFSIGNALED(st)) {
            printf("child signal %d\n", WTERMSIG(st));
        } else {
            printf("child exit %d\n", WEXITSTATUS(st));
        }
    }
    return 0;
}

/* win を main から 1 ページ以上離すための詰め物。実行はされない。 */
__attribute__((noinline, used)) static void filler(void)
{
    __asm__(".space 0x1000");
}

__attribute__((noinline, used)) static void win(void)
{
    write(1, "PWNED_PIE_AARCH64\n", 18);
    _exit(0);
}

