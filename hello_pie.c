#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/prctl.h>

/*
 * x86_64 版 Lv18: PIE の下位 2 バイトだけ書き換える。
 *
 * 戻り先の下位 2 バイトを書き換えると、同じ 64KB 領域内の関数へ飛べる（上位ビットは
 * 元の戻り先から引き継がれる）。ただし PIE のベースは 4KB 境界までしか揃わない環境が
 * あり、その場合は bits12-15 の 4 ビットが不明 → 16 通り。しかもベースはプロセスごとに
 * 変わるので、起動し直しながら総当たりすると候補が毎回ずれる（実測: ネイティブの
 * ubuntu-26.04 では 20 回で 11 通りのベース）。
 *
 * そこで fork サーバにする。子は親のベースを引き継ぐので、**同じベースに対して**
 * 16 通りを順に試せる（外れた子は SIGSEGV で死ぬだけで、親は生きている）。
 * aarch64 版（hello_aarch64_piebrute.c）と同じ理屈。
 *
 * 入力は「長さ 2 バイト（リトルエンディアン） + 本体」のバイナリ形式（NUL を送るため）。
 * ビルド: 既定（PIE + NX）＋ -fno-stack-protector -O0
 */

__attribute__((noinline)) static void win(void)
{
    write(1, "PWNED_PIE_X64\n", 14);
    _exit(0);
}

/* win を「使われていない関数」として消されないように、アドレスを volatile に置く。
   呼び出しはしない（呼ぶと攻撃前からマーカーが出てしまう）。 */
static void (*volatile keep_win)(void) = win;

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

__attribute__((noinline)) static void vuln(const unsigned char *data, size_t n)
{
    char buf[64];

    memcpy(buf, data, n);        /* ← 溢れる（保存 RIP は buf+72） */
    write(1, "child ok\n", 9);    /* canary 検査より前に出るので判定には使わない */
}

int main(void)
{
    unsigned char hdr[2];
    unsigned char data[256];

    setvbuf(stdout, NULL, _IONBF, 0);
    /* 外れた子が落ちるたびに core を吐くと遅いので切る（総当たりで最大 16 回落ちる）。 */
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
            vuln(data, n);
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
