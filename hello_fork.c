#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/wait.h>
#include <sys/prctl.h>

/*
 * x86_64 版 Lv13: fork サーバ。
 *
 * 1 レコード読むたびに fork して、子でスタックバッファにコピーする（溢れる）。
 * カナリアは fork でコピーされるので、子ごとに同じ値になる。つまり
 * 「間違ったら落ちる（SIGABRT）/ 当たれば落ちない」という判定だけで
 * 1 バイトずつ総当たりできる（LSB は 0x00 既知なので 7 バイト、平均 128 回/バイト）。
 *
 * 入力は「長さ 2 バイト（リトルエンディアン） + 本体」のバイナリ。テキスト行にすると
 * NUL で切れてカナリアを書けないため、この形にしている。
 * 親が子の終了状態を出すので、外から成否が分かる。子の "child ok" は canary 検査より
 * 前に出るので判定に使えない（aarch64 版と同じ）。
 *
 * ビルドは既定（canary 有効・PIE 有効）のまま。アドレスを一切使わない段階なので
 * PIE でも困らない。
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
    char buf[64];

    memcpy(buf, data, n);       /* ← 溢れる */
    printf("child ok\n");
}

int main(void)
{
    unsigned char hdr[2];
    unsigned char data[1024];

    setvbuf(stdout, NULL, _IONBF, 0);
    /* 落ちるたびに core をパイプ先（apport 等）へ流すと 1 回 1 秒かかるので切る。
     * 総当たりで 1000 回近く落とすため、これが無いと現実的な時間で終わらない。 */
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
