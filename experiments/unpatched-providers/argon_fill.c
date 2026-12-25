/* Argon2id fill loop for one lane, written from RFC 9106 only to know the last blocks. Test only.
 * Usage: fill <passes> <memory KiB>; stdin: the first two blocks; stdout: last block, the one before, last R. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct { uint64_t w[128]; } block;

static uint64_t rotr(uint64_t x, int n) { return x >> n | x << (64 - n); }
static uint64_t mul(uint64_t x, uint64_t y) { return x + y + 2 * (x & 0xFFFFFFFF) * (y & 0xFFFFFFFF); }

static void g(uint64_t *v, const int *at, int a, int b, int c, int d) {
    uint64_t *A = v + at[a], *B = v + at[b], *C = v + at[c], *D = v + at[d];
    *A = mul(*A, *B); *D = rotr(*D ^ *A, 32); *C = mul(*C, *D); *B = rotr(*B ^ *C, 24);
    *A = mul(*A, *B); *D = rotr(*D ^ *A, 16); *C = mul(*C, *D); *B = rotr(*B ^ *C, 63);
}

static void permute(uint64_t *v, const int *at) {
    static const int s[8][4] = {{0, 4, 8, 12}, {1, 5, 9, 13}, {2, 6, 10, 14}, {3, 7, 11, 15},
                                {0, 5, 10, 15}, {1, 6, 11, 12}, {2, 7, 8, 13}, {3, 4, 9, 14}};
    for (int i = 0; i < 8; i++) g(v, at, s[i][0], s[i][1], s[i][2], s[i][3]);
}

static void compress(const block *x, const block *y, block *out, block *r) {
    block q;
    for (int i = 0; i < 128; i++) r->w[i] = x->w[i] ^ y->w[i];
    q = *r;
    for (int i = 0; i < 8; i++) {
        int row[16];
        for (int k = 0; k < 16; k++) row[k] = 16 * i + k;
        permute(q.w, row);
    }
    for (int i = 0; i < 8; i++) {
        int col[16];
        for (int k = 0; k < 16; k++) col[k] = 16 * (k / 2) + 2 * i + k % 2;
        permute(q.w, col);
    }
    for (int i = 0; i < 128; i++) out->w[i] = q.w[i] ^ r->w[i];
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    uint64_t passes = strtoull(argv[1], 0, 10), len = strtoull(argv[2], 0, 10) / 4 * 4, seg = len / 4;
    block *mem = calloc(len, sizeof *mem), zero = {{0}}, in = {{0}}, addr, r;
    if (!mem || fread(mem, sizeof *mem, 2, stdin) != 2) return 3;
    for (uint64_t p = 0; p < passes; p++)
        for (uint64_t s = 0; s < 4; s++) {
            int independent = p == 0 && s < 2;
            memset(&in, 0, sizeof in);
            in.w[0] = p; in.w[2] = s; in.w[3] = len; in.w[4] = passes; in.w[5] = 2;
            for (uint64_t i = p == 0 && s == 0 ? 2 : 0; i < seg; i++) {
                if (independent && (i % 128 == 0 || (i == 2 && s == 0))) {
                    in.w[6]++;
                    compress(&zero, &in, &addr, &r);
                    compress(&zero, &addr, &addr, &r);
                }
                uint64_t cur = s * seg + i, prev = (cur + len - 1) % len;
                uint64_t j = (independent ? addr.w[i % 128] : mem[prev].w[0]) & 0xFFFFFFFF;
                uint64_t area = (p == 0 ? s * seg : len - seg) + i - 1;
                uint64_t start = p == 0 || s == 3 ? 0 : (s + 1) * seg;
                uint64_t ref = (start + area - 1 - (area * (j * j >> 32) >> 32)) % len;
                block next;
                compress(&mem[prev], &mem[ref], &next, &r);
                for (int k = 0; k < 128; k++) mem[cur].w[k] = next.w[k] ^ (p ? mem[cur].w[k] : 0);
            }
        }
    fwrite(&mem[len - 1], sizeof *mem, 1, stdout);
    fwrite(&mem[len - 2], sizeof *mem, 1, stdout);
    fwrite(&r, sizeof r, 1, stdout);
    return 0;
}
