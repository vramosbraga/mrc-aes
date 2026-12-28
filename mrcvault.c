/*
 * MRC-AES v4.1 (K5S5+1 / MKV5) — Constant-Memory Multi-Residue Cryptographic Streaming Engine
 *
 * Features:
 *   - Constant-RAM streaming engine (4 MiB windows -> encrypts 34 GB+ archives in constant RAM)
 *   - Engineered for static data and backups (data-at-rest); 9x 256-bit keys + hashless 64 MiB scrypt
 *   - Live terminal progress bar with real-time MiB/s throughput
 *   - Hardware-accelerated AES-256-GCM + Whole-File AONT Key Bind (OpenSSL EVP)
 *   - Multi-threaded 3D CRT Split (q = floor(X/P) + 5x 768-bit residues, 512B super-blocks)
 *   - Deterministic seed-derived coprime moduli / factors (zero moduli stored on cloud)
 *   - Dual-layer Modular Vernam (+ mod 256): L1 AES-256-CTR + Tier 3 L2 offline K_priv
 *   - Zero-metadata opaque output: single .mrc.bin (~1.002x) OR 5 round-robin raw shards + parity6.bin
 *
 * Build (Linux/macOS/WSL):
 *   gcc -O3 -Wall -Wextra -pthread mrcvault.c -lcrypto -o mrcvault
 */

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#ifdef _WIN32
#include <direct.h>
#include <windows.h>
#else
#include <unistd.h>
#endif
#include <pthread.h>

#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#define K_CHANNELS      5
#define PIECE_COUNT     (K_CHANNELS + 1)
#define CHUNK_BYTES     512
#define MOD_BITS        768
#define WINDOW_CHUNKS   8192                  /* 8192 * 512B = 4 MiB RAM window per batch */
#define WINDOW_BYTES    (WINDOW_CHUNKS * CHUNK_BYTES)

/* ---------- Utilities ---------- */

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec * 1000.0 + (double)ts.tv_nsec / 1e6;
}

static void put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);  p[3] = (uint8_t)(v);
}

static uint32_t get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | ((uint32_t)p[3]);
}

static void put_be64(uint8_t *p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)(v & 0xFF); v >>= 8; }
}

static uint64_t get_be64(const uint8_t *p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void die(const char *msg) {
    fprintf(stderr, "\nERROR: %s\n", msg);
    exit(1);
}

static const char *base_filename(const char *path) {
    const char *s1 = strrchr(path, '/');
    const char *s2 = strrchr(path, '\\');
    const char *s = s1 > s2 ? s1 : s2;
    return s ? s + 1 : path;
}

static void make_dir(const char *path) {
#ifdef _WIN32
    _mkdir(path);
#else
    mkdir(path, 0755);
#endif
}

static int get_cpu_count(void) {
#ifdef _WIN32
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return si.dwNumberOfProcessors > 0 ? (int)si.dwNumberOfProcessors : 4;
#else
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    return ncpu > 0 ? (int)ncpu : 4;
#endif
}

static uint64_t file_size_of(const char *path) {
#ifdef _WIN32
    struct __stat64 st;
    if (_stat64(path, &st) != 0) die("Cannot stat input file");
    return (uint64_t)st.st_size;
#else
    struct stat st;
    if (stat(path, &st) != 0) die("Cannot stat input file");
    return (uint64_t)st.st_size;
#endif
}

static int is_directory(const char *path) {
#ifdef _WIN32
    struct __stat64 st;
    if (_stat64(path, &st) != 0) return 0;
    return (st.st_mode & _S_IFDIR) != 0;
#else
    struct stat st;
    if (stat(path, &st) != 0) return 0;
    return S_ISDIR(st.st_mode);
#endif
}

/* Safe shell-quote helper for invoking system tar on paths with spaces/brackets */
static void shell_quote(const char *in, char *out, size_t out_cap) {
    size_t j = 0;
#ifdef _WIN32
    /* Windows system() uses cmd.exe, which requires double quotes */
    if (j + 1 < out_cap) out[j++] = '"';
    for (size_t i = 0; in[i] && j + 3 < out_cap; i++) {
        if (in[i] != '"') out[j++] = in[i];
    }
    if (j + 1 < out_cap) out[j++] = '"';
#else
    if (j + 1 < out_cap) out[j++] = '\'';
    for (size_t i = 0; in[i] && j + 5 < out_cap; i++) {
        if (in[i] == '\'') {
            memcpy(out + j, "'\\''", 4);
            j += 4;
        } else {
            out[j++] = in[i];
        }
    }
    if (j + 1 < out_cap) out[j++] = '\'';
#endif
    out[j] = '\0';
}

static void print_progress(const char *verb, uint64_t done, uint64_t total, double t0_ms) {
    double pct = total > 0 ? (100.0 * (double)done / (double)total) : 100.0;
    if (pct > 100.0) pct = 100.0;
    double sec = (now_ms() - t0_ms) / 1000.0;
    double mb_done = (double)done / (1024.0 * 1024.0);
    double mb_tot  = (double)total / (1024.0 * 1024.0);
    double mbps = sec > 0.001 ? mb_done / sec : 0.0;

    int bar_w = 24;
    int filled = (int)(pct / 100.0 * bar_w);
    char bar[32];
    for (int i = 0; i < bar_w; i++) bar[i] = (i < filled) ? '#' : '-';
    bar[bar_w] = '\0';

    if (total >= (uint64_t)1024 * 1024 * 1024) {
        fprintf(stdout, "\r%-8s [%s] %5.1f%% | %5.2f / %.2f GiB | %5.1f MiB/s   ",
                verb, bar, pct, mb_done / 1024.0, mb_tot / 1024.0, mbps);
    } else {
        fprintf(stdout, "\r%-8s [%s] %5.1f%% | %6.1f / %.1f MiB | %5.1f MiB/s   ",
                verb, bar, pct, mb_done, mb_tot, mbps);
    }
    fflush(stdout);
}

static void sha256_bytes(const uint8_t *data, size_t len, uint8_t out[32]) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    unsigned int outlen = 0;
    if (!md || EVP_DigestInit_ex(md, EVP_sha256(), NULL) != 1 ||
        EVP_DigestUpdate(md, data, len) != 1 ||
        EVP_DigestFinal_ex(md, out, &outlen) != 1) die("SHA-256 failed");
    EVP_MD_CTX_free(md);
}

/* Memory-hard scrypt KDF (N=65536, r=8, p=1 -> 64 MiB RAM) + 9-key domain-separated mixing */
static void mix_passphrase_into_keys(const char *passphrase, const uint8_t pw_salt[32],
                                     uint8_t k_aes[32], uint8_t s_moduli[K_CHANNELS][32],
                                     uint8_t s_orders[32], uint8_t s_lens[32], uint8_t s_l1[32]) {
    if (!passphrase || passphrase[0] == '\0') return;
    uint8_t k_pass[32];
    if (EVP_PBE_scrypt(passphrase, strlen(passphrase), pw_salt, 32,
                       65536, 8, 1, 128ULL * 1024ULL * 1024ULL, k_pass, 32) != 1) {
        die("scrypt key derivation failed");
    }
    const char *labels[4] = { "pw-aes-v5", "pw-ord-v5", "pw-len-v5", "pw-l1-v5" };
    uint8_t *targets[4]   = { k_aes, s_orders, s_lens, s_l1 };
    uint8_t buf[64], mask[32];
    for (int t = 0; t < 4; t++) {
        size_t ll = strlen(labels[t]);
        memcpy(buf, k_pass, 32);
        memcpy(buf + 32, labels[t], ll);
        sha256_bytes(buf, 32 + ll, mask);
        for (int b = 0; b < 32; b++) targets[t][b] ^= mask[b];
    }
    for (int ch = 0; ch < K_CHANNELS; ch++) {
        char mlab[24];
        snprintf(mlab, sizeof(mlab), "pw-mod-%d-v5", ch);
        size_t ll = strlen(mlab);
        memcpy(buf, k_pass, 32);
        memcpy(buf + 32, mlab, ll);
        sha256_bytes(buf, 32 + ll, mask);
        for (int b = 0; b < 32; b++) s_moduli[ch][b] ^= mask[b];
    }
    memset(k_pass, 0, sizeof(k_pass));
    memset(mask, 0, sizeof(mask));
}

/* Persistent streaming AES-256-CTR generator */
typedef struct {
    EVP_CIPHER_CTX *ctx;
    uint8_t *zeros;
    size_t zero_cap;
} ctr_stream_t;

static void ctr_stream_init(ctr_stream_t *s, const uint8_t *seed, size_t seed_len, const char *label) {
    size_t llen = strlen(label);
    uint8_t *kbuf = (uint8_t *)malloc(seed_len + llen);
    memcpy(kbuf, seed, seed_len);
    memcpy(kbuf + seed_len, label, llen);
    uint8_t key[32];
    sha256_bytes(kbuf, seed_len + llen, key);
    free(kbuf);

    uint8_t ivbuf[36], iv[32];
    memcpy(ivbuf, key, 32);
    memcpy(ivbuf + 32, "MRC3", 4);
    sha256_bytes(ivbuf, 36, iv);

    s->ctx = EVP_CIPHER_CTX_new();
    if (!s->ctx || EVP_EncryptInit_ex(s->ctx, EVP_aes_256_ctr(), NULL, key, iv) != 1) {
        die("CTR stream init failed");
    }
    s->zero_cap = 1024 * 1024;
    s->zeros = (uint8_t *)calloc(s->zero_cap, 1);
}

static void ctr_stream_next(ctr_stream_t *s, uint8_t *out, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t take = (len - off) < s->zero_cap ? (len - off) : s->zero_cap;
        int wrote = 0;
        if (EVP_EncryptUpdate(s->ctx, out + off, &wrote, s->zeros, (int)take) != 1) {
            die("CTR stream update failed");
        }
        off += (size_t)wrote;
    }
}

static void ctr_stream_free(ctr_stream_t *s) {
    EVP_CIPHER_CTX_free(s->ctx);
    free(s->zeros);
}

static void perm_from_bytes(const uint8_t *rand_bytes, size_t offset, int n, int *arr) {
    for (int i = 0; i < n; i++) arr[i] = i;
    for (int i = n - 1; i > 0; i--) {
        size_t pos = offset + (size_t)(n - 1 - i) * 2;
        uint16_t val = ((uint16_t)rand_bytes[pos] << 8) | rand_bytes[pos + 1];
        int j = (int)(val % (uint16_t)(i + 1));
        int tmp = arr[i]; arr[i] = arr[j]; arr[j] = tmp;
    }
}

static void derive_coprime_moduli(const uint8_t *eff_seed, size_t eff_len,
                                  int tier, BIGNUM *moduli[K_CHANNELS]) {
    int count = (tier == 1) ? K_CHANNELS : (K_CHANNELS * 2);
    int item_bits = (tier == 1) ? MOD_BITS : (MOD_BITS / 2);
    int byte_len = (item_bits + 7) / 8;

    char label[32];
    snprintf(label, sizeof(label), "moduli-t%d", tier);
    ctr_stream_t st;
    ctr_stream_init(&st, eff_seed, eff_len, label);
    uint8_t *pool = (uint8_t *)malloc((size_t)(count * byte_len));
    ctr_stream_next(&st, pool, (size_t)(count * byte_len));
    ctr_stream_free(&st);

    BIGNUM **list = (BIGNUM **)calloc((size_t)count, sizeof(BIGNUM *));
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *g = BN_new();

    for (int i = 0; i < count; i++) {
        uint8_t *buf = pool + (size_t)(i * byte_len);
        buf[0] |= 0x80;
        buf[byte_len - 1] |= 0x01;
        BIGNUM *cand = BN_bin2bn(buf, byte_len, NULL);
        for (;;) {
            int ok = 1;
            for (int j = 0; j < i; j++) {
                BN_gcd(g, cand, list[j], ctx);
                if (!BN_is_one(g)) { ok = 0; break; }
            }
            if (ok) break;
            BN_add_word(cand, 2);
        }
        list[i] = cand;
    }

    if (tier == 1) {
        for (int i = 0; i < K_CHANNELS; i++) moduli[i] = list[i];
    } else {
        for (int i = 0; i < K_CHANNELS; i++) {
            moduli[i] = BN_new();
            BN_mul(moduli[i], list[i * 2], list[i * 2 + 1], ctx);
            BN_free(list[i * 2]);
            BN_free(list[i * 2 + 1]);
        }
    }
    BN_free(g); BN_CTX_free(ctx); free(list); free(pool);
}

/* v3.2: Derive each modulus channel from its own independent 256-bit seed (+ Tier 3 priv_salt) */
static void derive_coprime_moduli_v4(const uint8_t s_moduli[K_CHANNELS][32],
                                     const uint8_t *priv_salt, int tier,
                                     BIGNUM *moduli[K_CHANNELS]) {
    int per_ch = (tier == 1) ? 1 : 2;
    int count = K_CHANNELS * per_ch;
    int item_bits = (tier == 1) ? MOD_BITS : (MOD_BITS / 2);
    int byte_len = (item_bits + 7) / 8;

    BIGNUM **list = (BIGNUM **)calloc((size_t)count, sizeof(BIGNUM *));
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *g = BN_new();
    uint8_t *buf = (uint8_t *)malloc((size_t)(per_ch * byte_len));

    int idx = 0;
    for (int ch = 0; ch < K_CHANNELS; ch++) {
        uint8_t ch_seed[64];
        memcpy(ch_seed, s_moduli[ch], 32);
        size_t ch_len = 32;
        if (tier == 3 && priv_salt) {
            memcpy(ch_seed + 32, priv_salt, 32);
            ch_len = 64;
        }
        char label[32];
        snprintf(label, sizeof(label), "mod-ch%d-t%d-v4", ch, tier);
        ctr_stream_t st;
        ctr_stream_init(&st, ch_seed, ch_len, label);
        ctr_stream_next(&st, buf, (size_t)(per_ch * byte_len));
        ctr_stream_free(&st);

        for (int p = 0; p < per_ch; p++) {
            uint8_t *b = buf + (size_t)(p * byte_len);
            b[0] |= 0x80;
            b[byte_len - 1] |= 0x01;
            BIGNUM *cand = BN_bin2bn(b, byte_len, NULL);
            for (;;) {
                int ok = 1;
                for (int j = 0; j < idx; j++) {
                    BN_gcd(g, cand, list[j], ctx);
                    if (!BN_is_one(g)) { ok = 0; break; }
                }
                if (ok) break;
                BN_add_word(cand, 2);
            }
            list[idx++] = cand;
        }
    }

    if (tier == 1) {
        for (int i = 0; i < K_CHANNELS; i++) moduli[i] = list[i];
    } else {
        for (int i = 0; i < K_CHANNELS; i++) {
            moduli[i] = BN_new();
            BN_mul(moduli[i], list[i * 2], list[i * 2 + 1], ctx);
            BN_free(list[i * 2]);
            BN_free(list[i * 2 + 1]);
        }
    }
    BN_free(g); BN_CTX_free(ctx); free(list); free(buf);
}

/* ---------- Parallel Window Workers ---------- */

typedef struct {
    size_t c_start, c_end;
    const uint8_t *win_ct;
    size_t win_ct_len;
    const BIGNUM *P;
    BIGNUM *const *moduli;
    const uint8_t *order_bytes;
    const uint8_t *len_masks;
    uint8_t *masked_lens;
    uint8_t **chunk_bufs;
    size_t *chunk_lens;
} enc_worker_t;

static void *enc_worker_fn(void *arg) {
    enc_worker_t *w = (enc_worker_t *)arg;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *X = BN_new(), *q = BN_new(), *rem = BN_new();
    uint8_t super_block[CHUNK_BYTES + 1];
    uint8_t piece_bufs[PIECE_COUNT][128];
    int piece_lens[PIECE_COUNT], pi[PIECE_COUNT];

    for (size_t c = w->c_start; c < w->c_end; c++) {
        size_t off = c * CHUNK_BYTES;
        size_t slen = (off + CHUNK_BYTES <= w->win_ct_len) ? CHUNK_BYTES : (w->win_ct_len - off);
        super_block[0] = 0x01;
        memcpy(super_block + 1, w->win_ct + off, slen);

        BN_bin2bn(super_block, (int)(slen + 1), X);
        BN_div(q, NULL, X, w->P, ctx);

        int qlen = BN_num_bytes(q);
        if (qlen == 0) { piece_bufs[0][0] = 0; piece_lens[0] = 1; }
        else { BN_bn2bin(q, piece_bufs[0]); piece_lens[0] = qlen; }

        for (int i = 0; i < K_CHANNELS; i++) {
            BN_mod(rem, X, w->moduli[i], ctx);
            int rlen = BN_num_bytes(rem);
            if (rlen == 0) { piece_bufs[i + 1][0] = 0; piece_lens[i + 1] = 1; }
            else { BN_bn2bin(rem, piece_bufs[i + 1]); piece_lens[i + 1] = rlen; }
        }

        perm_from_bytes(w->order_bytes, c * PIECE_COUNT * 2, PIECE_COUNT, pi);
        size_t total_c = 0, base_l = c * PIECE_COUNT;
        for (int idx = 0; idx < PIECE_COUNT; idx++) {
            int pl = piece_lens[pi[idx]];
            w->masked_lens[base_l + (size_t)idx] = (uint8_t)(pl ^ w->len_masks[base_l + (size_t)idx]);
            total_c += (size_t)pl;
        }
        uint8_t *out = (uint8_t *)malloc(total_c);
        size_t pos = 0;
        for (int idx = 0; idx < PIECE_COUNT; idx++) {
            int pl = piece_lens[pi[idx]];
            memcpy(out + pos, piece_bufs[pi[idx]], (size_t)pl);
            pos += (size_t)pl;
        }
        w->chunk_bufs[c] = out;
        w->chunk_lens[c] = total_c;
    }
    BN_free(rem); BN_free(q); BN_free(X); BN_CTX_free(ctx);
    return NULL;
}

typedef struct {
    size_t c_start, c_end;
    const uint8_t *stream;
    const size_t *chunk_offsets;
    const uint8_t *masked_lens;
    const uint8_t *order_bytes;
    const uint8_t *len_masks;
    const BIGNUM *P;
    BIGNUM *const *basis;
    uint8_t **rec_bufs;
    size_t *rec_lens;
    int error_flag;
} dec_worker_t;

static void *dec_worker_fn(void *arg) {
    dec_worker_t *w = (dec_worker_t *)arg;
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *q = BN_new(), *r = BN_new(), *term = BN_new(), *sum = BN_new(), *X = BN_new();
    int pi[PIECE_COUNT], piece_lens[PIECE_COUNT];
    const uint8_t *pieces[PIECE_COUNT];
    uint8_t xbuf[CHUNK_BYTES + 16];

    for (size_t c = w->c_start; c < w->c_end; c++) {
        size_t cur = w->chunk_offsets[c], base_l = c * PIECE_COUNT;
        perm_from_bytes(w->order_bytes, c * PIECE_COUNT * 2, PIECE_COUNT, pi);
        for (int idx = 0; idx < PIECE_COUNT; idx++) {
            int len = (int)(w->masked_lens[base_l + (size_t)idx] ^ w->len_masks[base_l + (size_t)idx]);
            pieces[pi[idx]] = w->stream + cur;
            piece_lens[pi[idx]] = len;
            cur += (size_t)len;
        }
        BN_bin2bn(pieces[0], piece_lens[0], q);
        BN_zero(sum);
        for (int i = 0; i < K_CHANNELS; i++) {
            BN_bin2bn(pieces[i + 1], piece_lens[i + 1], r);
            BN_mod_mul(term, r, w->basis[i], w->P, ctx);
            BN_mod_add(sum, sum, term, w->P, ctx);
        }
        BN_mul(X, q, w->P, ctx);
        BN_add(X, X, sum);

        int xlen = BN_num_bytes(X);
        if (xlen < 1 || xlen > (int)sizeof(xbuf)) { w->error_flag = 1; break; }
        BN_bn2bin(X, xbuf);
        if (xbuf[0] != 0x01) { w->error_flag = 1; break; }

        size_t plen = (size_t)(xlen - 1);
        uint8_t *out = (uint8_t *)malloc(plen);
        memcpy(out, xbuf + 1, plen);
        w->rec_bufs[c] = out;
        w->rec_lens[c] = plen;
    }
    BN_free(X); BN_free(sum); BN_free(term); BN_free(r); BN_free(q); BN_CTX_free(ctx);
    return NULL;
}

/* Round-robin 5-shard writer (constant RAM, byte j -> shard[j % 5]) */
typedef struct {
    int shard_mode;
    int use_parity;
    FILE *f_single;
    FILE *f_shards[K_CHANNELS];
    FILE *f_parity;
    uint8_t rem_buf[K_CHANNELS];
    int rem_count;
    uint64_t total_written;
} shard_writer_t;

static void sw_write(shard_writer_t *sw, const uint8_t *data, size_t len) {
    if (!sw->shard_mode) {
        if (fwrite(data, 1, len, sw->f_single) != len) die("Write failed");
        sw->total_written += len;
        return;
    }
    size_t max_stripe = (len + (size_t)sw->rem_count) / K_CHANNELS + 1;
    uint8_t *sb[K_CHANNELS];
    for (int i = 0; i < K_CHANNELS; i++) sb[i] = (uint8_t *)malloc(max_stripe);
    uint8_t *pb = sw->use_parity ? (uint8_t *)malloc(max_stripe) : NULL;
    size_t scnt = 0;

    for (size_t j = 0; j < len; j++) {
        sw->rem_buf[sw->rem_count++] = data[j];
        if (sw->rem_count == K_CHANNELS) {
            uint8_t p = 0;
            for (int i = 0; i < K_CHANNELS; i++) {
                sb[i][scnt] = sw->rem_buf[i];
                p ^= sw->rem_buf[i];
            }
            if (pb) pb[scnt] = p;
            scnt++;
            sw->rem_count = 0;
        }
    }
    if (scnt > 0) {
        for (int i = 0; i < K_CHANNELS; i++) {
            if (fwrite(sb[i], 1, scnt, sw->f_shards[i]) != scnt) die("Shard write failed");
        }
        if (pb && fwrite(pb, 1, scnt, sw->f_parity) != scnt) die("Parity write failed");
        sw->total_written += scnt * (uint64_t)(K_CHANNELS + (sw->use_parity ? 1 : 0));
    }
    for (int i = 0; i < K_CHANNELS; i++) free(sb[i]);
    free(pb);
}

static void sw_flush(shard_writer_t *sw) {
    if (!sw->shard_mode || sw->rem_count == 0) return;
    while (sw->rem_count < K_CHANNELS) sw->rem_buf[sw->rem_count++] = 0;
    uint8_t p = 0;
    for (int i = 0; i < K_CHANNELS; i++) {
        if (fwrite(&sw->rem_buf[i], 1, 1, sw->f_shards[i]) != 1) die("Shard flush failed");
        p ^= sw->rem_buf[i];
    }
    if (sw->use_parity && fwrite(&p, 1, 1, sw->f_parity) != 1) die("Parity flush failed");
    sw->total_written += (uint64_t)(K_CHANNELS + (sw->use_parity ? 1 : 0));
    sw->rem_count = 0;
}

/* Round-robin 5-shard reader (constant RAM, auto-heals 1 missing shard via parity6) */
typedef struct {
    int shard_mode;
    int missing_idx; /* -1 if none missing */
    FILE *f_single;
    FILE *f_shards[K_CHANNELS];
    FILE *f_parity;
    uint8_t carry[K_CHANNELS];
    int carry_pos;
    int carry_len;
} shard_reader_t;

static size_t sr_read(shard_reader_t *sr, uint8_t *out, size_t want) {
    if (!sr->shard_mode) return fread(out, 1, want, sr->f_single);

    size_t got = 0;
    while (got < want && sr->carry_pos < sr->carry_len) {
        out[got++] = sr->carry[sr->carry_pos++];
    }
    if (got == want) return got;

    size_t need = want - got;
    size_t stripes = (need + K_CHANNELS - 1) / K_CHANNELS;
    uint8_t *sb[K_CHANNELS];
    for (int i = 0; i < K_CHANNELS; i++) sb[i] = (uint8_t *)malloc(stripes);
    uint8_t *pb = (sr->missing_idx >= 0) ? (uint8_t *)malloc(stripes) : NULL;

    size_t actual_stripes = stripes;
    for (int i = 0; i < K_CHANNELS; i++) {
        if (i == sr->missing_idx) continue;
        size_t r = fread(sb[i], 1, stripes, sr->f_shards[i]);
        if (r < actual_stripes) actual_stripes = r;
    }
    if (sr->missing_idx >= 0) {
        size_t r = fread(pb, 1, stripes, sr->f_parity);
        if (r < actual_stripes) actual_stripes = r;
        for (size_t s = 0; s < actual_stripes; s++) {
            uint8_t v = pb[s];
            for (int i = 0; i < K_CHANNELS; i++) {
                if (i != sr->missing_idx) v ^= sb[i][s];
            }
            sb[sr->missing_idx][s] = v;
        }
    }

    for (size_t s = 0; s < actual_stripes; s++) {
        for (int i = 0; i < K_CHANNELS; i++) {
            if (got < want) out[got++] = sb[i][s];
            else {
                if (sr->carry_pos == sr->carry_len) { sr->carry_pos = 0; sr->carry_len = 0; }
                sr->carry[sr->carry_len++] = sb[i][s];
            }
        }
    }
    for (int i = 0; i < K_CHANNELS; i++) free(sb[i]);
    free(pb);
    return got;
}

/* ---------- Streaming Encrypt ---------- */

static void cmd_encrypt(const char *in_path, const char *out_dir,
                        int tier, int shard_mode, int use_parity, int threads,
                        const char *passphrase) {
    double t0 = now_ms();
    uint64_t plain_len = file_size_of(in_path);
    const char *fname = base_filename(in_path);
    uint32_t fname_len = (uint32_t)strlen(fname);

    FILE *fin = fopen(in_path, "rb");
    if (!fin) die("Cannot open input file");

    /* Streaming Pass 1: Whole-file AONT SHA-256 over [4B fname_len || fname || file] */
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    uint8_t flen_be[4]; put_be32(flen_be, fname_len);
    EVP_DigestInit_ex(md, EVP_sha256(), NULL);
    EVP_DigestUpdate(md, flen_be, 4);
    EVP_DigestUpdate(md, fname, fname_len);
    uint8_t *io_buf = (uint8_t *)malloc(1024 * 1024);
    size_t nread;
    uint64_t hash_done = 0, last_print = 0;
    double t_hash = now_ms();
    print_progress("HASHING", 0, plain_len, t_hash);
    while ((nread = fread(io_buf, 1, 1024 * 1024, fin)) > 0) {
        EVP_DigestUpdate(md, io_buf, nread);
        hash_done += nread;
        if (hash_done - last_print >= (uint64_t)8 * 1024 * 1024 || hash_done == plain_len) {
            print_progress("HASHING", hash_done, plain_len, t_hash);
            last_print = hash_done;
        }
    }
    print_progress("HASHING", plain_len, plain_len, t_hash);
    putchar('\n');
    uint8_t plain_hash[32]; unsigned int hlen = 0;
    EVP_DigestFinal_ex(md, plain_hash, &hlen);
    EVP_MD_CTX_free(md);
    free(io_buf);
    rewind(fin);

    /* Generate 9 truly independent 256-bit OS-CSPRNG keys (2,304-bit joint entropy) */
    uint8_t archive_id[4], raw_k_aes[32], raw_s_moduli[K_CHANNELS][32], raw_s_orders[32], raw_s_lens[32], raw_s_l1[32];
    uint8_t nonce[12], priv_salt[32], pw_salt[32];
    if (RAND_bytes(archive_id, 4) != 1 || RAND_bytes(raw_k_aes, 32) != 1 ||
        RAND_bytes((uint8_t *)raw_s_moduli, K_CHANNELS * 32) != 1 ||
        RAND_bytes(raw_s_orders, 32) != 1 || RAND_bytes(raw_s_lens, 32) != 1 ||
        RAND_bytes(raw_s_l1, 32) != 1 || RAND_bytes(nonce, 12) != 1 ||
        RAND_bytes(priv_salt, 32) != 1 || RAND_bytes(pw_salt, 32) != 1) die("OS CSPRNG failed");

    /* Working effective keys (XOR-hardened with scrypt(passphrase, pw_salt) if Password Mode is enabled) */
    uint8_t k_aes[32], s_moduli[K_CHANNELS][32], s_orders[32], s_lens[32], s_l1[32];
    memcpy(k_aes, raw_k_aes, 32);
    memcpy(s_moduli, raw_s_moduli, K_CHANNELS * 32);
    memcpy(s_orders, raw_s_orders, 32);
    memcpy(s_lens, raw_s_lens, 32);
    memcpy(s_l1, raw_s_l1, 32);
    int pw_enabled = (passphrase && passphrase[0] != '\0') ? 1 : 0;
    if (pw_enabled) {
        printf("PASSKDF  | Deriving 2FA scrypt key mask (64 MiB memory-hard)...\n");
        fflush(stdout);
        mix_passphrase_into_keys(passphrase, pw_salt, k_aes, s_moduli, s_orders, s_lens, s_l1);
    }

    uint8_t k_file[32], aont_header[32];
    for (int i = 0; i < 32; i++) k_file[i] = k_aes[i] ^ plain_hash[i];

    ctr_stream_t aont_st; ctr_stream_init(&aont_st, k_aes, 32, "aont-bind-v4");
    uint8_t aont_mask[32]; ctr_stream_next(&aont_st, aont_mask, 32); ctr_stream_free(&aont_st);
    for (int i = 0; i < 32; i++) aont_header[i] = plain_hash[i] ^ aont_mask[i];

    /* Derive each coprime modulus from its own independent 256-bit seed */
    BIGNUM *moduli[K_CHANNELS];
    derive_coprime_moduli_v4(s_moduli, (tier == 3) ? priv_salt : NULL, tier, moduli);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *P = BN_new(); BN_one(P);
    for (int i = 0; i < K_CHANNELS; i++) BN_mul(P, P, moduli[i], ctx);
    BN_CTX_free(ctx);

    /* Open output files */
    make_dir(out_dir);
    char path_buf[1024];
    shard_writer_t sw = {0};
    sw.shard_mode = shard_mode;
    sw.use_parity = shard_mode && use_parity;
    if (!shard_mode) {
        snprintf(path_buf, sizeof(path_buf), "%s/%s.mrc.bin", out_dir, fname);
        sw.f_single = fopen(path_buf, "wb");
        if (!sw.f_single) die("Cannot create .mrc.bin");
    } else {
        for (int i = 0; i < K_CHANNELS; i++) {
            snprintf(path_buf, sizeof(path_buf), "%s/%s.shard%dof5.bin", out_dir, fname, i + 1);
            sw.f_shards[i] = fopen(path_buf, "wb");
            if (!sw.f_shards[i]) die("Cannot create shard file");
        }
        if (sw.use_parity) {
            snprintf(path_buf, sizeof(path_buf), "%s/%s.parity6.bin", out_dir, fname);
            sw.f_parity = fopen(path_buf, "wb");
            if (!sw.f_parity) die("Cannot create parity6.bin");
        }
    }

    snprintf(path_buf, sizeof(path_buf), "%s/%s.vault_key.mrckey", out_dir, fname);
    FILE *fkey = fopen(path_buf, "wb");
    if (!fkey) die("Cannot create .mrckey");
    uint8_t hdr_placeholder[408] = {0};
    fwrite(hdr_placeholder, 1, 408, fkey);

    FILE *fsec = NULL;
    if (tier == 3) {
        snprintf(path_buf, sizeof(path_buf), "%s/%s.tier3_Kpriv.mrcsecret", out_dir, fname);
        fsec = fopen(path_buf, "wb");
        if (!fsec) die("Cannot create .mrcsecret");
        uint8_t sec_hdr[40];
        memcpy(sec_hdr, "MSV3", 4);
        memcpy(sec_hdr + 4, archive_id, 4);
        memcpy(sec_hdr + 8, priv_salt, 32);
        fwrite(sec_hdr, 1, 40, fsec);
    }

    /* Streaming AES-256-GCM + Persistent CTR mask streams */
    EVP_CIPHER_CTX *gcm = EVP_CIPHER_CTX_new();
    if (!gcm ||
        EVP_EncryptInit_ex(gcm, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(gcm, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_EncryptInit_ex(gcm, NULL, NULL, k_file, nonce) != 1) die("GCM init failed");

    uint8_t ord_seed[64], len_seed[64];
    memcpy(ord_seed, s_orders, 32); memcpy(len_seed, s_lens, 32);
    size_t ol_len = 32;
    if (tier == 3) {
        memcpy(ord_seed + 32, priv_salt, 32);
        memcpy(len_seed + 32, priv_salt, 32);
        ol_len = 64;
    }
    ctr_stream_t st_orders, st_lens, st_l1;
    ctr_stream_init(&st_orders, ord_seed, ol_len, "orders-v4");
    ctr_stream_init(&st_lens,   len_seed, ol_len, "lens-v4");
    ctr_stream_init(&st_l1,     s_l1,     32,     "l1-vernam-v4");

    uint8_t *win_plain = (uint8_t *)malloc(WINDOW_BYTES);
    uint8_t *win_ct    = (uint8_t *)malloc(WINDOW_BYTES + 32);
    uint64_t total_chunks = 0, total_ct_len = 0, total_stream_len = 0;
    uint64_t total_env_len = 4 + (uint64_t)fname_len + plain_len;
    uint64_t env_done = 0;
    int header_sent = 0;

    if (threads < 1) threads = 1;

    /* Streaming Pass 2: 4 MiB RAM windows */
    double t_enc = now_ms();
    print_progress("ENCRYPT", 0, total_env_len, t_enc);
    for (;;) {
        size_t fill = 0;
        if (!header_sent) {
            put_be32(win_plain, fname_len);
            memcpy(win_plain + 4, fname, fname_len);
            fill = 4 + fname_len;
            header_sent = 1;
        }
        size_t r = fread(win_plain + fill, 1, WINDOW_BYTES - fill, fin);
        fill += r;
        int is_eof = feof(fin);

        size_t ct_len = 0;
        if (fill > 0) {
            int outl = 0;
            if (EVP_EncryptUpdate(gcm, win_ct, &outl, win_plain, (int)fill) != 1) die("GCM update failed");
            ct_len = (size_t)outl;
        }
        if (is_eof) {
            int finl = 0;
            if (EVP_EncryptFinal_ex(gcm, win_ct + ct_len, &finl) != 1) die("GCM final failed");
            ct_len += (size_t)finl;
            if (EVP_CIPHER_CTX_ctrl(gcm, EVP_CTRL_GCM_GET_TAG, 16, win_ct + ct_len) != 1) die("GCM tag failed");
            ct_len += 16;
        }
        if (ct_len == 0 && is_eof) break;

        size_t w_chunks = (ct_len + CHUNK_BYTES - 1) / CHUNK_BYTES;
        uint8_t *w_orders = (uint8_t *)malloc(w_chunks * PIECE_COUNT * 2);
        uint8_t *w_lmasks = (uint8_t *)malloc(w_chunks * PIECE_COUNT);
        uint8_t *w_mlens  = (uint8_t *)malloc(w_chunks * PIECE_COUNT);
        ctr_stream_next(&st_orders, w_orders, w_chunks * PIECE_COUNT * 2);
        ctr_stream_next(&st_lens,   w_lmasks, w_chunks * PIECE_COUNT);

        uint8_t **cbufs = (uint8_t **)calloc(w_chunks, sizeof(uint8_t *));
        size_t   *clens = (size_t *)calloc(w_chunks, sizeof(size_t));

        int nt = (size_t)threads > w_chunks ? (int)w_chunks : threads;
        pthread_t *tids = (pthread_t *)malloc((size_t)nt * sizeof(pthread_t));
        enc_worker_t *ws = (enc_worker_t *)calloc((size_t)nt, sizeof(enc_worker_t));
        size_t per = (w_chunks + (size_t)nt - 1) / (size_t)nt;
        for (int t = 0; t < nt; t++) {
            size_t s = (size_t)t * per, e = s + per;
            if (e > w_chunks) e = w_chunks;
            ws[t] = (enc_worker_t){ s, e, win_ct, ct_len, P, moduli, w_orders, w_lmasks, w_mlens, cbufs, clens };
            pthread_create(&tids[t], NULL, enc_worker_fn, &ws[t]);
        }
        for (int t = 0; t < nt; t++) pthread_join(tids[t], NULL);
        free(tids); free(ws); free(w_orders); free(w_lmasks);

        /* Append window's masked_lens directly to .mrckey */
        fwrite(w_mlens, 1, w_chunks * PIECE_COUNT, fkey);
        free(w_mlens);

        size_t w_slen = 0;
        for (size_t c = 0; c < w_chunks; c++) w_slen += clens[c];
        uint8_t *w_stream = (uint8_t *)malloc(w_slen);
        size_t pos = 0;
        for (size_t c = 0; c < w_chunks; c++) {
            memcpy(w_stream + pos, cbufs[c], clens[c]);
            pos += clens[c];
            free(cbufs[c]);
        }
        free(cbufs); free(clens);

        /* Level 1 Vernam (+ mod 256) */
        uint8_t *l1 = (uint8_t *)malloc(w_slen);
        ctr_stream_next(&st_l1, l1, w_slen);
        for (size_t j = 0; j < w_slen; j++) w_stream[j] = (uint8_t)(w_stream[j] + l1[j]);
        free(l1);

        /* Tier 3 Level 2 Offline K_priv (+ mod 256) */
        if (tier == 3) {
            uint8_t *kp = (uint8_t *)malloc(w_slen);
            if (RAND_bytes(kp, (int)w_slen) != 1) die("RAND_bytes failed");
            for (size_t j = 0; j < w_slen; j++) w_stream[j] = (uint8_t)(w_stream[j] + kp[j]);
            fwrite(kp, 1, w_slen, fsec);
            free(kp);
        }

        sw_write(&sw, w_stream, w_slen);
        free(w_stream);

        total_chunks += w_chunks;
        total_ct_len += ct_len;
        total_stream_len += w_slen;
        env_done += fill;
        print_progress("ENCRYPT", env_done, total_env_len, t_enc);
        if (is_eof) break;
    }

    sw_flush(&sw);
    if (!shard_mode) fclose(sw.f_single);
    else {
        for (int i = 0; i < K_CHANNELS; i++) fclose(sw.f_shards[i]);
        if (sw.use_parity) fclose(sw.f_parity);
    }
    if (fsec) fclose(fsec);

    /* Finalize 408-byte MKV5 header in .mrckey (9 independent raw keys + 32B scrypt salt, ZERO password hash) */
    uint8_t hdr[408] = {0};
    memcpy(hdr, "MKV5", 4);
    memcpy(hdr + 4, archive_id, 4);
    hdr[8] = (uint8_t)tier;
    hdr[9] = (uint8_t)shard_mode;
    hdr[10] = (uint8_t)(shard_mode && use_parity);
    hdr[11] = (uint8_t)(pw_enabled ? 3 : 2); /* bit 0 => 2FA scrypt passphrase required */
    put_be64(hdr + 12, total_chunks);
    put_be64(hdr + 20, total_ct_len);
    put_be64(hdr + 28, total_stream_len);
    put_be64(hdr + 36, (total_stream_len + K_CHANNELS - 1) / K_CHANNELS);
    memcpy(hdr + 44, nonce, 12);
    memcpy(hdr + 56, aont_header, 32);
    memcpy(hdr + 88, raw_k_aes, 32);
    memcpy(hdr + 120, raw_s_moduli, K_CHANNELS * 32);
    memcpy(hdr + 280, raw_s_orders, 32);
    memcpy(hdr + 312, raw_s_lens, 32);
    memcpy(hdr + 344, raw_s_l1, 32);
    memcpy(hdr + 376, pw_salt, 32);
    rewind(fkey);
    fwrite(hdr, 1, 408, fkey);
    fclose(fkey);

    free(win_plain); free(win_ct); fclose(fin);
    EVP_CIPHER_CTX_free(gcm);
    ctr_stream_free(&st_orders); ctr_stream_free(&st_lens); ctr_stream_free(&st_l1);
    for (int i = 0; i < K_CHANNELS; i++) BN_free(moduli[i]);
    BN_free(P);

    double elapsed = now_ms() - t0;
    printf("\nDONE     | File: %s (%.2f MiB) | Tier %d | Output: %.2f MiB (%.3fx) | %.1f ms\n",
           fname, (double)plain_len / (1024.0 * 1024.0), tier,
           (double)sw.total_written / (1024.0 * 1024.0),
           plain_len > 0 ? (double)sw.total_written / (double)plain_len : 1.0, elapsed);
}

/* ---------- Streaming Decrypt ---------- */

static void cmd_decrypt(const char *key_path, const char *in_src,
                        const char *sec_path, const char *out_dir, int threads,
                        const char *passphrase) {
    double t0 = now_ms();
    FILE *fkey = fopen(key_path, "rb");
    if (!fkey) die("Cannot open .mrckey");
    uint8_t hdr[408] = {0};
    if (fread(hdr, 1, 4, fkey) != 4) die("Invalid .mrckey header");
    int is_v4 = 0, is_v5 = 0;
    if (memcmp(hdr, "MKV5", 4) == 0) {
        is_v4 = 1; is_v5 = 1;
        if (fread(hdr + 4, 1, 404, fkey) != 404) die("Truncated MKV5 .mrckey header");
    } else if (memcmp(hdr, "MKV4", 4) == 0) {
        is_v4 = 1;
        if (fread(hdr + 4, 1, 372, fkey) != 372) die("Truncated MKV4 .mrckey header");
    } else if (memcmp(hdr, "MKV3", 4) == 0) {
        if (fread(hdr + 4, 1, 180, fkey) != 180) die("Truncated MKV3 .mrckey header");
    } else {
        die("Invalid .mrckey header (expected MKV5, MKV4, or MKV3)");
    }

    const uint8_t *archive_id = hdr + 4;
    int tier = hdr[8], shard_mode = hdr[9], parity_enabled = hdr[10], flags = hdr[11];
    uint64_t total_chunks = get_be64(hdr + 12);
    uint64_t orig_ct_len  = get_be64(hdr + 20);
    uint64_t stream_len   = get_be64(hdr + 28);
    const uint8_t *nonce        = hdr + 44;
    const uint8_t *aont_header  = hdr + 56;
    const uint8_t *session_seed = hdr + 120; /* MKV3 only */

    uint8_t aes_master[32], s_moduli[K_CHANNELS][32], s_orders[32], s_lens[32], s_l1[32];
    memcpy(aes_master, hdr + 88, 32);
    if (is_v4) {
        memcpy(s_moduli, hdr + 120, K_CHANNELS * 32);
        memcpy(s_orders, hdr + 280, 32);
        memcpy(s_lens,   hdr + 312, 32);
        memcpy(s_l1,     hdr + 344, 32);
    }
    if (is_v5 && flags == 3) {
        if (!passphrase || passphrase[0] == '\0') {
            die("This vault is 2FA Password-Protected. Provide --passphrase (or enter it in the GUI).");
        }
        printf("PASSKDF  | Deriving 2FA scrypt key mask (64 MiB memory-hard)...\n");
        fflush(stdout);
        mix_passphrase_into_keys(passphrase, hdr + 376, aes_master, s_moduli, s_orders, s_lens, s_l1);
    }

    shard_reader_t sr = {0};
    sr.shard_mode = shard_mode;
    sr.missing_idx = -1;

    if (!shard_mode) {
        sr.f_single = fopen(in_src, "rb");
        if (!sr.f_single) die("Cannot open .mrc.bin");
    } else {
        const char *kbase = base_filename(key_path);
        const char *suf = strstr(kbase, ".vault_key.mrckey");
        if (!suf) die("Key filename must end in .vault_key.mrckey");
        char prefix[512];
        size_t plen = (size_t)(suf - kbase);
        memcpy(prefix, kbase, plen); prefix[plen] = '\0';

        int miss_cnt = 0;
        char pbuf[1024];
        for (int i = 0; i < K_CHANNELS; i++) {
            snprintf(pbuf, sizeof(pbuf), "%s/%s.shard%dof5.bin", in_src, prefix, i + 1);
            sr.f_shards[i] = fopen(pbuf, "rb");
            if (!sr.f_shards[i]) { sr.missing_idx = i; miss_cnt++; }
        }
        if (miss_cnt == 1 && parity_enabled) {
            snprintf(pbuf, sizeof(pbuf), "%s/%s.parity6.bin", in_src, prefix);
            sr.f_parity = fopen(pbuf, "rb");
            if (!sr.f_parity) die("Missing shard and parity6.bin not found");
            printf("HEAL     | Shard %d/5 missing -> streaming byte-for-byte recovery via parity6.bin\n",
                   sr.missing_idx + 1);
        } else if (miss_cnt > 0) {
            die("Too many missing shards to recover");
        }
    }

    uint8_t eff_seed[96], priv_salt[32] = {0};
    memcpy(eff_seed, session_seed, 64);
    size_t eff_len = 64;
    FILE *fsec = NULL;
    if (tier == 3) {
        if (!sec_path) die("Tier 3 decryption requires --secret <file.mrcsecret>");
        fsec = fopen(sec_path, "rb");
        if (!fsec) die("Cannot open .mrcsecret");
        uint8_t shdr[40];
        if (fread(shdr, 1, 40, fsec) != 40 || memcmp(shdr, "MSV3", 4) != 0) die("Invalid .mrcsecret");
        if (memcmp(shdr + 4, archive_id, 4) != 0) die(".mrcsecret archive ID mismatch");
        memcpy(priv_salt, shdr + 8, 32);
        memcpy(eff_seed + 64, priv_salt, 32);
        eff_len = 96;
    }

    /* Rebuild moduli & precompute CRT basis */
    BIGNUM *moduli[K_CHANNELS], *basis[K_CHANNELS];
    if (is_v4) derive_coprime_moduli_v4(s_moduli, (tier == 3) ? priv_salt : NULL, tier, moduli);
    else       derive_coprime_moduli(eff_seed, eff_len, tier, moduli);
    BN_CTX *ctx = BN_CTX_new();
    BIGNUM *P = BN_new(); BN_one(P);
    for (int i = 0; i < K_CHANNELS; i++) BN_mul(P, P, moduli[i], ctx);
    BIGNUM *Mi = BN_new(), *yi = BN_new();
    for (int i = 0; i < K_CHANNELS; i++) {
        BN_div(Mi, NULL, P, moduli[i], ctx);
        BN_mod_inverse(yi, Mi, moduli[i], ctx);
        basis[i] = BN_new();
        BN_mod_mul(basis[i], Mi, yi, P, ctx);
    }
    BN_free(Mi); BN_free(yi); BN_CTX_free(ctx);

    /* Derive AONT key */
    ctr_stream_t aont_st;
    if (is_v4) ctr_stream_init(&aont_st, aes_master, 32, "aont-bind-v4");
    else       ctr_stream_init(&aont_st, session_seed, 64, "aont-bind-v3");
    uint8_t aont_mask[32], expected_hash[32], k_file[32];
    ctr_stream_next(&aont_st, aont_mask, 32); ctr_stream_free(&aont_st);
    for (int i = 0; i < 32; i++) {
        expected_hash[i] = aont_header[i] ^ aont_mask[i];
        k_file[i] = aes_master[i] ^ expected_hash[i];
    }

    EVP_CIPHER_CTX *gcm = EVP_CIPHER_CTX_new();
    if (!gcm ||
        EVP_DecryptInit_ex(gcm, EVP_aes_256_gcm(), NULL, NULL, NULL) != 1 ||
        EVP_CIPHER_CTX_ctrl(gcm, EVP_CTRL_GCM_SET_IVLEN, 12, NULL) != 1 ||
        EVP_DecryptInit_ex(gcm, NULL, NULL, k_file, nonce) != 1) die("GCM decrypt init failed");

    EVP_MD_CTX *md = EVP_MD_CTX_new();
    EVP_DigestInit_ex(md, EVP_sha256(), NULL);

    ctr_stream_t st_orders, st_lens, st_l1;
    if (is_v4) {
        uint8_t ord_seed[64], len_seed[64];
        memcpy(ord_seed, s_orders, 32); memcpy(len_seed, s_lens, 32);
        size_t ol_len = 32;
        if (tier == 3) {
            memcpy(ord_seed + 32, priv_salt, 32);
            memcpy(len_seed + 32, priv_salt, 32);
            ol_len = 64;
        }
        ctr_stream_init(&st_orders, ord_seed, ol_len, "orders-v4");
        ctr_stream_init(&st_lens,   len_seed, ol_len, "lens-v4");
        ctr_stream_init(&st_l1,     s_l1,     32,     "l1-vernam-v4");
    } else {
        ctr_stream_init(&st_orders, eff_seed, eff_len, "orders-v3");
        ctr_stream_init(&st_lens,   eff_seed, eff_len, "lens-v3");
        ctr_stream_init(&st_l1,     session_seed, 64,  "l1-vernam-v3");
    }

    make_dir(out_dir);
    FILE *fout = NULL;
    char out_path[1024] = {0};
    uint64_t env_ct_total = orig_ct_len - 16;
    uint64_t ct_fed = 0, chunks_done = 0, stream_done = 0;
    uint8_t gcm_tag[16]; int tag_pos = 0;
    int header_parsed = 0;

    if (threads < 1) threads = 1;

    while (chunks_done < total_chunks) {
        size_t w_chunks = (total_chunks - chunks_done) < WINDOW_CHUNKS
                          ? (size_t)(total_chunks - chunks_done) : WINDOW_CHUNKS;

        uint8_t *w_mlens  = (uint8_t *)malloc(w_chunks * PIECE_COUNT);
        uint8_t *w_orders = (uint8_t *)malloc(w_chunks * PIECE_COUNT * 2);
        uint8_t *w_lmasks = (uint8_t *)malloc(w_chunks * PIECE_COUNT);
        if (fread(w_mlens, 1, w_chunks * PIECE_COUNT, fkey) != w_chunks * PIECE_COUNT) {
            die("Unexpected EOF in .mrckey");
        }
        ctr_stream_next(&st_orders, w_orders, w_chunks * PIECE_COUNT * 2);
        ctr_stream_next(&st_lens,   w_lmasks, w_chunks * PIECE_COUNT);

        size_t *coff = (size_t *)malloc(w_chunks * sizeof(size_t));
        size_t w_slen = 0;
        for (size_t c = 0; c < w_chunks; c++) {
            coff[c] = w_slen;
            size_t base_l = c * PIECE_COUNT;
            for (int idx = 0; idx < PIECE_COUNT; idx++) {
                w_slen += (size_t)(w_mlens[base_l + (size_t)idx] ^ w_lmasks[base_l + (size_t)idx]);
            }
        }

        uint8_t *w_stream = (uint8_t *)malloc(w_slen);
        if (sr_read(&sr, w_stream, w_slen) != w_slen) die("Unexpected EOF in encrypted archive");

        if (tier == 3) {
            uint8_t *kp = (uint8_t *)malloc(w_slen);
            if (fread(kp, 1, w_slen, fsec) != w_slen) die("Unexpected EOF in .mrcsecret");
            for (size_t j = 0; j < w_slen; j++) w_stream[j] = (uint8_t)(w_stream[j] - kp[j]);
            free(kp);
        }

        uint8_t *l1 = (uint8_t *)malloc(w_slen);
        ctr_stream_next(&st_l1, l1, w_slen);
        for (size_t j = 0; j < w_slen; j++) w_stream[j] = (uint8_t)(w_stream[j] - l1[j]);
        free(l1);

        uint8_t **rbufs = (uint8_t **)calloc(w_chunks, sizeof(uint8_t *));
        size_t   *rlens = (size_t *)calloc(w_chunks, sizeof(size_t));
        int nt = (size_t)threads > w_chunks ? (int)w_chunks : threads;
        pthread_t *tids = (pthread_t *)malloc((size_t)nt * sizeof(pthread_t));
        dec_worker_t *ws = (dec_worker_t *)calloc((size_t)nt, sizeof(dec_worker_t));
        size_t per = (w_chunks + (size_t)nt - 1) / (size_t)nt;
        for (int t = 0; t < nt; t++) {
            size_t s = (size_t)t * per, e = s + per;
            if (e > w_chunks) e = w_chunks;
            ws[t] = (dec_worker_t){ s, e, w_stream, coff, w_mlens, w_orders, w_lmasks, P, basis, rbufs, rlens, 0 };
            pthread_create(&tids[t], NULL, dec_worker_fn, &ws[t]);
        }
        int err = 0;
        for (int t = 0; t < nt; t++) { pthread_join(tids[t], NULL); if (ws[t].error_flag) err = 1; }
        free(tids); free(ws); free(coff); free(w_mlens); free(w_orders); free(w_lmasks); free(w_stream);
        if (err) { if (fout) { fclose(fout); remove(out_path); } die("Sentinel 0x01 check failed"); }

        size_t w_ct_len = 0;
        for (size_t c = 0; c < w_chunks; c++) w_ct_len += rlens[c];
        uint8_t *w_ct = (uint8_t *)malloc(w_ct_len);
        size_t pos = 0;
        for (size_t c = 0; c < w_chunks; c++) { memcpy(w_ct + pos, rbufs[c], rlens[c]); pos += rlens[c]; free(rbufs[c]); }
        free(rbufs); free(rlens);

        /* Feed ciphertext bytes into GCM; siphon final 16 bytes as GCM tag */
        size_t ct_to_dec = 0;
        if (ct_fed < env_ct_total) {
            uint64_t rem_ct = env_ct_total - ct_fed;
            ct_to_dec = (w_ct_len <= rem_ct) ? w_ct_len : (size_t)rem_ct;
            uint8_t *w_plain = (uint8_t *)malloc(ct_to_dec + 16);
            int outl = 0;
            if (EVP_DecryptUpdate(gcm, w_plain, &outl, w_ct, (int)ct_to_dec) != 1) die("GCM decrypt update failed");
            EVP_DigestUpdate(md, w_plain, (size_t)outl);

            size_t write_off = 0;
            if (!header_parsed) {
                uint32_t flen = get_be32(w_plain);
                if (4 + flen > (size_t)outl) die("Corrupted inner filename header");
                char orig_name[512];
                memcpy(orig_name, w_plain + 4, flen); orig_name[flen] = '\0';
                snprintf(out_path, sizeof(out_path), "%s/%s", out_dir, orig_name);
                fout = fopen(out_path, "wb");
                if (!fout) die("Cannot create recovered output file");
                write_off = 4 + flen;
                header_parsed = 1;
            }
            if ((size_t)outl > write_off) {
                fwrite(w_plain + write_off, 1, (size_t)outl - write_off, fout);
            }
            free(w_plain);
            ct_fed += ct_to_dec;
        }
        for (size_t k = ct_to_dec; k < w_ct_len && tag_pos < 16; k++) gcm_tag[tag_pos++] = w_ct[k];
        free(w_ct);

        chunks_done += w_chunks;
        stream_done += w_slen;
        print_progress("DECRYPT", stream_done, stream_len, t0);
    }

    int finl = 0; uint8_t dummy[16];
    if (EVP_CIPHER_CTX_ctrl(gcm, EVP_CTRL_GCM_SET_TAG, 16, gcm_tag) != 1 ||
        EVP_DecryptFinal_ex(gcm, dummy, &finl) != 1) {
        if (fout) { fclose(fout); remove(out_path); }
        die("AES-256-GCM authentication tag failed — tampered file or wrong key");
    }

    uint8_t actual_hash[32]; unsigned int hlen = 0;
    EVP_DigestFinal_ex(md, actual_hash, &hlen);
    if (memcmp(actual_hash, expected_hash, 32) != 0) {
        if (fout) { fclose(fout); remove(out_path); }
        die("Whole-file AONT SHA-256 mismatch");
    }

    if (fout) fclose(fout);
    if (!shard_mode) fclose(sr.f_single);
    else {
        for (int i = 0; i < K_CHANNELS; i++) if (sr.f_shards[i]) fclose(sr.f_shards[i]);
        if (sr.f_parity) fclose(sr.f_parity);
    }
    if (fsec) fclose(fsec);
    fclose(fkey);
    EVP_CIPHER_CTX_free(gcm); EVP_MD_CTX_free(md);
    ctr_stream_free(&st_orders); ctr_stream_free(&st_lens); ctr_stream_free(&st_l1);
    for (int i = 0; i < K_CHANNELS; i++) { BN_free(moduli[i]); BN_free(basis[i]); }
    BN_free(P);

    double elapsed = now_ms() - t0;
    printf("\nVERIFIED | Recovered: %s | %.1f ms\n", out_path, elapsed);

    const char *fsuf = ".mrcfolder.tar";
    size_t oplen = strlen(out_path), slen = strlen(fsuf);
    if (oplen > slen && strcmp(out_path + oplen - slen, fsuf) == 0) {
        char q_tar[2048], q_out[2048], cmd[4608];
        shell_quote(out_path, q_tar, sizeof(q_tar));
        shell_quote(out_dir, q_out, sizeof(q_out));
        #ifdef _WIN32
        snprintf(cmd, sizeof(cmd), "C:\\Windows\\System32\\tar.exe -xf %s -C %s", q_tar, q_out);
#else
        snprintf(cmd, sizeof(cmd), "tar -xf %s -C %s", q_tar, q_out);
#endif
        printf("UNPACK   | Restoring folder structure into %s ...\n", out_dir);
        if (system(cmd) == 0) {
            remove(out_path);
            printf("UNPACKED | Folder restored cleanly into: %s\n", out_dir);
        } else {
            fprintf(stderr, "WARN: tar unpack failed; recovered archive kept at %s\n", out_path);
        }
    }
}

static void usage(void) {
    fprintf(stderr,
        "MRC-AES v4.1 Streaming Local Backup Vault (mrcvault) [Auto-Folder + 9x 256-bit Keys]\n\n"
        "Usage:\n"
        "  ./mrcvault encrypt <input_file_or_folder> --out <dir> [--tier 1|2|3] [--mode single|shards] [--parity] [--passphrase <pw>] [--threads N]\n"
        "  ./mrcvault decrypt --key <file.vault_key.mrckey> --in <file_or_shard_dir> [--secret <file.mrcsecret>] [--passphrase <pw>] --out <dir> [--threads N]\n");
    exit(2);
}

int main(int argc, char **argv) {
    if (argc < 2) usage();
    int threads = get_cpu_count();

    if (strcmp(argv[1], "encrypt") == 0) {
        if (argc < 3) usage();
        const char *in_file = argv[2], *out_dir = "./vault_out", *passphrase = NULL;
        int tier = 3, shard_mode = 0, use_parity = 0;
        for (int i = 3; i < argc; i++) {
            if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_dir = argv[++i];
            else if (strcmp(argv[i], "--tier") == 0 && i + 1 < argc) tier = atoi(argv[++i]);
            else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) shard_mode = (strcmp(argv[++i], "shards") == 0);
            else if (strcmp(argv[i], "--parity") == 0) use_parity = 1;
            else if (strcmp(argv[i], "--passphrase") == 0 && i + 1 < argc) passphrase = argv[++i];
            else if (strcmp(argv[i], "--passphrase-env") == 0 && i + 1 < argc) passphrase = getenv(argv[++i]);
            else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) threads = atoi(argv[++i]);
        }
        if (is_directory(in_file)) {
            char clean_in[1024];
            strncpy(clean_in, in_file, sizeof(clean_in) - 1);
            clean_in[sizeof(clean_in) - 1] = '\0';
            size_t clen = strlen(clean_in);
            while (clen > 1 && (clean_in[clen - 1] == '/' || clean_in[clen - 1] == '\\')) {
                clean_in[--clen] = '\0';
            }
            const char *folder_name = base_filename(clean_in);
            char parent_dir[1024];
            if (folder_name > clean_in) {
                size_t plen = (size_t)(folder_name - clean_in);
                if (plen > 1) plen--; /* strip trailing slash */
                memcpy(parent_dir, clean_in, plen);
                parent_dir[plen] = '\0';
            } else {
                strcpy(parent_dir, ".");
            }
            make_dir(out_dir);
            char tmp_tar[1280], q_tar[2600], q_par[2200], q_fld[1024], cmd[6000];
            snprintf(tmp_tar, sizeof(tmp_tar), "%s/%s.mrcfolder.tar", out_dir, folder_name);
            shell_quote(tmp_tar, q_tar, sizeof(q_tar));
            shell_quote(parent_dir, q_par, sizeof(q_par));
            shell_quote(folder_name, q_fld, sizeof(q_fld));
            #ifdef _WIN32
            snprintf(cmd, sizeof(cmd), "C:\\Windows\\System32\\tar.exe -C %s -cf %s %s", q_par, q_tar, q_fld);
#else
            snprintf(cmd, sizeof(cmd), "tar -C %s -cf %s %s", q_par, q_tar, q_fld);
#endif
            printf("PACKING  | Archiving folder '%s' ...\n", folder_name);
            fflush(stdout);
            if (system(cmd) != 0) die("Failed to archive folder with tar");
            cmd_encrypt(tmp_tar, out_dir, tier, shard_mode, use_parity, threads, passphrase);
            remove(tmp_tar);
        } else {
            cmd_encrypt(in_file, out_dir, tier, shard_mode, use_parity, threads, passphrase);
        }
    } else if (strcmp(argv[1], "decrypt") == 0) {
        const char *key_path = NULL, *in_src = NULL, *sec_path = NULL, *out_dir = "./recovered", *passphrase = NULL;
        for (int i = 2; i < argc; i++) {
            if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) key_path = argv[++i];
            else if (strcmp(argv[i], "--in") == 0 && i + 1 < argc) in_src = argv[++i];
            else if (strcmp(argv[i], "--secret") == 0 && i + 1 < argc) sec_path = argv[++i];
            else if (strcmp(argv[i], "--passphrase") == 0 && i + 1 < argc) passphrase = argv[++i];
            else if (strcmp(argv[i], "--passphrase-env") == 0 && i + 1 < argc) passphrase = getenv(argv[++i]);
            else if (strcmp(argv[i], "--out") == 0 && i + 1 < argc) out_dir = argv[++i];
            else if (strcmp(argv[i], "--threads") == 0 && i + 1 < argc) threads = atoi(argv[++i]);
        }
        if (!key_path || !in_src) usage();
        cmd_decrypt(key_path, in_src, sec_path, out_dir, threads, passphrase);
    } else {
        usage();
    }
    return 0;
}
