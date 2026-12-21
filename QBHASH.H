/*
 * QBHASH.H  -  the hash code shared by QBOOK.C and QBSEAL.C
 *
 * Copyright (C) 2026 qbook67
 * SPDX-License-Identifier: GPL-3.0-or-later
 *
 * QBOOK is free software: you may redistribute it and modify it under the
 * terms of the GNU General Public License as published by the Free Software
 * Foundation, either version 3 of that licence or (at your option) any later
 * version.  It is distributed in the hope that it will be useful, but WITH NO
 * WARRANTY WHATSOEVER; see the GNU General Public License for details.  You
 * should have received a copy of it with this program (LICENSE, or
 * COPYING.TXT in the DOS release); if not, see <https://www.gnu.org/licenses/>.
 *
 * Additional terms apply under section 7 of that licence: the origin of this
 * software must not be misrepresented, a modified version must be marked as
 * different from the original and must not be called QBOOK, and the author
 * attribution and security notices in README.TXT must be preserved.  The full
 * text is in LICENSE-ADDITIONAL.txt (LICENSE.TXT in the DOS release).
 *
 *
 * Keccak-f[1600] (SHA3-256, SHAKE256), SHA-384 and HMAC-SHA-384, and the
 * code that reads and checks a QBOOK.EXE seal.  Both programs compile
 * this same file, so the program that makes a seal and the program that
 * checks it cannot disagree about how it is computed.
 *
 * It is included into each program (everything is static); it is not a
 * separate library.  Include it after <stdio.h>, <string.h>, <limits.h>.
 * Define QBH_NO_HMAC first to leave the HMAC functions out.
 */

#ifndef QBHASH_H
#define QBHASH_H

typedef unsigned char u8;
typedef unsigned int u16;            /* only ever relied on for 16 bits */
#if ULONG_MAX > 0xFFFFFFFFUL
typedef unsigned int u32;            /* 64-bit hosts */
#else
typedef unsigned long u32;           /* Turbo C: long is 32 bits */
#endif

/* ------------------------------------------------------------------ */
/* Keccak-f[1600] on 32-bit halves                                     */
/* ------------------------------------------------------------------ */

static u32 KL[25], KH[25];

static const u32 RCL[24] = {
    0x00000001UL, 0x00008082UL, 0x0000808AUL, 0x80008000UL,
    0x0000808BUL, 0x80000001UL, 0x80008081UL, 0x00008009UL,
    0x0000008AUL, 0x00000088UL, 0x80008009UL, 0x8000000AUL,
    0x8000808BUL, 0x0000008BUL, 0x00008089UL, 0x00008003UL,
    0x00008002UL, 0x00000080UL, 0x0000800AUL, 0x8000000AUL,
    0x80008081UL, 0x00008080UL, 0x80000001UL, 0x80008008UL };
static const u32 RCH[24] = {
    0x00000000UL, 0x00000000UL, 0x80000000UL, 0x80000000UL,
    0x00000000UL, 0x00000000UL, 0x80000000UL, 0x80000000UL,
    0x00000000UL, 0x00000000UL, 0x00000000UL, 0x00000000UL,
    0x00000000UL, 0x80000000UL, 0x80000000UL, 0x80000000UL,
    0x80000000UL, 0x80000000UL, 0x00000000UL, 0x80000000UL,
    0x80000000UL, 0x80000000UL, 0x00000000UL, 0x80000000UL };
static const u8 ROTC[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44 };
static const u8 PILN[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1 };
static const u8 M5P1[5] = { 1, 2, 3, 4, 0 };   /* (i+1)%5 */
static const u8 M5P2[5] = { 2, 3, 4, 0, 1 };   /* (i+2)%5 */
static const u8 M5P4[5] = { 4, 0, 1, 2, 3 };   /* (i+4)%5 */

static void rotl64(u32 l, u32 h, int n, u32 *ol, u32 *oh)
{
    u32 t;
    if (n >= 32) { t = l; l = h; h = t; n -= 32; }
    if (n == 0) { *ol = l; *oh = h; return; }
    *ol = (l << n) | (h >> (32 - n));
    *oh = (h << n) | (l >> (32 - n));
}

static void keccakf(u8 *st)
{
    u32 bcl[5], bch[5], tl, th, ul, uh;
    int i, j, r;
    u8 *p;

    for (i = 0; i < 25; i++) {
        p = st + 8 * i;
        KL[i] = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
        KH[i] = (u32)p[4] | ((u32)p[5] << 8) | ((u32)p[6] << 16) | ((u32)p[7] << 24);
    }

    for (r = 0; r < 24; r++) {
        /* theta */
        for (i = 0; i < 5; i++) {
            bcl[i] = KL[i] ^ KL[i + 5] ^ KL[i + 10] ^ KL[i + 15] ^ KL[i + 20];
            bch[i] = KH[i] ^ KH[i + 5] ^ KH[i + 10] ^ KH[i + 15] ^ KH[i + 20];
        }
        for (i = 0; i < 5; i++) {
            ul = bcl[M5P1[i]]; uh = bch[M5P1[i]];
            tl = bcl[M5P4[i]] ^ ((ul << 1) | (uh >> 31));
            th = bch[M5P4[i]] ^ ((uh << 1) | (ul >> 31));
            for (j = 0; j < 25; j += 5) { KL[j + i] ^= tl; KH[j + i] ^= th; }
        }
        /* rho + pi */
        tl = KL[1]; th = KH[1];
        for (i = 0; i < 24; i++) {
            j = PILN[i];
            ul = KL[j]; uh = KH[j];
            rotl64(tl, th, ROTC[i], &KL[j], &KH[j]);
            tl = ul; th = uh;
        }
        /* chi */
        for (j = 0; j < 25; j += 5) {
            for (i = 0; i < 5; i++) { bcl[i] = KL[j + i]; bch[i] = KH[j + i]; }
            for (i = 0; i < 5; i++) {
                KL[j + i] ^= (~bcl[M5P1[i]]) & bcl[M5P2[i]];
                KH[j + i] ^= (~bch[M5P1[i]]) & bch[M5P2[i]];
            }
        }
        /* iota */
        KL[0] ^= RCL[r]; KH[0] ^= RCH[r];
    }

    for (i = 0; i < 25; i++) {
        p = st + 8 * i;
        p[0] = (u8)KL[i]; p[1] = (u8)(KL[i] >> 8);
        p[2] = (u8)(KL[i] >> 16); p[3] = (u8)(KL[i] >> 24);
        p[4] = (u8)KH[i]; p[5] = (u8)(KH[i] >> 8);
        p[6] = (u8)(KH[i] >> 16); p[7] = (u8)(KH[i] >> 24);
    }
    /* KL/KH are a full copy of the sponge state, and Keccak-f can be run
       backwards, so leaving them in RAM would leave the codebook pool or
       a message key behind after the program exits.  Scrub them. */
    memset(KL, 0, sizeof KL); memset(KH, 0, sizeof KH);
    memset(bcl, 0, sizeof bcl); memset(bch, 0, sizeof bch);
    tl = th = ul = uh = 0;
}

/* ------------------------------------------------------------------ */
/* Sponge: SHA3-256 (pad 0x06) and SHAKE256 (pad 0x1F), rate 136        */
/* ------------------------------------------------------------------ */

typedef struct { u8 st[200]; u16 pos; } SPONGE;
#define RATE 136
#define PAD_SHA3  0x06
#define PAD_SHAKE 0x1F

static void sp_init(SPONGE *s) { memset(s->st, 0, 200); s->pos = 0; }

static void sp_absorb(SPONGE *s, const u8 *d, u16 n)
{
    while (n--) {
        s->st[s->pos++] ^= *d++;
        if (s->pos == RATE) { keccakf(s->st); s->pos = 0; }
    }
}

static void sp_final(SPONGE *s, u8 pad)
{
    s->st[s->pos] ^= pad;
    s->st[RATE - 1] ^= 0x80;
    keccakf(s->st);
    s->pos = 0;
}

static void sp_squeeze(SPONGE *s, u8 *out, u16 n)
{
    while (n--) {
        if (s->pos == RATE) { keccakf(s->st); s->pos = 0; }
        *out++ = s->st[s->pos++];
    }
}

static void sha3_256(const u8 *d, u16 n, u8 *out)
{
    SPONGE s;
    sp_init(&s); sp_absorb(&s, d, n); sp_final(&s, PAD_SHA3);
    sp_squeeze(&s, out, 32);
}

static void wipe(void *p, u16 n) { memset(p, 0, n); }

/* ------------------------------------------------------------------ */
/* SHA-384 (FIPS 180-4) on 32-bit halves, and HMAC-SHA-384 (FIPS 198-1) */
/*                                                                      */
/* A second, unrelated hash family.  Everything else in QBOOK is Keccak; */
/* SHA-2 is a Merkle-Damgard design with a different core, so a message */
/* forgery has to break both.  Each 64-bit word is a (high, low) pair.  */
/* ------------------------------------------------------------------ */

static const u32 K512[160] = {
    0x428A2F98UL, 0xD728AE22UL, 0x71374491UL, 0x23EF65CDUL,
    0xB5C0FBCFUL, 0xEC4D3B2FUL, 0xE9B5DBA5UL, 0x8189DBBCUL,
    0x3956C25BUL, 0xF348B538UL, 0x59F111F1UL, 0xB605D019UL,
    0x923F82A4UL, 0xAF194F9BUL, 0xAB1C5ED5UL, 0xDA6D8118UL,
    0xD807AA98UL, 0xA3030242UL, 0x12835B01UL, 0x45706FBEUL,
    0x243185BEUL, 0x4EE4B28CUL, 0x550C7DC3UL, 0xD5FFB4E2UL,
    0x72BE5D74UL, 0xF27B896FUL, 0x80DEB1FEUL, 0x3B1696B1UL,
    0x9BDC06A7UL, 0x25C71235UL, 0xC19BF174UL, 0xCF692694UL,
    0xE49B69C1UL, 0x9EF14AD2UL, 0xEFBE4786UL, 0x384F25E3UL,
    0x0FC19DC6UL, 0x8B8CD5B5UL, 0x240CA1CCUL, 0x77AC9C65UL,
    0x2DE92C6FUL, 0x592B0275UL, 0x4A7484AAUL, 0x6EA6E483UL,
    0x5CB0A9DCUL, 0xBD41FBD4UL, 0x76F988DAUL, 0x831153B5UL,
    0x983E5152UL, 0xEE66DFABUL, 0xA831C66DUL, 0x2DB43210UL,
    0xB00327C8UL, 0x98FB213FUL, 0xBF597FC7UL, 0xBEEF0EE4UL,
    0xC6E00BF3UL, 0x3DA88FC2UL, 0xD5A79147UL, 0x930AA725UL,
    0x06CA6351UL, 0xE003826FUL, 0x14292967UL, 0x0A0E6E70UL,
    0x27B70A85UL, 0x46D22FFCUL, 0x2E1B2138UL, 0x5C26C926UL,
    0x4D2C6DFCUL, 0x5AC42AEDUL, 0x53380D13UL, 0x9D95B3DFUL,
    0x650A7354UL, 0x8BAF63DEUL, 0x766A0ABBUL, 0x3C77B2A8UL,
    0x81C2C92EUL, 0x47EDAEE6UL, 0x92722C85UL, 0x1482353BUL,
    0xA2BFE8A1UL, 0x4CF10364UL, 0xA81A664BUL, 0xBC423001UL,
    0xC24B8B70UL, 0xD0F89791UL, 0xC76C51A3UL, 0x0654BE30UL,
    0xD192E819UL, 0xD6EF5218UL, 0xD6990624UL, 0x5565A910UL,
    0xF40E3585UL, 0x5771202AUL, 0x106AA070UL, 0x32BBD1B8UL,
    0x19A4C116UL, 0xB8D2D0C8UL, 0x1E376C08UL, 0x5141AB53UL,
    0x2748774CUL, 0xDF8EEB99UL, 0x34B0BCB5UL, 0xE19B48A8UL,
    0x391C0CB3UL, 0xC5C95A63UL, 0x4ED8AA4AUL, 0xE3418ACBUL,
    0x5B9CCA4FUL, 0x7763E373UL, 0x682E6FF3UL, 0xD6B2B8A3UL,
    0x748F82EEUL, 0x5DEFB2FCUL, 0x78A5636FUL, 0x43172F60UL,
    0x84C87814UL, 0xA1F0AB72UL, 0x8CC70208UL, 0x1A6439ECUL,
    0x90BEFFFAUL, 0x23631E28UL, 0xA4506CEBUL, 0xDE82BDE9UL,
    0xBEF9A3F7UL, 0xB2C67915UL, 0xC67178F2UL, 0xE372532BUL,
    0xCA273ECEUL, 0xEA26619CUL, 0xD186B8C7UL, 0x21C0C207UL,
    0xEADA7DD6UL, 0xCDE0EB1EUL, 0xF57D4F7FUL, 0xEE6ED178UL,
    0x06F067AAUL, 0x72176FBAUL, 0x0A637DC5UL, 0xA2C898A6UL,
    0x113F9804UL, 0xBEF90DAEUL, 0x1B710B35UL, 0x131C471BUL,
    0x28DB77F5UL, 0x23047D84UL, 0x32CAAB7BUL, 0x40C72493UL,
    0x3C9EBE0AUL, 0x15C9BEBCUL, 0x431D67C4UL, 0x9C100D4CUL,
    0x4CC5D4BEUL, 0xCB3E42B6UL, 0x597F299CUL, 0xFC657E2AUL,
    0x5FCB6FABUL, 0x3AD6FAECUL, 0x6C44198CUL, 0x4A475817UL,
};
static const u32 IV384[16] = {
    0xCBBB9D5DUL, 0xC1059ED8UL, 0x629A292AUL, 0x367CD507UL,
    0x9159015AUL, 0x3070DD17UL, 0x152FECD8UL, 0xF70E5939UL,
    0x67332667UL, 0xFFC00B31UL, 0x8EB44A87UL, 0x68581511UL,
    0xDB0C2E0DUL, 0x64F98FA7UL, 0x47B5481DUL, 0xBEFA4FA4UL
};

typedef struct { u32 H[16]; u8 buf[128]; u16 pos; u32 nlo, nhi; } SHA384;
typedef struct { SHA384 in, out; } HMAC384;

#define U64ADD(rh, rl, ah, al) do { u32 t_ = (u32)((rl) + (al)); \
    (rh) = (u32)((rh) + (ah) + (t_ < (u32)(al) ? 1 : 0)); (rl) = t_; } while (0)

static u32 get_be32(const u8 *p)
{
    return ((u32)p[0] << 24) | ((u32)p[1] << 16) | ((u32)p[2] << 8) | (u32)p[3];
}
static void put_be32(u8 *p, u32 v)
{
    p[0] = (u8)(v >> 24); p[1] = (u8)(v >> 16); p[2] = (u8)(v >> 8); p[3] = (u8)v;
}

static void rotr64(u32 h, u32 l, int n, u32 *oh, u32 *ol)
{
    u32 t;
    if (n >= 32) { t = h; h = l; l = t; n -= 32; }
    if (n == 0) { *oh = h; *ol = l; return; }
    *oh = (u32)((h >> n) | (l << (32 - n)));
    *ol = (u32)((l >> n) | (h << (32 - n)));
}

/* Big sigma: three rotations.  Small sigma: two rotations and a shift. */
static void sig3(u32 h, u32 l, int a, int b, int c, u32 *oh, u32 *ol)
{
    u32 h1, l1, h2, l2, h3, l3;
    rotr64(h, l, a, &h1, &l1);
    rotr64(h, l, b, &h2, &l2);
    rotr64(h, l, c, &h3, &l3);
    *oh = h1 ^ h2 ^ h3; *ol = l1 ^ l2 ^ l3;
}
static void sig2s(u32 h, u32 l, int a, int b, int s, u32 *oh, u32 *ol)
{
    u32 h1, l1, h2, l2;
    rotr64(h, l, a, &h1, &l1);
    rotr64(h, l, b, &h2, &l2);
    *oh = h1 ^ h2 ^ (u32)(h >> s);
    *ol = l1 ^ l2 ^ (u32)((l >> s) | (h << (32 - s)));
}

static u32 SW[160];                  /* message schedule, kept off the stack */

static void sha512_block(u32 *H, const u8 *p)
{
    static u32 v[16];
    u32 t1h, t1l, t2h, t2l, xh, xl;
    int i;

    for (i = 0; i < 16; i++) {
        SW[2 * i] = get_be32(p + 8 * i);
        SW[2 * i + 1] = get_be32(p + 8 * i + 4);
    }
    for (i = 16; i < 80; i++) {
        sig2s(SW[2 * (i - 2)], SW[2 * (i - 2) + 1], 19, 61, 6, &t1h, &t1l);
        U64ADD(t1h, t1l, SW[2 * (i - 7)], SW[2 * (i - 7) + 1]);
        sig2s(SW[2 * (i - 15)], SW[2 * (i - 15) + 1], 1, 8, 7, &xh, &xl);
        U64ADD(t1h, t1l, xh, xl);
        U64ADD(t1h, t1l, SW[2 * (i - 16)], SW[2 * (i - 16) + 1]);
        SW[2 * i] = t1h; SW[2 * i + 1] = t1l;
    }
    memcpy(v, H, sizeof v);          /* a b c d e f g h, as (high, low) pairs */
    for (i = 0; i < 80; i++) {
        t1h = v[14]; t1l = v[15];                                   /* h */
        sig3(v[8], v[9], 14, 18, 41, &xh, &xl);   U64ADD(t1h, t1l, xh, xl);
        xh = (v[8] & v[10]) ^ (~v[8] & v[12]);
        xl = (v[9] & v[11]) ^ (~v[9] & v[13]);    U64ADD(t1h, t1l, xh, xl);
        U64ADD(t1h, t1l, K512[2 * i], K512[2 * i + 1]);
        U64ADD(t1h, t1l, SW[2 * i], SW[2 * i + 1]);
        sig3(v[0], v[1], 28, 34, 39, &t2h, &t2l);
        xh = (v[0] & v[2]) ^ (v[0] & v[4]) ^ (v[2] & v[4]);
        xl = (v[1] & v[3]) ^ (v[1] & v[5]) ^ (v[3] & v[5]);
        U64ADD(t2h, t2l, xh, xl);
        memmove(v + 2, v, 14 * sizeof(u32));                  /* shift down */
        U64ADD(v[8], v[9], t1h, t1l);                 /* e = d + t1 */
        v[0] = t1h; v[1] = t1l; U64ADD(v[0], v[1], t2h, t2l);  /* a = t1 + t2 */
    }
    for (i = 0; i < 16; i += 2) U64ADD(H[i], H[i + 1], v[i], v[i + 1]);
    memset(v, 0, sizeof v); memset(SW, 0, sizeof SW);
    t1h = t1l = t2h = t2l = xh = xl = 0;
}

static void s384_init(SHA384 *c)
{
    memcpy(c->H, IV384, sizeof c->H);
    c->pos = 0; c->nlo = 0; c->nhi = 0;
}

static void s384_update(SHA384 *c, const u8 *d, u16 n)
{
    while (n--) {
        c->buf[c->pos++] = *d++;
        c->nlo = (u32)(c->nlo + 1);
        if (c->nlo == 0) c->nhi++;
        if (c->pos == 128) { sha512_block(c->H, c->buf); c->pos = 0; }
    }
}

static void s384_final(SHA384 *c, u8 *out)
{
    int i;
    u32 bhi = (u32)((c->nhi << 3) | (c->nlo >> 29)), blo = (u32)(c->nlo << 3);
    c->buf[c->pos++] = 0x80;
    if (c->pos > 112) {
        while (c->pos < 128) c->buf[c->pos++] = 0;
        sha512_block(c->H, c->buf);
        c->pos = 0;
    }
    while (c->pos < 120) c->buf[c->pos++] = 0;
    put_be32(c->buf + 120, bhi);
    put_be32(c->buf + 124, blo);
    sha512_block(c->H, c->buf);
    for (i = 0; i < 12; i++) put_be32(out + 4 * i, c->H[i]);
    memset(c, 0, sizeof *c);
}

static void sha384(const u8 *d, u16 n, u8 *out)
{
    SHA384 c;
    s384_init(&c); s384_update(&c, d, n); s384_final(&c, out);
}

#ifndef QBH_NO_HMAC
static void hm_init(HMAC384 *m, const u8 *key, u16 klen)
{
    static u8 k[128];
    u8 kh[48];
    int i;
    memset(k, 0, 128);
    if (klen > 128) { sha384(key, klen, kh); memcpy(k, kh, 48); }
    else memcpy(k, key, klen);
    for (i = 0; i < 128; i++) k[i] ^= 0x36;
    s384_init(&m->in); s384_update(&m->in, k, 128);
    for (i = 0; i < 128; i++) k[i] ^= 0x36 ^ 0x5C;
    s384_init(&m->out); s384_update(&m->out, k, 128);
    memset(k, 0, 128); memset(kh, 0, 48);
}

static void hm_update(HMAC384 *m, const u8 *d, u16 n) { s384_update(&m->in, d, n); }
static void hm_update_str(HMAC384 *m, const char *s) { hm_update(m, (const u8 *)s, (u16)strlen(s)); }

static void hm_final(HMAC384 *m, u8 *out)
{
    u8 ih[48];
    s384_final(&m->in, ih);
    s384_update(&m->out, ih, 48);
    s384_final(&m->out, out);
    memset(ih, 0, 48);
    memset(m, 0, sizeof *m);
}
#endif

static u16 get_u16(const u8 *p) { return (u16)(p[0] | ((u16)p[1] << 8)); }

/* ------------------------------------------------------------------ */
/* QBOOK.EXE seal                                                       */
/*                                                                      */
/* 88 bytes after the DOS program image (which DOS never loads):        */
/*   "QBSEAL01" | SHA3-256(image) | SHA-384(image)                       */
/* The image length comes from the EXE header: pages x 512, less the   */
/* unused part of the last page.                                        */
/* ------------------------------------------------------------------ */

#define SEAL_LEN 88
static const char SEALMAGIC[9] = "QBSEAL01";

typedef struct {
    u8 img3[32], img384[48], file3[32], file384[48], seal[SEAL_LEN];
    long size, image;
} EXEINFO;

/* Hash a file.  Returns 0 sealed and intact, 1 a DOS program with no
   seal, 2 a sealed program that no longer matches its seal (or has data
   where the seal should be), 3 unreadable, 4 not a DOS program (hashed
   whole).  With both = 0 only the SHA3-256 of the image is computed. */
static int exe_examine(const char *path, EXEINFO *x, int both)
{
    static SPONGE s3, f3;
    static SHA384 c384, f384;
    static u8 buf[512];
    FILE *f;
    long pos = 0, lim;
    u16 n, lastp, pg;
    int rc, mz;

    memset(x, 0, sizeof *x);
    f = fopen(path, "rb");
    if (!f) return 3;
    fseek(f, 0L, SEEK_END);
    x->size = ftell(f);
    fseek(f, 0L, SEEK_SET);
    n = (u16)fread(buf, 1, 28, f);
    mz = (n == 28 && buf[0] == 'M' && buf[1] == 'Z');
    lastp = get_u16(buf + 2); pg = get_u16(buf + 4);
    x->image = mz ? (long)pg * 512L - (lastp ? 512L - (long)lastp : 0L) : x->size;
    if (x->image > x->size || x->image < 28) x->image = x->size;
    fseek(f, 0L, SEEK_SET);
    sp_init(&s3);
    if (both) s384_init(&c384);
    while (pos < x->image) {                         /* the program image */
        n = (u16)(x->image - pos > 512 ? 512 : x->image - pos);
        if (fread(buf, 1, n, f) != n) { fclose(f); return 3; }
        sp_absorb(&s3, buf, n);
        if (both) s384_update(&c384, buf, n);
        pos += n;
    }
    if (both) { memcpy(&f3, &s3, sizeof f3); memcpy(&f384, &c384, sizeof f384); }
    sp_final(&s3, PAD_SHA3); sp_squeeze(&s3, x->img3, 32);
    if (both) s384_final(&c384, x->img384);
    while (pos < x->size) {                          /* the seal, or whatever */
        lim = x->size - pos;
        n = (u16)(lim > 512 ? 512 : lim);
        if (fread(buf, 1, n, f) != n) { fclose(f); return 3; }
        if (pos - x->image + n <= SEAL_LEN) memcpy(x->seal + (u16)(pos - x->image), buf, n);
        if (both) { sp_absorb(&f3, buf, n); s384_update(&f384, buf, n); }
        pos += n;
    }
    fclose(f);
    if (both) {
        sp_final(&f3, PAD_SHA3); sp_squeeze(&f3, x->file3, 32);
        s384_final(&f384, x->file384);
    }
    if (!mz) rc = 4;
    else if (x->size == x->image) rc = 1;
    else if (x->size != x->image + SEAL_LEN || memcmp(x->seal, SEALMAGIC, 8) != 0) rc = 2;
    else if (memcmp(x->img3, x->seal + 8, 32) != 0) rc = 2;
    else if (both && memcmp(x->img384, x->seal + 40, 48) != 0) rc = 2;
    else rc = 0;
    wipe(buf, sizeof buf);
    return rc;
}

static void print_groups(const u8 *d, int n, const char *indent)
{
    int i;
    for (i = 0; i < n; i++) {
        printf("%02X", d[i]);
        if (i % 4 == 3 && i < n - 1) {
            if (i % 24 == 23) printf("\n%s", indent);
            else printf(" ");
        }
    }
    printf("\n");
}

#endif
