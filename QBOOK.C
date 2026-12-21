/*
 * QBOOK.C  -  post-quantum codebook cipher for DOS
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
 * Version 1.8.3
 *
 * Targets Turbo C 2.0 / 2.01 / Turbo C++ 1.0+, medium memory model,
 * 8086/8088 upwards (so any 286 is fine).  Also builds with a modern C
 * compiler (gcc/clang) for interop testing; the DOS-specific entropy
 * code is replaced by stubs in that case.
 *
 *   Build:  tcc -ms -O -G -Z QBOOK.C        (add -1 for 186/286 code)
 *           QBSEAL QBOOK.EXE               (seal it; see QBSEAL.C)
 *   Needs QBHASH.H (SHA-3, SHA-384, HMAC, seal code) beside it.
 *
 * Design in one paragraph:
 *   A codebook is a file of numbered 256-bit page keys, generated locally
 *   from keystroke timing (8253/8254 PIT, 1.19 MHz) or dice rolls, and
 *   written as a matched pair: NAME.QBA for side A, NAME.QBB for side B.
 *   Side A sends on the first half of the pages, side B on the second
 *   half, so the two parties can never collide on a page.  Each message
 *   uses one page once.  The page key, a random nonce and the message
 *   header go through SHAKE256 to make an encryption key and a MAC key;
 *   SHAKE256 is the keystream.  Each message carries two tags, SHA3-256
 *   and HMAC-SHA-384 (keyed through SHA-2 only), and both must verify
 *   (encrypt-then-MAC).  After use the page is burned in that party's
 *   copy (key replaced by a one-way hash of itself), so a seized book
 *   cannot read old traffic.
 *   There is no public-key maths anywhere, so there is nothing for
 *   Shor's algorithm to attack; Grover at best halves the 256-bit key
 *   strength to 128 bits.
 *
 * The KDF, stream cipher, first MAC and RNG are Keccak-f[1600]; the
 * second MAC is SHA-384, an unrelated design.  Both are implemented in
 * QBHASH.H with 32-bit halves, so they run on a 16-bit CPU.
 */

#ifndef __TURBOC__
#define _XOPEN_SOURCE 700          /* realpath, fsync, isatty on hosts */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <time.h>
#include <signal.h>
#include <math.h>

#ifdef __TURBOC__
#include <dos.h>
#include <bios.h>
#include <io.h>
#include <fcntl.h>
#include <dir.h>
#include <conio.h>
#include <alloc.h>
unsigned _stklen = 8192;
#define SEP "\\"
#define FARALLOC(n) farmalloc((unsigned long)(n))
#define FARFREE(p) farfree((void far *)(p))
#define HUGEP huge              /* over 64 KB: far arithmetic wraps, huge does not */
#else
#define far
#define HUGEP
#define FARALLOC(n) malloc((size_t)(n))
#define FARFREE(p) free(p)
#include <unistd.h>
#include <fcntl.h>
#include <sys/statvfs.h>
#include <sys/file.h>
#define SEP "/"
#endif


#include "QBHASH.H"

static void sp_absorb_str(SPONGE *s, const char *str)
{
    sp_absorb(s, (const u8 *)str, (u16)strlen(str));
}

static void put_u16(u8 *p, u16 v) { p[0] = (u8)v; p[1] = (u8)(v >> 8); }

#define HDR_LEN   128
#define KEY_LEN   32
#define MSG_HDR   32
#define TAG_LEN   32               /* SHA3-256 tag */
#define HTAG_LEN  48               /* HMAC-SHA-384 tag */
#define MAXPAGES  30000U
#define DEFPAGES  1000U
#define CHUNK     512

/* ------------------------------------------------------------------ */
/* Platform: timer, ticks, keyboard                                    */
/* ------------------------------------------------------------------ */

#ifdef __TURBOC__
static u16 pit_read(void)
{
    u16 lo, hi;
    disable();
    outportb(0x43, 0x00);           /* latch counter 0 */
    lo = inportb(0x40);
    hi = inportb(0x40);
    enable();
    return (hi << 8) | lo;
}
static u32 bios_ticks(void) { return *(unsigned long far *)MK_FP(0x40, 0x6C); }
static int key_ready(void) { return bioskey(1) != 0; }
static u16 key_get(void) { return (u16)bioskey(0); }
#else
static u16 pit_read(void) { return (u16)(clock() & 0xFFFF); }
static u32 bios_ticks(void) { return (u32)((double)clock() * 18.2 / CLOCKS_PER_SEC); }
static int key_ready(void) { static int t; return (t ^= 1); }
static u16 key_get(void)
{
    int c = getchar();
    if (c == EOF) { fprintf(stderr, "\nInput ended during entropy collection.\n"); exit(3); }
    return (u16)c;
}
#endif

/* ------------------------------------------------------------------ */
/* Disk and console helpers                                            */
/* ------------------------------------------------------------------ */

static int streqi(const char *a, const char *b)
{
    while (*a && *b) {
        int x = *a++, y = *b++;
        if (x >= 'a' && x <= 'z') x -= 32;
        if (y >= 'a' && y <= 'z') y -= 32;
        if (x != y) return 0;
    }
    return *a == *b;
}

#ifdef __TURBOC__
/* Push a file's data out of the C buffer and the DOS buffers onto the
   disk.  INT 21h/68h commits the handle on DOS 3.3+.  Older DOS answers
   "unknown function" (AX=1); there the handle is duplicated (45h) and
   the duplicate closed (3Eh), which makes DOS write the file's buffers
   and directory entry.  INT 21h/0Dh then flushes every DOS buffer,
   which disk caches such as SMARTDRV also act on.  Returns nonzero if
   the C library or DOS reported any failure along the way. */
static int disk_commit(FILE *f)
{
    union REGS r;
    int err = 0;
    u16 dup;
    if (fflush(f) != 0 || ferror(f)) err = 1;
    r.h.ah = 0x68; r.x.bx = (u16)fileno(f); intdos(&r, &r);
    if (r.x.cflag) {
        /* "Invalid function" (AX=1) or no error code at all (AL=0, which is
           what an unknown function gives on some DOS versions and in some
           emulators) means 68h is missing, not that the commit failed. */
        if (r.x.ax == 1 || r.h.al == 0) {            /* DOS before 3.3 */
            r.h.ah = 0x45; r.x.bx = (u16)fileno(f); intdos(&r, &r);
            if (r.x.cflag) err = 1;
            else {
                dup = r.x.ax;
                r.h.ah = 0x3E; r.x.bx = dup; intdos(&r, &r);
                if (r.x.cflag) err = 1;
            }
        } else err = 1;
    }
    r.h.ah = 0x0D; intdos(&r, &r);                   /* reports nothing */
    return err;
}

/* Free bytes on the drive holding path, or -1 if unknown. */
static long free_bytes(const char *path)
{
    union REGS r;
    r.h.ah = 0x36;
    r.h.dl = (u8)((path[0] && path[1] == ':') ? ((path[0] | 0x20) - 'a' + 1) : 0);
    intdos(&r, &r);
    if (r.x.ax == 0xFFFF) return -1L;
    return (long)r.x.ax * (long)r.x.cx * (long)r.x.bx;
}

/* Bytes per cluster on the drive holding path (INT 21h/36h). */
static u32 cluster_size(const char *path)
{
    union REGS r;
    r.h.ah = 0x36;
    r.h.dl = (u8)((path[0] && path[1] == ':') ? ((path[0] | 0x20) - 'a' + 1) : 0);
    intdos(&r, &r);
    if (r.x.ax == 0xFFFF || r.x.ax == 0 || r.x.cx == 0) return 512;
    return (u32)r.x.ax * r.x.cx;
}

/* Fully qualified name via INT 21h/60h (DOS 3+), so that MSG.TXT,
   .\MSG.TXT and C:\WORK\MSG.TXT all compare equal. */
static void canon(const char *in, char *out)
{
    union REGS r;
    struct SREGS sr;
    segread(&sr);
    sr.es = sr.ds;
    r.h.ah = 0x60;
    r.x.si = (unsigned)in;
    r.x.di = (unsigned)out;
    intdosx(&r, &r, &sr);
    if (r.x.cflag) { strncpy(out, in, 127); out[127] = 0; }
}
static int tty_in(void) { return isatty(0); }
#else
static int disk_commit(FILE *f)
{
    int err = 0;
    if (fflush(f) != 0 || ferror(f)) err = 1;
    if (fsync(fileno(f)) != 0) err = 1;
    return err;
}
static long free_bytes(const char *path)
{
    struct statvfs v;
    char d[256], *e;
    strncpy(d, path, 255); d[255] = 0;
    e = strrchr(d, '/');
    if (e) { if (e == d) e[1] = 0; else *e = 0; } else strcpy(d, ".");
    if (statvfs(d, &v) != 0) return -1L;
    return (long)((unsigned long long)v.f_bavail * v.f_frsize > 0x7FFFFFFFULL
                  ? 0x7FFFFFFFL : (long)((unsigned long long)v.f_bavail * v.f_frsize));
}
static u32 cluster_size(const char *path) { (void)path; return 4096; }
static void canon(const char *in, char *out)
{
    char *r = realpath(in, NULL);
    strncpy(out, r ? r : in, 255); out[255] = 0;
    free(r);
}
static int tty_in(void) { return isatty(0); }
#endif

/* Break handling: Ctrl-C / Ctrl-Break set a flag instead of killing the
   program, so it always gets to clear the screen and scrub memory. */
static volatile int g_break = 0;
static void on_break(int sig) { (void)sig; g_break = 1; signal(SIGINT, on_break); }

/* stdio buffers that may hold key material or plaintext are ours, so
   they can be scrubbed after use instead of being freed dirty. */
static char IOB_BOOK[512], IOB_TEXT[512];
static int sclose(FILE *f, char *iob)
{
    int r = fclose(f);
    wipe(iob, 512);
    return r;
}

#ifdef __TURBOC__
/* Clear the BIOS type-ahead ring, which otherwise keeps the last 16
   keystrokes (dice rolls, the end of a typed message) in low memory. */
static void kbd_scrub(void)
{
    unsigned far *head = (unsigned far *)MK_FP(0x40, 0x1A);
    unsigned far *tail = (unsigned far *)MK_FP(0x40, 0x1C);
    unsigned start = *(unsigned far *)MK_FP(0x40, 0x80);
    unsigned end = *(unsigned far *)MK_FP(0x40, 0x82);
    u8 far *p;
    unsigned i;
    if (start < 0x1E || end <= start || end - start > 256) { start = 0x1E; end = 0x3E; }
    disable();
    if (*head == *tail)
        for (i = start; i < end; i++) { p = (u8 far *)MK_FP(0x40, i); *p = 0; }
    enable();
}
/* Throw away type-ahead so a stray key cannot answer a prompt. */
static void kbd_flush(void) { while (bioskey(1)) bioskey(0); }

static int is_device(FILE *f) { return (ioctl(fileno(f), 0) & 0x80) != 0; }

/* Create a file that must not already exist (INT 21h 5Bh, DOS 3.0+).
   NULL if it exists or cannot be made, so nothing is ever truncated. */
static FILE *fopen_new_mode(const char *path, int text)
{
    int h = creatnew(path, 0);
    FILE *f;
    if (h < 0) return NULL;
    setmode(h, text ? O_TEXT : O_BINARY);
    f = fdopen(h, text ? "w" : "wb");
    if (!f) { close(h); remove(path); }
    return f;
}
#define fopen_new(p) fopen_new_mode(p, 0)

/* Critical errors (write-protected disk, drive not ready) fail the DOS
   call instead of offering Abort, which would kill QBOOK mid-operation
   without clearing anything.  AL=3 is FAIL (DOS 3.1+). */
static int crit_handler(int errval, int ax, int bp, int si)
{
    (void)errval; (void)ax; (void)bp; (void)si;
    hardresume(3);
    return 3;
}
#else
#include <sys/stat.h>
static void kbd_scrub(void) { }
static void kbd_flush(void) { }
static int is_device(FILE *f)
{
    struct stat st;
    return fstat(fileno(f), &st) == 0 && !S_ISREG(st.st_mode);
}
static FILE *fopen_new_mode(const char *path, int text)
{
    int h = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);
    FILE *f;
    if (h < 0) return NULL;
    f = fdopen(h, text ? "w" : "wb");
    if (!f) { close(h); remove(path); }
    return f;
}
#define fopen_new(p) fopen_new_mode(p, 0)
#endif

static int path_is_device(const char *p)
{
    FILE *f = fopen(p, "rb");
    int d;
    if (!f) return 0;
    d = is_device(f);
    fclose(f);
    return d;
}

static int wipe_file(const char *path);
static int file_exists(const char *p);

static int same_file(const char *a, const char *b)
{
    static char ta[256], tb[256];
    canon(a, ta);
    canon(b, tb);
    return streqi(ta, tb);
}

static void put_u32(u8 *p, u32 v)
{
    p[0] = (u8)v; p[1] = (u8)(v >> 8); p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static void far_copy(u8 far *d, const u8 far *s, u16 n)
{
    while (n--) *d++ = *s++;
}

static u32 get_u32(const u8 *p)
{
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
}

/* Mix whatever the machine can tell us right now into a sponge. */
static void absorb_clocks(SPONGE *s)
{
    u8 b[12];
    put_u16(b, pit_read());
    put_u32(b + 2, bios_ticks());
    put_u32(b + 6, (u32)time(NULL));
    put_u16(b + 10, pit_read());
    sp_absorb(s, b, 12);
}

/* ------------------------------------------------------------------ */
/* Display                                                              */
/*                                                                      */
/* Everything secret that QBOOK shows (decrypted messages, typed text,  */
/* the dice key map) goes through these few functions, which write      */
/* straight to video memory - never through DOS or stdout.  There are   */
/* two back ends:                                                       */
/*                                                                      */
/*   text  BIOS text mode, 80 columns.  No emission protection beyond   */
/*         showing as little as possible for as short a time.           */
/*   VGA   /V: 320x200x256 graphics, 40 columns, the "TEMPEST" mode.    */
/*         Glyphs are low-pass filtered horizontally (11-tap filter,    */
/*         flat to 0.3 cycles/pixel, at least 26 dB down above 0.4),    */
/*         which strips the sharp edges that radiate best (Kuhn and     */
/*         Anderson, "Soft Tempest", 1998).  The filter's full output   */
/*         range, overshoots included, maps onto 32 grey levels: no     */
/*         clipping, because clipping would put the sharp edges back.  */
/*         Every pixel also picks one of 8 palette entries whose low   */
/*         DAC bits differ at random,                                  */
/*         re-chosen on every redraw, to jam the bit patterns that leak */
/*         from flat-panel links (Kuhn, 2004).  Grey on dark grey keeps */
/*         the signal swing moderate.                                   */
/* ------------------------------------------------------------------ */

#define DROWS  25
#define TROWS  23                    /* text rows 0..22; 24 is status */
#define STROW  24

static int g_vga = 0;                /* VGA TEMPEST mode active */
static int g_cols = 80;
static int g_want_vga = 0, g_line_mode = 0, g_noecho = 0, g_scramble = 0;
static u16 g_idle = 30;              /* seconds before blanking; 0 = never */

static u8 disp_char(u8 c)
{
    if (c == 9) return ' ';
    return (c < 32 || c == 127) ? '.' : c;
}

#ifdef __TURBOC__
static u16 far *g_tvram;
static unsigned g_curshape;
static u8 FONT8[2048];               /* 8x8 ROM font, all 256 characters */
static u8 FTAB[2048];                /* 11-pixel window -> grey level 0..31 */
#define LV_BG  6                     /* level of plain background */
#define LV_FG  25                    /* level of a solid run of ink */
static u16 g_rng16 = 1;
static const int KERN[11] = { -2, 3, 1, -8, 17, 42, 17, -8, 1, 3, -2 };

static int vga_available(void)
{
    union REGS r;
    r.x.ax = 0x1A00;
    int86(0x10, &r, &r);
    return r.h.al == 0x1A &&
           (r.h.bl == 7 || r.h.bl == 8 || r.h.bl == 0x0B || r.h.bl == 0x0C);
}

static u16 rnd16(void)
{
    g_rng16 ^= g_rng16 << 7;
    g_rng16 ^= g_rng16 >> 9;
    g_rng16 ^= g_rng16 << 8;
    return g_rng16;
}

static void vga_reseed(void)
{
    g_rng16 ^= pit_read() ^ (u16)bios_ticks();
    if (g_rng16 == 0) g_rng16 = 0xACE1;
}

static void vga_setup(void)
{
    struct REGPACK rp;
    struct SREGS sr;
    union REGS r;
    SPONGE s;
    u8 far *src;
    u8 off[24];
    int i, k, lvl, sum, v;

    r.x.ax = 0x0013;                         /* 320x200, 256 colours */
    int86(0x10, &r, &r);
    segread(&sr);
    for (k = 0; k < 2; k++) {                /* ROM 8x8 font, both halves */
        rp.r_ax = 0x1130; rp.r_bx = k ? 0x0400 : 0x0300;
        rp.r_ds = sr.ds; rp.r_es = sr.ds;
        intr(0x10, &rp);
        src = (u8 far *)MK_FP(rp.r_es, rp.r_bp);
        for (i = 0; i < 1024; i++) FONT8[k * 1024 + i] = src[i];
    }
    for (i = 0; i < 2048; i++) {             /* filter lookup table */
        sum = 0;
        for (k = 0; k < 11; k++) if (i & (0x400 >> k)) sum += KERN[k];
        /* taps sum to 64; negatives total -20, positives 84: map the whole
           -20..84 range onto 0..31 so nothing is clipped */
        FTAB[i] = (u8)(((sum + 20) * 31 + 52) / 104);
    }
    /* Palette: 32 grey levels x 8 variants.  Background (LV_BG) is DAC 12,
       solid ink (LV_FG) DAC 46; the levels either side hold the filter's
       overshoots.  Each variant adds a random 0-3 to each channel's low
       DAC bits, chosen afresh every run. */
    sp_init(&s);
    sp_absorb_str(&s, "QBOOK-VGA");
    absorb_clocks(&s);
    sp_final(&s, PAD_SHAKE);
    sp_squeeze(&s, off, 24);
    sp_squeeze(&s, (u8 *)&g_rng16, 2);
    if (g_rng16 == 0) g_rng16 = 0xACE1;
    wipe(&s, sizeof s);
    outportb(0x3C8, 0);
    for (lvl = 0; lvl < 32; lvl++)
        for (v = 0; v < 8; v++)
            for (k = 0; k < 3; k++)
                outportb(0x3C9, (u8)((12 * 19 + (lvl - LV_BG) * 34 + 9) / 19 + (off[v * 3 + k] & 3)));
}

/* Draw one 40-character row.  filtered=0 is for the TEST /V comparison. */
static void vga_row(int row, const u8 *chars, int filtered)
{
    u8 bits[42];
    u8 far *p;
    u16 w, r = 0;
    int y, x, c, q, pos, nib = 0;
    u8 lvl;

    vga_reseed();
    bits[0] = 0; bits[41] = 0;
    for (y = 0; y < 8; y++) {
        for (c = 0; c < 40; c++) bits[c + 1] = FONT8[chars[c] * 8 + y];
        p = (u8 far *)MK_FP(0xA000, (unsigned)(row * 8 + y) * 320U);
        w = 0;
        for (q = -5; q < 5; q++) {
            pos = q + 8;
            w = (u16)((w << 1) | ((bits[pos >> 3] >> (7 - (pos & 7))) & 1));
        }
        for (x = 0; x < 320; x++) {
            pos = x + 13;                    /* pixel x+5, offset by the pad byte */
            w = (u16)(((w << 1) | ((bits[pos >> 3] >> (7 - (pos & 7))) & 1)) & 0x7FF);
            lvl = filtered ? FTAB[w] : (u8)((w & 0x20) ? LV_FG : LV_BG);
            if (nib == 0) { r = rnd16(); nib = 5; }
            *p++ = (u8)((lvl << 3) | (r & 7));
            r >>= 3; nib--;
        }
    }
    wipe(bits, sizeof bits);
}

static void vga_clear(void)
{
    u8 far *p = (u8 far *)MK_FP(0xA000, 0);
    unsigned i;
    u16 r;
    vga_reseed();
    for (i = 0; i < 64000U; i += 4) {        /* background, random variants */
        r = rnd16();
        p[i] = (u8)((LV_BG << 3) | (r & 7)); p[i + 1] = (u8)((LV_BG << 3) | ((r >> 3) & 7));
        p[i + 2] = (u8)((LV_BG << 3) | ((r >> 6) & 7)); p[i + 3] = (u8)((LV_BG << 3) | ((r >> 9) & 7));
    }
}

static void disp_begin(void)
{
    union REGS r;
    u8 mode;
    if (g_want_vga) {
        vga_setup();
        g_vga = 1; g_cols = 40;
        vga_clear();
        return;
    }
    mode = *(u8 far *)MK_FP(0x40, 0x49);
    g_tvram = (u16 far *)MK_FP(mode == 7 ? 0xB000 : 0xB800, 0);
    g_cols = *(u16 far *)MK_FP(0x40, 0x4A);
    if (g_cols != 40 && g_cols != 80) g_cols = 80;
    r.h.ah = 0x03; r.h.bh = 0; int86(0x10, &r, &r);
    g_curshape = r.x.cx;
    r.h.ah = 0x01; r.x.cx = 0x2000; int86(0x10, &r, &r);   /* hide cursor */
    g_vga = 0;
}

static void disp_rowbuf(int row, const u8 *s)
{
    int c;
    if (g_vga) { vga_row(row, s, 1); return; }
    for (c = 0; c < g_cols; c++) g_tvram[row * g_cols + c] = (u16)(0x0700 | s[c]);
}

static void disp_clear(void)
{
    int i;
    if (g_vga) { vga_clear(); return; }
    for (i = 0; i < DROWS * g_cols; i++) g_tvram[i] = 0x0720;
}

static void disp_end(void)
{
    union REGS r;
    if (g_vga) {
        u8 far *p = (u8 far *)MK_FP(0xA000, 0);
        unsigned i;
        vga_clear();
        for (i = 0; i < 64000U; i++) p[i] = 0;
        r.x.ax = 0x0003; int86(0x10, &r, &r);
        wipe(FONT8, sizeof FONT8);
        g_vga = 0;
    } else {
        disp_clear();
        r.h.ah = 0x01; r.x.cx = g_curshape; int86(0x10, &r, &r);
    }
    r.h.ah = 0x02; r.h.bh = 0; r.x.dx = 0; int86(0x10, &r, &r);
    g_cols = 80;
}
#else
/* Host build: no video hardware.  Rows are printed so tests can follow
   what would be on screen. */
static int vga_available(void) { return 0; }
static void disp_begin(void) { g_vga = 0; g_cols = 80; printf("[begin]\n"); }
static void disp_rowbuf(int row, const u8 *s)
{
    int n = g_cols;
    while (n > 0 && s[n - 1] == ' ') n--;
    printf("[%02d] %.*s\n", row, n, (const char *)s);
}
static void disp_clear(void) { printf("[clear]\n"); }
static void disp_end(void) { printf("[end]\n"); fflush(stdout); }
#endif

/* Draw text (CR dropped, controls shown as dots) padded to the width. */
static void disp_line(int row, const u8 *s, u16 n)
{
    u8 line[80];
    int c = 0;
    u16 i;
    for (i = 0; i < n && c < g_cols; i++)
        if (s[i] != 13) line[c++] = disp_char(s[i]);
    while (c < g_cols) line[c++] = ' ';
    disp_rowbuf(row, line);
    wipe(line, sizeof line);
}

static void disp_text(int row, const char *s) { disp_line(row, (const u8 *)s, (u16)strlen(s)); }

/* Wait for a key.  Returns 0 if idle_secs went by first (0 = wait forever).
   Ctrl-Break reads as Esc. */
static int wait_key(u16 idle_secs, u16 *key)
{
    u32 t0 = bios_ticks(), lim = (u32)idle_secs * 182UL / 10UL;
    while (!key_ready()) {
        if (g_break) { *key = 27; return 1; }
        if (idle_secs && bios_ticks() - t0 >= lim) return 0;
    }
    *key = key_get();
    return 1;
}

/* One display line starting at pos: returns the end of its text and sets
   *next to where the following line starts.  Long lines wrap at width. */
static u16 line_end(const u8 far *m, u16 len, u16 pos, u16 width, u16 *next)
{
    u16 i = pos, col = 0;
    while (i < len) {
        if (m[i] == 10) { *next = i + 1; return i; }
        if (m[i] != 13) {
            if (col == width) {               /* wrap; swallow a line break here */
                u16 e = i, j = i;
                while (j < len && m[j] == 13) j++;
                *next = (j < len && m[j] == 10) ? j + 1 : i;
                return e;
            }
            col++;
        }
        i++;
    }
    *next = len;
    return len;
}

static u16 count_lines(const u8 far *m, u16 len, u16 width)
{
    u16 pos = 0, nxt, n = 0;
    for (;;) {
        line_end(m, len, pos, width, &nxt);
        n++;
        if (nxt >= len) {
            if (len > 0 && m[len - 1] == 10 && nxt == len) n++;  /* empty last line */
            return n;
        }
        pos = nxt;
    }
}

static u16 line_start(const u8 far *m, u16 len, u16 width, u16 k)
{
    u16 pos = 0, nxt;
    while (k-- && pos < len) { line_end(m, len, pos, width, &nxt); pos = nxt; }
    return pos;
}

/* Show a message: a page at a time, or with /L one line at a time.  The
   screen blanks after g_idle seconds without a key. */
static void view_text(const u8 far *m, u16 len)
{
    u16 total, top = 0, step, k, pos, end, nxt, key;
    int r, c;
    char st[48];
    u8 row[81];                         /* disp_line wants a near buffer */

    total = count_lines(m, len, (u16)g_cols);
    step = g_line_mode ? 1 : TROWS;
    for (;;) {
        disp_clear();
        if (g_line_mode) {
            pos = line_start(m, len, (u16)g_cols, top);
            end = line_end(m, len, pos, (u16)g_cols, &nxt);
            far_copy(row, m + pos, (u16)(end - pos));
            disp_line(11, row, (u16)(end - pos));
            sprintf(st, "Line %u/%u Spc:next B:back Esc:end", top + 1, total);
        } else {
            pos = line_start(m, len, (u16)g_cols, top);
            for (r = 0, k = top; r < TROWS && k < total; r++, k++) {
                end = line_end(m, len, pos, (u16)g_cols, &nxt);
                far_copy(row, m + pos, (u16)(end - pos));
                disp_line(r, row, (u16)(end - pos));
                pos = nxt;
            }
            sprintf(st, "Lines %u-%u/%u Spc:more B:back Esc:end", top + 1, k, total);
        }
        disp_text(STROW, st);
        if (!wait_key(g_idle, &key)) {
            disp_clear();
            disp_text(STROW, "Blanked (idle). Any key=show Esc=end");
            wait_key(0, &key);
            if ((key & 0xFF) == 27) return;
            continue;
        }
        c = key & 0xFF;
        if (c == 27 || c == 'q' || c == 'Q') return;
        if (c == 'b' || c == 'B' || key == 0x4900 || key == 0x4800) {
            top = top >= step ? (u16)(top - step) : 0;
        } else if (c == ' ' || c == 13 || key == 0x5100 || key == 0x5000) {
            if (top + step < total) top = (u16)(top + step);
            else return;                     /* past the end */
        }
    }
}

/* ------------------------------------------------------------------ */
/* QBOOK.EXE seal and launch checks                                     */
/*                                                                      */
/* QBSEAL appends 88 bytes after the program image: "QBSEAL01",        */
/* SHA3-256 of the image, SHA-384 of the image.  DOS never loads bytes  */
/* past the image.  Before handling keys or plaintext QBOOK re-hashes   */
/* itself and refuses to run if the image no longer matches.  That      */
/* catches damage, file-infecting viruses and careless patching.  It    */
/* cannot stop a deliberate attacker, who would patch the check out     */
/* too; the defence there is VERIFY, run from a copy you trust.         */
/* ------------------------------------------------------------------ */

static void print_fp(const u8 *fp, int n);
static int g_sealed = 0;       /* 1 intact; -1 no seal/unreadable; -2 altered; -3 host */
static u8 g_exe_id[16];
static const char *g_self = "";

/* Startup check.  Returns 0 if this program may handle keys. */
static int self_check(int quiet)
{
#ifdef __TURBOC__
    EXEINFO x;
    int rc;
    if (!g_self[0] || !strchr(g_self, '\\')) {
        printf("QBOOK cannot find its own file to check it (DOS 3.0 or later needed).\n");
        g_sealed = -1; return 1;
    }
    if (!isatty(1)) quiet = 1;                 /* no progress text in files */
    if (!quiet) { printf("Checking QBOOK.EXE..."); fflush(stdout); }
    rc = exe_examine(g_self, &x, 0);
    if (!quiet) printf("\r                     \r");
    if (rc == 0) { g_sealed = 1; memcpy(g_exe_id, x.seal + 8, 16); return 0; }
    g_sealed = (rc == 2) ? -2 : -1;
    if (rc == 2) {
        printf("\n*** %s HAS BEEN ALTERED since it was sealed. ***\n", g_self);
        printf("Damage, a virus or deliberate tampering. Do not use it. Restore QBOOK.EXE\n"
               "from your write-protected master copy, then check that copy with\n"
               "QBOOK VERIFY against the SHA-384 you were given by another route.\n");
    } else if (rc == 1) {
        printf("%s carries no seal (rebuilt and not sealed, or the seal was\n"
               "stripped). Refusing to handle keys. Seal a build you trust with\n"
               "QBSEAL QBOOK.EXE\n", g_self);
    } else {
        printf("Cannot read %s to check it.\n", g_self);
    }
    return 1;
#else
    (void)quiet;
    g_sealed = -3;                   /* host build: test use only, no seal */
    return 0;
#endif
}

static void note_book_exe(const u8 *h)
{
    if (h[107] != 'X' || g_sealed != 1 || memcmp(h + 108, g_exe_id, 16) == 0) return;
    printf("Note: this book was made by a different QBOOK.EXE (");
    print_fp(h + 108, 8);
    printf(").\n      Expected after an upgrade. If neither of you upgraded, find out why.\n");
}

#ifdef __TURBOC__
/* Name of a process from its memory block (DOS 4+), else from the
   program path DOS 3+ appends to its environment. */
static void proc_name(u16 psp, char *out)
{
    u8 far *m = (u8 far *)MK_FP(psp - 1, 0);
    char far *e;
    u16 env, k, i, st;
    out[0] = 0;
    if ((m[0] == 'M' || m[0] == 'Z') && *(u16 far *)(m + 1) == psp && _osmajor >= 4) {
        for (i = 0; i < 8 && m[8 + i] > 32 && m[8 + i] < 127; i++) out[i] = m[8 + i];
        out[i] = 0;
        if (out[0]) return;
    }
    env = *(u16 far *)MK_FP(psp, 0x2C);
    if (env && _osmajor >= 3) {
        e = (char far *)MK_FP(env, 0);
        for (k = 0; k < 32000 && (e[k] || e[k + 1]); k++) ;
        if (k < 32000 && *(u16 far *)(e + k + 2) >= 1) {
            k += 4;
            for (st = k; e[k] && k < 32700; k++) if (e[k] == '\\' || e[k] == ':') st = k + 1;
            for (i = 0; i < 8 && e[st + i] && e[st + i] != '.'; i++) out[i] = e[st + i];
            out[i] = 0;
        }
    }
    if (!out[0]) strcpy(out, "?");
}

static int is_shell(const char *n)
{
    return streqi(n, "COMMAND") || streqi(n, "4DOS") || streqi(n, "NDOS");
}

/* Print the chain of programs that started QBOOK.  Returns 1 if the
   program that started it is not a command shell. */
static int launch_chain(int verbose)
{
    u16 me = _psp, par, depth;
    char nm[12];
    int odd = 0;
    if (verbose) printf("Started by  : ");
    for (depth = 0; depth < 8; depth++) {
        par = *(u16 far *)MK_FP(me, 0x16);
        if (par == me || par == 0) break;
        proc_name(par, nm);
        if (depth == 0 && !is_shell(nm) && *(u16 far *)MK_FP(par, 0x16) != par) odd = 1;
        if (verbose) printf("%s%s", depth ? " <- " : "", nm);
        me = par;
    }
    if (verbose) printf("%s\n", depth ? "" : "(nothing)");
    return odd;
}

static u16 first_mcb(void)
{
    union REGS r;
    struct SREGS sr;
    r.h.ah = 0x52;
    intdosx(&r, &r, &sr);
    return *(u16 far *)MK_FP(sr.es, r.x.bx - 2);
}

/* Who owns the code an interrupt vector points at. */
static void vec_owner(u8 v, char *out)
{
    u16 off = *(u16 far *)MK_FP(0, v * 4), seg = *(u16 far *)MK_FP(0, v * 4 + 2);
    u32 lin = ((u32)seg << 4) + off, st, en;
    u16 m, own, sz, guard;
    u8 far *p;
    union REGS r;
    int link = -1;

    r.x.ax = 0x5802; intdos(&r, &r);          /* include upper memory (DOS 5+) */
    if (!r.x.cflag) { link = r.h.al; r.x.ax = 0x5803; r.x.bx = 1; intdos(&r, &r); }
    out[0] = 0;
    m = first_mcb();
    if (lin < ((u32)m << 4)) strcpy(out, "DOS");
    else for (guard = 0; guard < 4000; guard++) {
        p = (u8 far *)MK_FP(m, 0);
        if (p[0] != 'M' && p[0] != 'Z') break;
        own = *(u16 far *)(p + 1); sz = *(u16 far *)(p + 3);
        st = ((u32)(m + 1)) << 4; en = st + ((u32)sz << 4);
        if (lin >= st && lin < en) {
            if (own == 0) strcpy(out, "FREE MEMORY");
            else if (own == 8) strcpy(out, "DOS");
            else { proc_name(own, out); strcat(out, " (resident program)"); }
            break;
        }
        if (p[0] == 'Z') break;
        m = (u16)(m + sz + 1);
    }
    if (!out[0]) {
        if (lin >= 0x100000UL) strcpy(out, "DOS (high memory area)");
        else if (lin >= 0xF0000UL) strcpy(out, "BIOS ROM");
        else if (lin >= 0xC0000UL) strcpy(out, "adapter ROM or upper memory");
        else strcpy(out, "unidentified memory");
    }
    if (link >= 0) { r.x.ax = 0x5803; r.x.bx = (u16)link; intdos(&r, &r); }
}
#endif

/* What DOS would run when you type this program's name.  It tries the
   current directory and then each PATH directory in turn, and in each
   takes the first of .COM, .EXE, .BAT that exists.  Anything found
   before this QBOOK.EXE is reported.  Returns the number reported. */
static int first_in_dir(const char *dir, const char *base, char *found)
{
    static const char *ext[3] = { ".COM", ".EXE", ".BAT" };
    int i, j = (int)strlen(dir);
    for (i = 0; i < 3; i++) {
        if (j == 0) sprintf(found, "%s%s", base, ext[i]);
        else sprintf(found, "%s%s%s%s", dir,
                     (dir[j - 1] == '\\' || dir[j - 1] == '/' || dir[j - 1] == ':') ? "" : SEP,
                     base, ext[i]);
        if (file_exists(found)) return 1;
    }
    return 0;
}

static int shadow_check(void)
{
    static char base[10], cand[160], pathv[256];
    char *q, *tok;
    int i, j, st = 0;

    if (!g_self[0]) return 0;
    for (j = 0; g_self[j]; j++) if (g_self[j] == '\\' || g_self[j] == '/' || g_self[j] == ':') st = j + 1;
    for (i = 0; i < 8 && g_self[st + i] && g_self[st + i] != '.'; i++) base[i] = g_self[st + i];
    base[i] = 0;
    if (first_in_dir("", base, cand)) {                  /* current directory */
        if (same_file(cand, g_self)) return 0;
        printf("WARNING: typing %s here runs %s, not %s\n", base, cand, g_self);
        return 1;
    }
    q = getenv("PATH");
    if (!q) return 0;
    strncpy(pathv, q, sizeof pathv - 1); pathv[sizeof pathv - 1] = 0;
    for (tok = strtok(pathv, ";"); tok; tok = strtok(NULL, ";")) {
        if (strlen(tok) == 0 || strlen(tok) > 100) continue;
        if (first_in_dir(tok, base, cand)) {
            if (same_file(cand, g_self)) return 0;
            printf("WARNING: typing %s runs %s (earlier on the PATH), not %s\n", base, cand, g_self);
            return 1;
        }
    }
    return 0;
}

/* One-line launch warnings before GEN, ENC and DEC. */
static void launch_warnings(void)
{
#ifdef __TURBOC__
    char o9[40], o16[40];
    if (launch_chain(0))
        printf("WARNING: QBOOK was not started from a command shell. QBOOK CHECK for details.\n");
    shadow_check();
    vec_owner(0x09, o9); vec_owner(0x16, o16);
    if (strstr(o9, "resident") || strstr(o16, "resident") || strstr(o9, "FREE") || strstr(o16, "FREE"))
        printf("Note: the keyboard is hooked by a resident program (%s). A keyboard\n"
               "layout driver such as KEYB does this; anything else could record keys.\n", 
               strstr(o9, "resident") || strstr(o9, "FREE") ? o9 : o16);
#else
    shadow_check();
#endif
}

static int cmd_check(void)
{
    EXEINFO x;
    int rc;
#ifdef __TURBOC__
    static const u8 vecs[9] = { 0x08, 0x09, 0x10, 0x13, 0x16, 0x1C, 0x21, 0x28, 0x2F };
    static const char *vnames[9] = { "timer tick", "keyboard", "video", "disk",
                                     "keyboard BIOS", "user tick", "DOS", "DOS idle", "multiplex" };
    char own[40];
    u16 i;
#endif
    printf("Program     : %s\n", g_self[0] ? g_self : "(unknown)");
    rc = g_self[0] ? exe_examine(g_self, &x, 0) : 3;
    printf("Seal        : %s\n", rc == 0 ? "intact" : rc == 1 ? "NONE" : rc == 2 ? "BROKEN - this file has been altered"
                                     : rc == 4 ? "not a DOS program (host build)" : "cannot read the file");
    if (rc == 0) { printf("Identity    : "); print_fp(x.seal + 8, 16); printf("\n"); }
#ifdef __TURBOC__
    launch_chain(1);
#endif
    if (!shadow_check()) printf("Shadowing   : typing its name runs this file (current directory\n"
                                "              and PATH checked for .COM/.EXE/.BAT ahead of it)\n");
#ifdef __TURBOC__
    printf("Interrupts  :\n");
    for (i = 0; i < 9; i++) {
        vec_owner(vecs[i], own);
        printf("  %02X %-14s %04X:%04X  %s\n", vecs[i], vnames[i],
               *(u16 far *)MK_FP(0, vecs[i] * 4 + 2), *(u16 far *)MK_FP(0, vecs[i] * 4), own);
    }
    printf("A resident program on the keyboard (09, 16) or disk (13, 21) vectors sees\n"
           "everything that passes through them. Check every name above is expected.\n");
#endif
    return 0;
}

static int cmd_verify(const char *path)
{
    static EXEINFO x, me;
    int rc, rm;
    if (!path) path = g_self;
    if (!path || !path[0]) { printf("Give a file name.\n"); return 1; }
    printf("Hashing %s...", path); fflush(stdout);
    rc = exe_examine(path, &x, 1);
    printf(" done\n");
    if (rc == 3) { printf("Cannot read %s\n", path); return 1; }
    printf("File        : %s, %ld bytes\n", path, x.size);
    printf("SHA-384     : "); print_groups(x.file384, 48, "              ");
    printf("SHA3-256    : "); print_groups(x.file3, 32, "              ");
    printf("Seal        : %s\n", rc == 0 ? "intact (both SHA3-256 and SHA-384 of the program image match)"
                                 : rc == 1 ? "none" : rc == 2 ? "BROKEN - this program has been altered"
                                 : "not a DOS program");
    if (path != g_self && g_self[0] && !same_file(path, g_self)) {
        rm = exe_examine(g_self, &me, 1);
        if (rm != 3)
            printf("Same as the QBOOK running now: %s\n",
                   memcmp(me.file384, x.file384, 48) == 0 ? "YES, byte for byte" : "NO");
    }
    printf("The SHA-384 above is of the whole file, as sha384sum or\n"
           "certutil -hashfile <file> SHA384 shows it on another computer.\n");
    return rc == 2 ? 2 : 0;
}

/* ------------------------------------------------------------------ */
/* Codebook file                                                       */
/*                                                                     */
/*   0   8  magic "QBOOK",1Ah,01h,00h                                  */
/*   8   1  side 'A' or 'B'                                            */
/*  10   2  page count (LE)                                            */
/*  16  16  book ID                                                    */
/*  32  32  fingerprint (identical in both halves of a pair)           */
/*  64  32  local RNG state (differs per side, ratchets on each use)   */
/*  96  10  entropy record (1.4+)                                      */
/* 106   1  'K': fingerprint bound to the keys (1.6+), see below       */
/* 107   1  'X': bytes 108..123 identify the QBOOK.EXE that made it    */
/* 108  16  first 16 bytes of that EXE's sealed SHA3-256               */
/* 128   n  page status, 0 = unused, 1 = burned                         */
/* 128+n    n x 32 byte page keys                                      */
/*                                                                      */
/* Fingerprint of a 'K' book:                                           */
/*   leaf(p) = SHA3-256("QBOOK-LEAF" | bookID | p | key(p))             */
/*   fp      = SHA3-256("QBOOK-FP2" | magic | pages | bookID |         */
/*                      header bytes 96..127 | leaf(0) .. leaf(n-1))    */
/* A burned page's slot holds its leaf instead of the key, so the       */
/* fingerprint can be recomputed for the life of the book.  Both halves */
/* of a pair give the same value, and changing any key, the entropy     */
/* record or the EXE identity changes it.                               */
/* ------------------------------------------------------------------ */

static const u8 MAGIC[8] = { 'Q', 'B', 'O', 'O', 'K', 0x1A, 0x01, 0x00 };

typedef struct {
    FILE *f;
    u8 h[HDR_LEN];
    u16 pages;
    u8 side;
} BOOK;

static long status_off(BOOK *b, u16 p) { (void)b; return (long)HDR_LEN + (long)p; }
static long key_off(BOOK *b, u16 p)
{
    return (long)HDR_LEN + (long)b->pages + (long)p * (long)KEY_LEN;
}

/* Pages this side sends on: A = [0, half), B = [half, pages) */
static void send_range(BOOK *b, u8 side, u16 *lo, u16 *hi)
{
    u16 half = b->pages / 2;
    if (side == 'A') { *lo = 0; *hi = half; }
    else             { *lo = half; *hi = b->pages; }
}

/* Returns nonzero if closing failed (data may not have reached DOS).
   Safe to call twice: the second call does nothing. */
static int book_close(BOOK *b)
{
    int r = 0;
    if (b->f) { r = sclose(b->f, IOB_BOOK); b->f = NULL; }
    wipe(b->h, HDR_LEN);
    return r;
}

/* Open a codebook for this process alone.  Writers deny all other
   access and INFO denies writers, using DOS sharing modes (DOS 3+;
   enforced when SHARE is loaded, as it is under Windows and on
   networks) or flock() in the gcc build.  So two copies of QBOOK
   cannot interleave updates to one book. */
static FILE *book_fopen(const char *path, int writable, int *busy)
{
    int h;
    FILE *f;
    *busy = 0;
#ifdef __TURBOC__
    h = open(path, (writable ? O_RDWR | O_DENYALL : O_RDONLY | O_DENYWRITE) | O_BINARY);
    if (h < 0) { *busy = (_doserrno == 0x20); return NULL; }   /* sharing violation */
#else
    h = open(path, writable ? O_RDWR : O_RDONLY);
    if (h < 0) return NULL;
    if (flock(h, (writable ? LOCK_EX : LOCK_SH) | LOCK_NB) != 0) {
        close(h); *busy = 1; return NULL;
    }
#endif
    f = fdopen(h, writable ? "r+b" : "rb");
    if (!f) close(h);
    return f;
}

static int book_open_mode(const char *path, BOOK *b, int writable)
{
    long len;
    int busy, i;
    b->f = book_fopen(path, writable, &busy);
    if (!b->f) {
        if (busy) printf("Codebook %s is in use by another program. Try again when\n"
                         "it has finished; never run two copies of QBOOK on one book.\n", path);
        else printf("Cannot open codebook %s%s\n", path,
                    writable ? " for writing (write-protected?)" : "");
        return 1;
    }
    if (setvbuf(b->f, IOB_BOOK, _IOFBF, 512) != 0) {
        printf("Cannot set up file buffering.\n");
        book_close(b); return 1;
    }
    if (fread(b->h, 1, HDR_LEN, b->f) != HDR_LEN || memcmp(b->h, MAGIC, 8) != 0) {
        if (memcmp(b->h, "QBLOCK\032\001", 8) == 0)
            printf("%s is LOCKED. Run QBOOK UNLOCK on it first.\n", path);
        else printf("%s is not a QBOOK codebook (or cannot be read).\n", path);
        book_close(b); return 1;
    }
    b->side = b->h[8];
    b->pages = get_u16(b->h + 10);
    if ((b->side != 'A' && b->side != 'B') || b->pages < 2 || b->pages > MAXPAGES ||
        (b->pages & 1)) {
        printf("Codebook header is damaged or has an unsupported layout.\n");
        book_close(b); return 1;
    }
    if (fseek(b->f, 0L, SEEK_END) != 0 || (len = ftell(b->f)) < 0) {
        printf("Cannot read codebook %s.\n", path);
        book_close(b); return 1;
    }
    if (len != (long)HDR_LEN + (long)b->pages * (long)(KEY_LEN + 1)) {
        printf("Codebook is the wrong length (truncated copy?).\n");
        book_close(b); return 1;
    }
    /* GEN writes the fingerprint last.  If it is still all zeros, GEN
       was interrupted and the keys may be incomplete. */
    if (b->h[106] == 'K') {
        for (i = 32; i < 64 && b->h[i] == 0; i++) ;
        if (i == 64) {
            printf("%s is incomplete (GEN was interrupted). Wipe it and both\n"
                   "copies, and make a new book.\n", path);
            book_close(b); return 1;
        }
    }
    return 0;
}

static int book_open(const char *path, BOOK *b) { return book_open_mode(path, b, 1); }

/* Page status: 0 unused, 1 used, ST_ERR if it cannot be read, ST_BAD
   for any other value (damage, or a format this version does not know). */
#define ST_ERR (-1)
#define ST_BAD (-2)
static int book_status(BOOK *b, u16 p)
{
    int c;
    if (fseek(b->f, status_off(b, p), SEEK_SET) != 0) return ST_ERR;
    c = fgetc(b->f);
    if (c == EOF) return ST_ERR;
    return (c == 0 || c == 1) ? c : ST_BAD;
}

static int book_read_key(BOOK *b, u16 p, u8 *key)
{
    if (fseek(b->f, key_off(b, p), SEEK_SET) != 0) return 1;
    return fread(key, 1, KEY_LEN, b->f) == KEY_LEN ? 0 : 1;
}

/* After a failed burn the book's state is uncertain.  The fingerprint
   is the same before and after a complete burn (a used page counts by
   its one-way hash either way), so a match cannot show that nothing
   changed: it shows the book is consistent.  A half-finished burn is
   what makes it fail. */
static void burn_failed(u16 p, int dec)
{
    printf("The codebook could not be updated for page %u (write-protected,\n"
           "full or failing disk?). Run QBOOK INFO on it before using it again.\n"
           "  - Fingerprint matches: the book is consistent and safe to use.\n"
           "    Page %u may or may not now be marked used; %s\n"
           "  - Fingerprint does NOT match: the update stopped half way. Do not\n"
           "    use the book again; make a new one.\n"
           "  - INFO cannot finish: treat the book as unusable; make a new one.\n", p, p,
           dec ? "if DEC now calls this\n    message a replay, ask the sender to send it again."
               : "ENC takes the next\n    free page either way.");
}

/* Mark a page used and overwrite its key.  Also rewrites the header
   (for the RNG state).  Returns nonzero on a write failure. */
static int book_burn(BOOK *b, u16 p, const u8 *leaf)
{
    /* Status first, so that an interruption can never leave a page
       looking unused after its key has gone; see README, "Interrupted
       updates".  Stops at the first failure. */
    u8 z[KEY_LEN];
    int err = 1;
    memset(z, 0, KEY_LEN);
    if (b->h[106] == 'K') memcpy(z, leaf, KEY_LEN);   /* one-way hash of the key */
#if !defined(__TURBOC__) && defined(QBOOK_TEST)
    {   /* Test builds only (gcc -DQBOOK_TEST): simulate an interrupted update.
           QBOOK_TEST_BURN=half stops after the status byte; =full fails
           after a complete update. */
        const char *t = getenv("QBOOK_TEST_BURN");
        if (t && strcmp(t, "half") == 0) {
            fseek(b->f, status_off(b, p), SEEK_SET); fputc(1, b->f); fflush(b->f);
            wipe(z, KEY_LEN); return 1;
        }
        if (t && strcmp(t, "full") == 0) {
            fseek(b->f, status_off(b, p), SEEK_SET); fputc(1, b->f);
            fseek(b->f, key_off(b, p), SEEK_SET); fwrite(z, 1, KEY_LEN, b->f);
            fseek(b->f, 0L, SEEK_SET); fwrite(b->h, 1, HDR_LEN, b->f); fflush(b->f);
            wipe(z, KEY_LEN); return 1;
        }
    }
#endif
    if (fseek(b->f, status_off(b, p), SEEK_SET) == 0 && fputc(1, b->f) != EOF &&
        fseek(b->f, key_off(b, p), SEEK_SET) == 0 &&
        fwrite(z, 1, KEY_LEN, b->f) == KEY_LEN &&
        fseek(b->f, 0L, SEEK_SET) == 0 &&
        fwrite(b->h, 1, HDR_LEN, b->f) == HDR_LEN &&
        disk_commit(b->f) == 0)
        err = 0;
    wipe(z, KEY_LEN);
    return err;
}

/* Ratchet the book's RNG state with fresh timer readings; emit n bytes. */
static void book_rng(BOOK *b, u8 *out, u16 n)
{
    SPONGE s;
    sp_init(&s);
    sp_absorb_str(&s, "QBOOK-RNG");
    sp_absorb(&s, b->h + 64, 32);
    absorb_clocks(&s);
    sp_final(&s, PAD_SHAKE);
    sp_squeeze(&s, b->h + 64, 32);
    sp_squeeze(&s, out, n);
    wipe(&s, sizeof s);
}

static void print_fp(const u8 *fp, int n)
{
    int i;
    for (i = 0; i < n; i += 2)
        printf("%02X%02X%s", fp[i], fp[i + 1], i < n - 2 ? " " : "");
}

static void page_leaf(const u8 *id, u16 p, const u8 *key, u8 *leaf)
{
    SPONGE s;
    u8 pb[2];
    put_u16(pb, p);
    sp_init(&s);
    sp_absorb_str(&s, "QBOOK-LEAF");
    sp_absorb(&s, id, 16);
    sp_absorb(&s, pb, 2);
    sp_absorb(&s, key, KEY_LEN);
    sp_final(&s, PAD_SHA3);
    sp_squeeze(&s, leaf, 32);
    wipe(&s, sizeof s);
}

static void fp_start(SPONGE *s, const u8 *h)
{
    sp_init(s);
    sp_absorb_str(s, "QBOOK-FP2");
    sp_absorb(s, h, 8);
    sp_absorb(s, h + 10, 2);
    sp_absorb(s, h + 16, 16);
    sp_absorb(s, h + 96, 32);
}

/* Recompute a 'K' book's fingerprint from its contents.  Returns 0, or 1
   on a read error. */
static int book_fingerprint(BOOK *b, u8 *fp)
{
    static SPONGE s;
    static u8 st[64], slot[KEY_LEN], leaf[32];
    u16 p, j, n;
    int err = 0;
    fp_start(&s, b->h);
    for (p = 0; p < b->pages && !err; p += n) {
        n = (u16)(b->pages - p > 64 ? 64 : b->pages - p);
        if (fseek(b->f, status_off(b, p), SEEK_SET) != 0 ||
            fread(st, 1, n, b->f) != n) { err = 1; break; }
        if (fseek(b->f, key_off(b, p), SEEK_SET) != 0) { err = 1; break; }
        for (j = 0; j < n; j++) {
            if (st[j] > 1) { err = 2; break; }
            if (fread(slot, 1, KEY_LEN, b->f) != KEY_LEN) { err = 1; break; }
            if (st[j] == 0) page_leaf(b->h + 16, (u16)(p + j), slot, leaf);
            else memcpy(leaf, slot, 32);
            sp_absorb(&s, leaf, 32);
        }
    }
    sp_final(&s, PAD_SHA3);
    sp_squeeze(&s, fp, 32);
    wipe(&s, sizeof s); wipe(slot, KEY_LEN); wipe(leaf, 32);
    return err;
}

/* ------------------------------------------------------------------ */
/* Message keys (format Q2, QBOOK 1.6)                                  */
/*   header = "Q2" | bookID[0..7] | page(2) | nonce(16) | length(4)     */
/*   (kenc|kmac) = SHAKE256("QBOOK-KDF" | pagekey | header, 64)         */
/*   keystream   = SHAKE256("QBOOK-ENC" | kenc)                         */
/*   tag1 = SHA3-256("QBOOK-MAC" | kmac | header | ciphertext)          */
/*   khm  = HMAC-SHA-384(pagekey, "QBOOK-HKDF" | header)                */
/*   tag2 = HMAC-SHA-384(khm, "QBOOK-HMAC" | header | ciphertext)       */
/*   message = header | ciphertext | tag1 | tag2                        */
/* Both tags must verify.  The SHA-2 tag is keyed straight from the     */
/* page key through SHA-2 alone, so a forgery needs a break in SHA-3    */
/* and a break in SHA-2.                                                */
/* ------------------------------------------------------------------ */

static SPONGE ENC_SP, MAC_SP;
static HMAC384 HM_SP, HM2;

static void derive(const u8 *key, const u8 *hdr)
{
    SPONGE s;
    u8 kd[64];
    sp_init(&s);
    sp_absorb_str(&s, "QBOOK-KDF");
    sp_absorb(&s, key, KEY_LEN);
    sp_absorb(&s, hdr, MSG_HDR);
    sp_final(&s, PAD_SHAKE);
    sp_squeeze(&s, kd, 64);

    sp_init(&ENC_SP);
    sp_absorb_str(&ENC_SP, "QBOOK-ENC");
    sp_absorb(&ENC_SP, kd, 32);
    sp_final(&ENC_SP, PAD_SHAKE);

    sp_init(&MAC_SP);
    sp_absorb_str(&MAC_SP, "QBOOK-MAC");
    sp_absorb(&MAC_SP, kd + 32, 32);
    sp_absorb(&MAC_SP, hdr, MSG_HDR);

    hm_init(&HM_SP, key, KEY_LEN);              /* HM_SP briefly holds the */
    hm_update_str(&HM_SP, "QBOOK-HKDF");        /* key-derivation HMAC     */
    hm_update(&HM_SP, hdr, MSG_HDR);
    hm_final(&HM_SP, kd);                       /* kd[0..47] = khm */
    hm_init(&HM_SP, kd, 48);
    hm_update_str(&HM_SP, "QBOOK-HMAC");
    hm_update(&HM_SP, hdr, MSG_HDR);

    wipe(kd, 64); wipe(&s, sizeof s);
}

static void wipe_msg_state(void)
{
    wipe(&ENC_SP, sizeof ENC_SP); wipe(&MAC_SP, sizeof MAC_SP);
    wipe(&HM_SP, sizeof HM_SP); wipe(&HM2, sizeof HM2);
}

/* ------------------------------------------------------------------ */
/* Base32 armour, 5-letter groups.  Decoder ignores spaces and junk,   */
/* accepts lower case, and reads 0 as O, 1 as I, 8 as B.                */
/* ------------------------------------------------------------------ */

static const char B32[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

typedef struct { FILE *f; u16 acc; int nbits; int col; } B32ENC;

static void b32_emit(B32ENC *e, char c)
{
    if (e->col == 50) { fputc('\n', e->f); e->col = 0; }
    else if (e->col > 0 && e->col % 5 == 0) fputc(' ', e->f);
    fputc(c, e->f);
    e->col++;
}

static void b32_put(B32ENC *e, u8 byte)
{
    e->acc = (u16)((e->acc << 8) | byte);
    e->nbits += 8;
    while (e->nbits >= 5) {
        e->nbits -= 5;
        b32_emit(e, B32[(e->acc >> e->nbits) & 31]);
    }
    e->acc &= (u16)((1 << e->nbits) - 1);
}

static void b32_putn(B32ENC *e, const u8 *d, u16 n) { while (n--) b32_put(e, *d++); }

static void b32_flush(B32ENC *e)
{
    if (e->nbits > 0) b32_emit(e, B32[(e->acc << (5 - e->nbits)) & 31]);
    fputc('\n', e->f);
}

typedef struct {
    FILE *f; char line[160]; int lpos; int state; int seen;
    u16 acc; int nbits;
} B32DEC;

static int dec_reset(B32DEC *d)
{
    int r = fseek(d->f, 0L, SEEK_SET) != 0;
    d->line[0] = 0; d->lpos = 0; d->state = 0; d->seen = 0;
    d->acc = 0; d->nbits = 0;
    return r;
}

static int b32_val(int c)
{
    if (c >= 'a' && c <= 'z') c -= 32;
    if (c == '0') c = 'O';
    if (c == '1') c = 'I';
    if (c == '8') c = 'B';
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= '2' && c <= '7') return c - '2' + 26;
    return -1;
}

static int dec_char(B32DEC *d)
{
    int v;
    for (;;) {
        if (d->state == 2) return -1;
        if (d->line[d->lpos] == 0) {
            if (!fgets(d->line, sizeof d->line, d->f)) { d->state = 2; return -1; }
            d->lpos = 0;
            if (d->state == 0) {
                if (strstr(d->line, "BEGIN QBOOK")) { d->state = 1; d->seen = 1; }
                d->line[0] = 0;
                continue;
            }
            if (strstr(d->line, "END QBOOK")) { d->state = 2; return -1; }
            continue;
        }
        v = b32_val((unsigned char)d->line[d->lpos++]);
        if (v >= 0) return v;
    }
}

static int dec_byte(B32DEC *d)
{
    int v, b;
    while (d->nbits < 8) {
        v = dec_char(d);
        if (v < 0) return -1;
        d->acc = (u16)((d->acc << 5) | v);
        d->nbits += 5;
    }
    d->nbits -= 8;
    b = (d->acc >> d->nbits) & 0xFF;
    d->acc &= (u16)((1 << d->nbits) - 1);
    return b;
}

static int dec_bytes(B32DEC *d, u8 *out, u16 n)
{
    int c;
    while (n--) { if ((c = dec_byte(d)) < 0) return 1; *out++ = (u8)c; }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Hardware entropy                                                     */
/*                                                                      */
/* Randomness that never passes through the keyboard or the screen:    */
/*                                                                      */
/*   floppy  the time for one revolution, measured by reading the same  */
/*           sector over and over.  Motor speed wanders irregularly     */
/*           (friction, the disk rubbing its jacket, the speed control   */
/*           loop).                                                     */
/*   disk    hard disk access times, a new track every read, working    */
/*           in from both ends.  Spindle speed varies with air turbulence*/
/*           (Davis, Ihaka and Fenstermacher, CRYPTO '94).              */
/*   clock   the PIT (14.318 MHz crystal) sampled on every RTC tick     */
/*           (separate 32.768 kHz crystal).  Most of the apparent       */
/*           randomness here is the predictable beat between the two    */
/*           crystals, so it is mixed in but earns no credit.           */
/*                                                                      */
/* All are timed with the PIT switched to mode 2 (a plain 1.19 MHz      */
/* count-down at the usual 18.2 Hz rate), restored to mode 3 afterwards.*/
/*                                                                      */
/* Credit is based on how unpredictable the timings are.  A small linear */
/* predictor (each interval from the previous four, plus a constant) is  */
/* fitted by least squares on the first half of the run; only the        */
/* second half's prediction errors earn credit, so nothing is credited   */
/* that the model was shown.  This copes with real drives: a            */
/* phase-locked floppy motor makes successive revolution times          */
/* alternate (each interval is the difference of two independent        */
/* jitters), which the predictor absorbs, while a smooth deterministic   */
/* pattern such as two crystals beating is predicted almost exactly.    */
/* The errors, rounded to whole timer ticks, then get a                 */
/* most-common-value min-entropy bound (NIST SP 800-90B 6.3.1, 99%      */
/* upper bound on p) and four health checks:                            */
/*   - median interval physically plausible (one floppy revolution is   */
/*     200 ms at 300 rpm, 167 ms at 360 rpm; an emulator's is not)      */
/*   - error spread at least 4 ticks (3.4 us)                           */
/*   - no run of 21 identical errors                                    */
/*   - lag-1 autocorrelation of the errors within +/-0.35               */
/* Credit is capped by the limits below.  The floppy cap is about half  */
/* what a real 486 with a 3.5" drive measured (3.85 bits/revolution).   */
/* ------------------------------------------------------------------ */

#define HW_FLOPPY_CAP  2.0         /* bits per revolution */
#define HW_HD_CAP      1.0         /* bits per access (provisional) */
#define HW_HD_PER_MIN  100.0       /* Davis et al.: >= 100 bits/minute */
#define HW_NEED        256
#define HW_FLOPPY_MIN  150000.0    /* plausible median interval, us */
#define HW_FLOPPY_MAX  220000.0
#define HW_HD_MIN      3000.0
#define HW_HD_MAX      250000.0
#define HW_MAXREVS     600
#define HW_CLOCKS      2048
#define HW_ARP         4           /* predictor order */
#define HW_MINSD       4.0         /* ticks */
#define HW_MAXAC       0.35

#if ULONG_MAX > 0xFFFFFFFFUL
typedef int s32;
#else
typedef long s32;
#endif

typedef struct {
    u16 total;          /* timestamps */
    u16 n;              /* prediction errors assessed (second half) */
    double h;           /* min-entropy per error, uncapped */
    double sd;          /* error standard deviation, ticks */
    u16 maxrun;         /* longest run of identical errors */
    double ac1;         /* lag-1 autocorrelation of the errors */
    double mean_us;     /* mean interval */
    double med_us;      /* median interval */
    double credit;      /* bits credited */
    const char *why;    /* reason for zero credit, or NULL */
} HWSTAT;

static void far_wipe(void far *p, u32 n)
{
    u8 far *q = (u8 far *)p;
    while (n--) *q++ = 0;
}

/* Shell sort: no recursion and no extra memory.  Under Turbo C, qsort on
   the clock's timings (thousands of near-equal values, with the near
   heap nearly full) ended in "Abnormal program termination". */
static void sort_s32(s32 *v, u16 n)
{
    static const u16 gaps[] = { 1750, 701, 301, 132, 57, 23, 10, 4, 1 };
    u16 g, i, j, k;
    s32 x;
    for (k = 0; k < sizeof gaps / sizeof gaps[0]; k++) {
        g = gaps[k];
        for (i = g; i < n; i++) {
            x = v[i];
            for (j = i; j >= g && v[j - g] > x; j = (u16)(j - g)) v[j] = v[j - g];
            v[j] = x;
        }
    }
}

static double iv_at(const u32 far *t, u16 j) { return (double)(u32)(t[j + 1] - t[j]); }

/* Solve A x = b in place (k <= 5) by Gaussian elimination with partial
   pivoting; the answer is left in b.  Returns 0 if A is singular. */
static int solve5(double A[5][5], double *b, int k)
{
    int i, j, r, p;
    double f, tmp;
    for (i = 0; i < k; i++) {
        p = i;
        for (r = i + 1; r < k; r++) if (fabs(A[r][i]) > fabs(A[p][i])) p = r;
        if (fabs(A[p][i]) < 1e-9) return 0;
        if (p != i) {
            for (j = 0; j < k; j++) { tmp = A[i][j]; A[i][j] = A[p][j]; A[p][j] = tmp; }
            tmp = b[i]; b[i] = b[p]; b[p] = tmp;
        }
        for (r = i + 1; r < k; r++) {
            f = A[r][i] / A[i][i];
            for (j = i; j < k; j++) A[r][j] -= f * A[i][j];
            b[r] -= f * b[i];
        }
    }
    for (i = k - 1; i >= 0; i--) {
        for (j = i + 1; j < k; j++) b[i] -= A[i][j] * b[j];
        b[i] /= A[i][i];
    }
    return 1;
}

/* Assess n consecutive timestamps (1.193182 MHz ticks).  cap: bits per
   error; per_min: bits per minute of sampling (0 = no limit); lo_us..hi_us:
   plausible median interval. */
static void hw_assess(const u32 far *t, u16 n, double cap, double per_min,
                      double lo_us, double hi_us, HWSTAT *st)
{
    double A[5][5], b[5], x[5], c, y, e, mean, num, den, p, pu, per, minutes;
    s32 *r;
    u16 ni, half, j, mm, run, best;
    int q, k;

    memset(st, 0, sizeof *st);
    st->total = n;
    if (n < 30) { st->why = n ? "too few samples" : "not available"; return; }
    ni = (u16)(n - 1);
    r = (s32 *)malloc(ni * sizeof(s32));
    if (!r) { st->why = "out of memory"; return; }
    st->mean_us = (double)(u32)(t[n - 1] - t[0]) / ni / 1.193182;
    for (j = 0; j < ni; j++) r[j] = (s32)(u32)(t[j + 1] - t[j]);
    sort_s32(r, ni);
    st->med_us = (double)r[ni / 2] / 1.193182;

    /* fit the predictor on the first half */
    half = (u16)(ni / 2);
    for (c = 0, j = 0; j < half; j++) c += iv_at(t, j);
    c /= half;
    memset(A, 0, sizeof A); memset(b, 0, sizeof b);
    for (j = HW_ARP; j < half; j++) {
        for (q = 0; q < HW_ARP; q++) x[q] = iv_at(t, (u16)(j - 1 - q)) - c;
        x[HW_ARP] = 1.0;
        y = iv_at(t, j) - c;
        for (q = 0; q <= HW_ARP; q++) {
            for (k = 0; k <= HW_ARP; k++) A[q][k] += x[q] * x[k];
            b[q] += x[q] * y;
        }
    }
    if (!solve5(A, b, HW_ARP + 1)) memset(b, 0, sizeof b);

    /* prediction errors on the second half, in whole ticks */
    for (mm = 0, j = half; j < ni; j++) {
        e = iv_at(t, j) - c - b[HW_ARP];
        for (q = 0; q < HW_ARP; q++) e -= b[q] * (iv_at(t, (u16)(j - 1 - q)) - c);
        r[mm++] = (s32)floor(e + 0.5);
    }
    st->n = mm;
    for (mean = 0, j = 0; j < mm; j++) mean += r[j];
    mean /= mm;
    for (num = den = 0, j = 0; j < mm; j++) {
        den += (r[j] - mean) * (r[j] - mean);
        if (j + 1 < mm) num += (r[j] - mean) * (r[j + 1] - mean);
    }
    st->sd = sqrt(den / mm);
    st->ac1 = den > 0 ? num / den : 0;
    for (st->maxrun = run = 1, j = 1; j < mm; j++) {
        run = (u16)((r[j] == r[j - 1]) ? run + 1 : 1);
        if (run > st->maxrun) st->maxrun = run;
    }
    sort_s32(r, mm);
    for (best = run = 1, j = 1; j < mm; j++) {
        run = (u16)((r[j] == r[j - 1]) ? run + 1 : 1);
        if (run > best) best = run;
    }
    p = (double)best / mm;
    pu = p + 2.576 * sqrt(p * (1.0 - p) / (mm - 1));
    if (pu > 1.0) pu = 1.0;
    st->h = -log(pu) / log(2.0);
    wipe(r, (u16)(ni * sizeof(s32)));
    free(r);

    if (st->med_us < lo_us)
        st->why = "too fast for a mechanical disk (drive cache, or emulator)";
    else if (st->med_us > hi_us)
        st->why = "too slow for a mechanical disk (emulator?)";
    else if (st->maxrun >= 21)
        st->why = "identical timings repeat (stuck, or an emulator)";
    else if (st->sd < HW_MINSD)
        st->why = "too regular: the timings are predictable";
    else if (st->ac1 > HW_MAXAC || st->ac1 < -HW_MAXAC)
        st->why = "timings follow a pattern (predictable)";
    if (st->why) return;
    per = st->h < cap ? st->h : cap;
    st->credit = per * mm;
    minutes = (double)(u32)(t[n - 1] - t[0]) / 1193182.0 / 60.0;
    if (per_min > 0 && st->credit > per_min * minutes) st->credit = per_min * minutes;
}

static u8 DMABUF[1024];

#ifdef __TURBOC__
static void pit_mode2(void)
{
    disable();
    outportb(0x43, 0x34); outportb(0x40, 0); outportb(0x40, 0);
    enable();
}
static void pit_mode3(void)
{
    disable();
    outportb(0x43, 0x36); outportb(0x40, 0); outportb(0x40, 0);
    enable();
}
/* 32-bit time in 1.193182 MHz ticks (PIT must be in mode 2).  If the
   timer interrupt is pending but not yet counted, count it. */
static u32 hrt(void)
{
    u16 lo, hi, v;
    u32 t;
    u8 irr;
    disable();
    outportb(0x43, 0x00);
    lo = inportb(0x40); hi = inportb(0x40);
    t = *(unsigned long far *)MK_FP(0x40, 0x6C);
    outportb(0x20, 0x0A);
    irr = inportb(0x20);
    enable();
    v = (u16)((hi << 8) | lo);
    if ((irr & 1) && v > 0x8000U) t++;
    return (t << 16) + (u16)(0U - v);
}
static int rtc_reg(u8 reg)
{
    int v;
    disable();
    outportb(0x70, reg);
    v = inportb(0x71);
    enable();
    return v;
}
/* A 512-byte buffer that does not cross a 64 KB DMA boundary. */
static u8 *dma_buf(void)
{
    struct SREGS sr;
    u32 phys;
    unsigned in64;
    segread(&sr);
    phys = ((u32)sr.ds << 4) + (unsigned)DMABUF;
    in64 = (unsigned)(phys & 0xFFFFUL);
    if (in64 > 0xFE00U) return DMABUF + (unsigned)(0x10000UL - in64);
    return DMABUF;
}
/* Disk changes.  On an AT-class floppy drive, opening the door sets a
   "disk changed" line that stays set until the next seek.  DOS relies
   on it: when it is clear, DOS assumes the disk is the one it last saw
   and trusts its cached FAT and directory.  QBOOK's own INT 13h reads
   seek, so they would clear the line before DOS ever saw it, and the
   next DOS write could go to the new disk using the old disk's FAT.
   So before timing a floppy, flush DOS's buffers and make DOS look at
   the drive (get free space), which consumes any pending change the
   proper way.  After that, a "disk changed" answer (06h) to one of
   our reads means the disk really was swapped while we were timing
   it: g_disk_changed is set, and GEN and SAMPLE then write nothing. */
static int g_disk_changed;
static void dos_touch(u8 drive)
{
    union REGS r;
    r.h.ah = 0x0D; intdos(&r, &r);               /* flush DOS buffers */
    r.h.ah = 0x36; r.h.dl = (u8)(drive + 1);     /* media check, FAT read */
    intdos(&r, &r);                              /* errors fail quietly */
}
static void dos_flush(void)
{
    union REGS r;
    r.h.ah = 0x0D; intdos(&r, &r);
}
static int bios_read(u8 drive, u16 cyl, u8 head, u8 sec)
{
    union REGS r;
    struct SREGS sr;
    u8 *b = dma_buf();
    segread(&sr);
    sr.es = sr.ds;
    r.h.ah = 0x02; r.h.al = 1;
    r.h.ch = (u8)cyl;
    r.h.cl = (u8)((sec & 0x3F) | ((cyl >> 2) & 0xC0));
    r.h.dh = head; r.h.dl = drive;
    r.x.bx = (unsigned)b;
    int86x(0x13, &r, &r, &sr);
    if (r.x.cflag && r.h.ah == 0x06 && drive < 0x80) g_disk_changed = 1;
    return r.x.cflag ? (r.h.ah ? r.h.ah : 0xFF) : 0;
}
static void bios_reset(u8 drive)
{
    union REGS r;
    r.h.ah = 0x00; r.h.dl = drive;
    int86(0x13, &r, &r);
}
static int hd_present(u16 *maxcyl)
{
    union REGS r;
    struct SREGS sr;
    segread(&sr);
    r.h.ah = 0x08; r.h.dl = 0x80;
    int86x(0x13, &r, &r, &sr);
    if (r.x.cflag || r.h.dl == 0) return 0;
    *maxcyl = (u16)(r.h.ch | ((u16)(r.h.cl & 0xC0) << 2));
    return 1;
}
static void bios_date(char *out)
{
    int i;
    for (i = 0; i < 8; i++) out[i] = *(char far *)MK_FP(0xF000, 0xFFF5 + i);
    out[8] = 0;
}
#else
/* Host build: no PC hardware.  QBOOK_HOST_DISK selects a stand-in for
   testing: "jitter" (real sleep timing), "constant" (perfectly regular,
   like an emulator) or unset (no drives). */
static u32 g_fake = 0;
static int host_disk(void)
{
    const char *e = getenv("QBOOK_HOST_DISK");
    if (!e) return 0;
    return streqi(e, "jitter") ? 1 : (streqi(e, "constant") ? 2 : 0);
}
static void pit_mode2(void) { }
static void pit_mode3(void) { }
static u32 hrt(void)
{
    struct timespec ts;
    if (host_disk() == 2) return g_fake;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (u32)((double)ts.tv_sec * 1193182.0 + (double)ts.tv_nsec * 0.001193182);
}
static int rtc_reg(u8 reg) { (void)reg; return 0; }
static int bios_read(u8 drive, u16 cyl, u8 head, u8 sec)
{
    struct timespec ts;
    (void)cyl; (void)head; (void)sec;
    if (drive >= 0x80 || host_disk() == 0) return 0x80;
    if (host_disk() == 2) { g_fake += 238636UL; return 0; }
    ts.tv_sec = 0; ts.tv_nsec = 199000000L;      /* about one revolution */
    nanosleep(&ts, NULL);
    return 0;
}
static void bios_reset(u8 drive) { (void)drive; }
static int g_disk_changed;
static void dos_touch(u8 drive) { (void)drive; }
static void dos_flush(void) { }
static int hd_present(u16 *maxcyl) { *maxcyl = 0; return 0; }
static void bios_date(char *out) { strcpy(out, "host    "); }
#endif

/* PIT reading at each RTC periodic tick.  Returns the count collected
   (0 if the RTC periodic rate is off or the flag never appears). */
static u16 sample_clock(u16 far *c, u16 n)
{
    u16 i;
    u32 loops;
    if ((rtc_reg(0x0A) & 0x0F) == 0) return 0;
    rtc_reg(0x0C);                               /* clear the flags */
    for (i = 0; i < n && !g_break; i++) {
        loops = 0;
        while (!(rtc_reg(0x0C) & 0x40))
            if (++loops > 200000UL) return i;
        c[i] = (u16)(hrt() & 0xFFFFU);
    }
    return i;
}

/* Hard disk: a new track on every read, alternating ends and working
   inwards (0, max, 1, max-1, ...), so the drive's own cache can never
   answer.  The seek distance shrinks steadily, which the predictor
   absorbs.  Wraps round after half the disk. */
static u16 hd_cyl(u16 i, u16 maxcyl)
{
    u16 half = (u16)(maxcyl / 2 + 1), k = (u16)((i / 2) % half);
    return (i & 1) ? (u16)(maxcyl - k) : k;
}

/* Time n consecutive single-sector reads.  Floppy: always track 0
   sector 1, so each gap is one revolution.  stop (may be NULL) is asked
   every 16 reads whether enough has been gathered.  Returns timestamps
   collected. */
static u16 sample_disk(u8 drive, u16 maxcyl, u32 far *t, u16 n,
                       int (*stop)(const u32 far *, u16))
{
    u16 i;
    int e = 1, tries;
    if (drive < 0x80) dos_touch(drive);          /* let DOS see any change */
    for (tries = 0; tries < 3 && e; tries++) {   /* spin up */
        e = bios_read(drive, 0, 0, 1);
        if (e) bios_reset(drive);
    }
    if (e || g_disk_changed) { dos_flush(); return 0; }
    for (i = 0; i < n && !g_break; i++) {
        if (bios_read(drive, (drive & 0x80) ? hd_cyl(i, maxcyl) : 0, 0, 1)) break;
        t[i] = hrt();
        if (stop && i > 16 && (i & 15) == 0 && stop(t, (u16)(i + 1))) { i++; break; }
    }
    wipe(DMABUF, sizeof DMABUF);
    if (drive < 0x80) dos_flush();
    return g_disk_changed ? 0 : i;
}

static void disk_changed_msg(u8 fdrive)
{
    printf("\nThe disk in %c: was changed while QBOOK was timing it, so nothing\n"
           "has been written.  Open and close the drive door before using that\n"
           "disk, so that DOS notices the change, then start again.\n", 'A' + fdrive);
}

static double g_hd_credit;           /* used by the floppy stop test */

static int floppy_enough(const u32 far *t, u16 n)
{
    HWSTAT st;
    hw_assess(t, n, HW_FLOPPY_CAP, 0, HW_FLOPPY_MIN, HW_FLOPPY_MAX, &st);
    printf("\r  floppy: %u revolutions, %.0f bits credited   ", n, st.credit);
    fflush(stdout);
    if (n >= 64 && (st.med_us < HW_FLOPPY_MIN || st.med_us > HW_FLOPPY_MAX ||
                    st.maxrun >= 21 || st.sd < HW_MINSD))
        return 1;                                    /* hopeless: stop */
    return st.credit + g_hd_credit >= HW_NEED;
}

static void hw_report(const char *name, HWSTAT *st)
{
    if (st->why && st->med_us > 0)
        printf("  %-6s %4u samples, median %.3f ms, jitter %.1f: no credit,\n"
               "         %s\n", name, st->total, st->med_us / 1000.0, st->sd, st->why);
    else if (st->why)
        printf("  %-6s %4u samples: no credit, %s\n", name, st->total, st->why);
    else
        printf("  %-6s %4u samples, median %.1f ms, jitter %.1f, ac %+.2f,\n"
               "         %.2f bits/sample measured, %.0f bits credited\n",
               name, st->total, st->med_us / 1000.0, st->sd, st->ac1, st->h, st->credit);
}

/* The hidden leg of GEN.  Mixes every timing into pool and returns the
   bits credited; fills rec[0..5] with floppy, disk and clock figures. */
static u16 hw_leg(SPONGE *pool, u8 fdrive, u8 *rec)
{
    u32 *t;
    u16 *c, n, maxcyl, i;
    HWSTAT sf, sh;
    u8 b[4];

    t = (u32 *)malloc(HW_MAXREVS * sizeof(u32));
    c = (u16 *)malloc(HW_CLOCKS * sizeof(u16));
    if (!t || !c) { free(t); free(c); printf("Not enough memory.\n"); return 0; }
    printf("Measuring hardware timing. Nothing measured here is shown or typed.\n");
    printf("Leave a formatted disk in drive %c: and do not touch the keyboard.\n", 'A' + fdrive);
    pit_mode2();

    n = sample_clock(c, HW_CLOCKS);              /* mixed in, no credit */
    for (i = 0; i < n; i++) { put_u16(b, c[i]); sp_absorb(pool, b, 2); }
    put_u16(rec + 4, n);

    g_hd_credit = 0;
    memset(&sh, 0, sizeof sh);
    sh.why = "not fitted";
    if (hd_present(&maxcyl)) {
        printf("  hard disk: timing 300 accesses...\n");
        n = sample_disk(0x80, maxcyl, t, 300, NULL);
        for (i = 0; i < n; i++) { put_u32(b, t[i]); sp_absorb(pool, b, 4); }
        hw_assess(t, n, HW_HD_CAP, HW_HD_PER_MIN, HW_HD_MIN, HW_HD_MAX, &sh);
        g_hd_credit = sh.credit;
    }

    n = sample_disk(fdrive, 0, t, HW_MAXREVS, floppy_enough);
    for (i = 0; i < n; i++) { put_u32(b, t[i]); sp_absorb(pool, b, 4); }
    hw_assess(t, n, HW_FLOPPY_CAP, 0, HW_FLOPPY_MIN, HW_FLOPPY_MAX, &sf);
    pit_mode3();
    printf("\n");
    if (!n) sf.why = g_disk_changed ? "the disk was changed during timing"
                            : "no readable disk in the drive";
    hw_report("floppy", &sf);
    if (sh.total || strcmp(sh.why ? sh.why : "", "not fitted")) hw_report("disk", &sh);

    put_u16(rec, (u16)sf.credit);
    put_u16(rec + 2, (u16)sh.credit);
    wipe(t, HW_MAXREVS * sizeof(u32)); wipe(c, HW_CLOCKS * sizeof(u16));
    free(t); free(c);
    return (u16)(sf.credit + sh.credit);
}

/* Print QBOOK's own assessment of a set of raw timings (SAMPLE, ASSESS). */
static void sample_report(const u16 far *c, u16 nc, const u32 far *th, u16 nh,
                          int hd_fitted, const u32 far *tf, u16 nf)
{
    HWSTAT st;
    u32 far *ct, acc;
    u16 i, m;

    printf("Results (credit uses QBOOK's current limits):\n");
    m = nc > 4000 ? 4000 : nc;          /* the clock, as cumulative ticks */
    ct = m ? (u32 far *)FARALLOC((u32)m * sizeof(u32)) : NULL;
    if (ct) {
        for (acc = 0, i = 0; i < m; i++) {
            if (i) acc += (u32)((c[i] - c[i - 1]) & 0xFFFFU);
            ct[i] = acc;
        }
        hw_assess(ct, m, 0.0, 0, 0.0, 1e12, &st);
        if (!st.why) st.why = "never credited (predictable beat)";
        printf("  clock  %4u samples, jitter %.1f, ac %+.2f, %.2f bits/sample:\n"
               "         %s\n", nc, st.sd, st.ac1, st.h, st.why);
        FARFREE(ct);
    } else printf("  clock  not available (RTC periodic flag not seen)\n");
    hw_assess(th, nh, HW_HD_CAP, HW_HD_PER_MIN, HW_HD_MIN, HW_HD_MAX, &st);
    if (!nh) st.why = hd_fitted ? "read failed" : "not fitted";
    hw_report("disk", &st);
    hw_assess(tf, nf, HW_FLOPPY_CAP, 0, HW_FLOPPY_MIN, HW_FLOPPY_MAX, &st);
    if (!nf) st.why = "no readable disk in the drive";
    hw_report("floppy", &st);
}

/* QBOOK SAMPLE: record raw timings for analysis.  These numbers are
   never used to make a book, so writing them out is safe. */
static int cmd_sample(const char *outp, u8 fdrive, u16 revs)
{
    u16 far *c;
    u32 far *tf, far *th;
    u16 nc = 0, nf = 0, nh = 0, maxcyl = 0, i;
    int fitted;
    FILE *f;
    char date[9];

    if (file_exists(outp)) { printf("%s already exists.\n", outp); return 1; }
    c = (u16 far *)FARALLOC(16384UL * sizeof(u16));
    tf = (u32 far *)FARALLOC((u32)revs * sizeof(u32));
    th = (u32 far *)FARALLOC(400UL * sizeof(u32));
    if (!c || !tf || !th) { printf("Not enough memory.\n"); return 1; }
    bios_date(date);
    printf("QBOOK SAMPLE: about %u seconds. Leave a formatted disk in %c:\n",
           (unsigned)(16 + 10 + (u32)revs / 5), 'A' + fdrive);
    printf("and do not touch the keyboard. These timings are never used for a book.\n");
    pit_mode2();
    printf("  clock (PIT at each RTC tick)...\n");
    nc = sample_clock(c, 16384U);
    fitted = hd_present(&maxcyl);
    if (fitted) {
        printf("  hard disk (400 accesses, a new track each time)...\n");
        nh = sample_disk(0x80, maxcyl, th, 400, NULL);
    }
    printf("  floppy %c: (%u revolutions)...\n", 'A' + fdrive, revs);
    nf = sample_disk(fdrive, 0, tf, revs, NULL);
    pit_mode3();
    if (g_disk_changed) {
        disk_changed_msg(fdrive);
        far_wipe(c, 16384UL * sizeof(u16));
        FARFREE(c); FARFREE(tf); FARFREE(th);
        return 1;
    }

    f = fopen(outp, "w");
    if (!f) { printf("Cannot create %s\n", outp); return 1; }
    fprintf(f, "QBOOK-SAMPLE 2\nBIOSDATE %s\nUNITS 1193182\n", date);
    fprintf(f, "CLOCK %u\n", nc);
    for (i = 0; i < nc; i++) fprintf(f, "%u\n", c[i]);
    fprintf(f, "DISK %u %u\n", nh, maxcyl);
    for (i = 0; i < nh; i++) fprintf(f, "%lu\n", (unsigned long)th[i]);
    fprintf(f, "FLOPPY %u %c\n", nf, 'A' + fdrive);
    for (i = 0; i < nf; i++) fprintf(f, "%lu\n", (unsigned long)tf[i]);
    fprintf(f, "END\n");
    if (fclose(f) != 0) printf("Error writing %s\n", outp);

    sample_report(c, nc, th, nh, fitted, tf, nf);
    printf("Raw timings written to %s. Send it back for analysis.\n", outp);
    far_wipe(c, 16384UL * sizeof(u16));
    FARFREE(c); FARFREE(tf); FARFREE(th);
    return 0;
}

/* QBOOK ASSESS: re-run QBOOK's assessment on a SAMPLE file, so old
   samples can be re-scored by a newer QBOOK. */
static int cmd_assess(const char *inp)
{
    FILE *f;
    char w[16];
    unsigned long v, cnt, extra;
    u16 far *c;
    u32 far *tf, far *th;
    u16 nc = 0, nf = 0, nh = 0;
    int fitted = 0;

    f = fopen(inp, "r");
    if (!f) { printf("Cannot open %s\n", inp); return 1; }
    c = (u16 far *)FARALLOC(16384UL * sizeof(u16));
    tf = (u32 far *)FARALLOC(4000UL * sizeof(u32));
    th = (u32 far *)FARALLOC(4000UL * sizeof(u32));
    if (!c || !tf || !th) { printf("Not enough memory.\n"); fclose(f); return 1; }
    if (fscanf(f, "%15s", w) != 1 || strcmp(w, "QBOOK-SAMPLE") != 0) {
        printf("%s is not a QBOOK SAMPLE file.\n", inp); fclose(f); return 1;
    }
    while (fscanf(f, "%15s", w) == 1) {
        if (!strcmp(w, "CLOCK") && fscanf(f, "%lu", &cnt) == 1) {
            for (; cnt; cnt--) if (fscanf(f, "%lu", &v) == 1 && nc < 16384U) c[nc++] = (u16)v;
        } else if (!strcmp(w, "DISK") && fscanf(f, "%lu %lu", &cnt, &extra) == 2) {
            fitted = cnt > 0;
            for (; cnt; cnt--) if (fscanf(f, "%lu", &v) == 1 && nh < 4000) th[nh++] = (u32)v;
        } else if (!strcmp(w, "FLOPPY") && fscanf(f, "%lu %15s", &cnt, w) == 2) {
            for (; cnt; cnt--) if (fscanf(f, "%lu", &v) == 1 && nf < 4000) tf[nf++] = (u32)v;
        } else if (!strcmp(w, "END")) break;
    }
    fclose(f);
    printf("%s:\n", inp);
    sample_report(c, nc, th, nh, fitted, tf, nf);
    FARFREE(c); FARFREE(tf); FARFREE(th);
    return 0;
}

/* ------------------------------------------------------------------ */
/* GEN                                                                  */
/* ------------------------------------------------------------------ */

static int file_exists(const char *p)
{
    FILE *f = fopen(p, "rb");
    if (f) { fclose(f); return 1; }
    return 0;
}

static void bar(u16 have, u16 need)
{
    int i, n = (int)((u32)have * 40 / need);
    printf("\r  [");
    for (i = 0; i < 40; i++) putchar(i < n ? '#' : '.');
    printf("] %3u%%", (u16)((u32)have * 100 / need));
    fflush(stdout);
}

static u8 g_lastkey[14];        /* timing + code of the latest keystroke */

/* Dice entry key map.  For every roll the screen shows which of six keys
   stands for each face, freshly shuffled, so a recording of the keyboard
   alone does not reveal the rolls.  The shuffle comes from its own
   sponge, fed with the previous map state, the last keystroke's timing
   (PIT phase and polling jitter, which a keyboard eavesdropper cannot
   see), the clocks and the previous decoded roll. */
static const char MAPKEYS[] = "ASDJKL";

static void dice_map(u8 *mapstate, u8 *map, u8 lastface)
{
    SPONGE m;
    u8 b, t;
    int i, j, lim;
    sp_init(&m);
    sp_absorb_str(&m, "QBOOK-MAP");
    sp_absorb(&m, mapstate, 32);
    sp_absorb(&m, g_lastkey, 14);
    sp_absorb(&m, &lastface, 1);
    absorb_clocks(&m);
    sp_final(&m, PAD_SHAKE);
    sp_squeeze(&m, mapstate, 32);
    for (i = 0; i < 6; i++) map[i] = (u8)MAPKEYS[i];
    for (i = 5; i > 0; i--) {                   /* Fisher-Yates, no bias */
        lim = 256 - (256 % (i + 1));
        do sp_squeeze(&m, &b, 1); while (b >= lim);
        j = b % (i + 1);
        t = map[i]; map[i] = map[j]; map[j] = t;
    }
    wipe(&m, sizeof m);
}

/* Wait for one key while folding PIT readings; absorb everything.
   Returns the BIOS key code; sets *esc if it was the Esc key and *waited
   if we were actually polling when it arrived. */
static u16 collect_key(SPONGE *pool, int *esc, int *waited)
{
    u32 spins = 0;
    u16 fold = 0, k;
    u8 b[12];
    while (!key_ready()) {
        spins++;
        fold = (u16)(((fold << 3) | (fold >> 13)) ^ pit_read());
    }
    put_u16(b, pit_read());
    put_u32(b + 2, spins);
    put_u16(b + 6, fold);
    put_u32(b + 8, bios_ticks());
    k = key_get();
    sp_absorb(pool, b, 12);
    memcpy(g_lastkey, b, 12);
    put_u16(b, k);
    sp_absorb(pool, b, 2);
    memcpy(g_lastkey + 12, b, 2);
    *esc = ((k & 0xFF) == 27);
    *waited = (spins > 0);
    return k;
}

static int cmd_gen(const char *name, u16 pages, int dice, int waive)
{
    static SPONGE pool;
    char pa[80], pb[80];
    FILE *fa, *fb;
    u8 ha[HDR_LEN], hb[HDR_LEN], leaf[32], key[KEY_LEN];
    static SPONGE fps;
    u16 i, have, need, last = 0, k, start;
    int err = 0, esc = 0, waited = 0, rc = 1, ea, eb;
    u8 mapstate[32], map[6], face = 0, hwrec[6], fdrive;
    u16 hwbits;
    char line[48];
    u16 cnt[6], run = 0, maxrun = 0, prev = 0, d;

    /* Keep any drive/directory, cut the file part to 8 chars, drop extension. */
    if (strlen(name) > 64) { printf("Codebook path too long.\n"); goto out; }
    strcpy(pa, name);
    start = 0;
    for (i = 0; pa[i]; i++)
        if (pa[i] == '\\' || pa[i] == '/' || pa[i] == ':') start = i + 1;
    for (i = start; pa[i] && pa[i] != '.' && i - start < 8; i++) ;
    pa[i] = 0;
    if (i == start) { printf("Bad codebook name.\n"); goto out; }
    strcpy(pb, pa);
    strcat(pa, ".QBA");
    strcat(pb, ".QBB");
    if (file_exists(pa) || file_exists(pb)) {
        printf("%s or %s already exists. Not overwriting a codebook.\n", pa, pb);
        goto out;
    }
    if (pages & 1) pages++;

    memset(cnt, 0, sizeof cnt);
    sp_init(&pool);
    sp_absorb_str(&pool, "QBOOK-POOL");
    absorb_clocks(&pool);

    /* Leg 1: hardware timing, which never passes through the keyboard or
       the screen.  It must reach HW_NEED bits on its own. */
    memset(hwrec, 0, sizeof hwrec);
    fdrive = (u8)((name[0] && name[1] == ':' && (name[0] | 0x20) == 'b') ? 1 : 0);
    hwbits = hw_leg(&pool, fdrive, hwrec);
    if (g_disk_changed) {                /* even with /X: DOS's view is stale */
        disk_changed_msg(fdrive);
        wipe(&pool, sizeof pool);
        goto out;
    }
    if (hwbits < HW_NEED) {
        if (!waive) {
            printf("Only %u bits of hardware entropy (%u needed). No codebook made.\n",
                   hwbits, HW_NEED);
            printf("Put a formatted disk in %c: and try again. On a machine that cannot\n",
                   'A' + fdrive);
            printf("provide it (an emulator, say), /X makes the book from the dice or\n");
            printf("keys alone, and INFO will show that it was made that way.\n");
            wipe(&pool, sizeof pool);
            goto out;
        }
        printf("WARNING: /X given - making this book with only %u bits of hardware\n", hwbits);
        printf("entropy. Anyone who recorded your keyboard and screen can rebuild it.\n");
    } else {
        printf("Hardware leg: %u bits. Now the second, independent leg.\n", hwbits);
    }

    /* Leg 2: dice or keystroke timing. */
    if (dice) {
        need = 100;
        memset(mapstate, 0, 32);
        absorb_clocks(&pool);
        memset(g_lastkey, 0, sizeof g_lastkey);
        put_u16(g_lastkey, pit_read());
        put_u32(g_lastkey + 2, bios_ticks());
        put_u32(g_lastkey + 6, (u32)time(NULL));
        dice_map(mapstate, map, 0);
        disp_begin();
        disp_clear();
        disp_text(1, "QBOOK GEN - dice entry");
        disp_text(10, "Press the key shown beside the");
        disp_text(11, "number you rolled.");
        disp_text(14, "Esc aborts. Other keys are ignored.");
    } else {
        need = 128;
        printf("Type random keys at an irregular pace until the bar fills.\n");
        printf("Timing matters more than which keys. Esc aborts.\n");
        printf("WARNING: someone picking up your keyboard's radio emissions\n");
        printf("(TEMPEST) can time your keystrokes and weaken this book.\n");
        printf("If that is a threat, use /D with real dice instead.\n");
    }
    have = 0;
    if (!dice) bar(have, need);
    while (have < need) {
        if (dice) {
            sprintf(line, "Roll %u of %u", have + 1, need);
            disp_text(4, line);
            sprintf(line, "1:%c  2:%c  3:%c  4:%c  5:%c  6:%c",
                    map[0], map[1], map[2], map[3], map[4], map[5]);
            disp_text(7, line);
        }
        k = collect_key(&pool, &esc, &waited);
        if (esc || g_break) {
            if (dice) disp_end();
            printf("\nAborted.\n");
            wipe(&pool, sizeof pool); wipe(map, 6); wipe(mapstate, 32); wipe(line, sizeof line);
            kbd_scrub(); goto out;
        }
        if (dice) {
            d = (u16)((k & 0xFF) >= 'a' ? (k & 0xFF) - 32 : (k & 0xFF));
            for (i = 0; i < 6 && map[i] != d; i++) ;
            if (i < 6) {                       /* face i+1 */
                d = (u16)(i + 1);
                face = (u8)d;
                sp_absorb(&pool, &face, 1);
                have++;
                cnt[i]++;
                run = (d == prev) ? run + 1 : 1;
                if (run > maxrun) maxrun = run;
                prev = d;
                dice_map(mapstate, map, face);
            }
        } else {
            /* no credit for auto-repeat, or for keys that were already
               waiting in the buffer (pasted or stuffed keys have no timing) */
            if (k != last && waited) have++;
            last = k;
            bar(have, need);
        }
    }
    if (dice) {
        disp_end();
        wipe(map, 6); wipe(mapstate, 32); wipe(line, sizeof line); face = 0;
    }
    if (dice) {
        /* A fair die gives a run of 8 identical rolls in 100 about 1 time
           in 3000, a face count over 40 or of zero essentially never.
           A held-down key or a bored typist trips these at once. */
        for (i = 0, d = 0; i < 6; i++) if (cnt[i] == 0 || cnt[i] > 40) d = 1;
        if (maxrun >= 8 || d) {
            printf("Those rolls do not look like a fair die (a run of %u identical,\n", maxrun);
            printf("or a face missing or far too common). Key held down?\n");
            printf("Nothing written. Please roll again.\n");
            wipe(&pool, sizeof pool);
            kbd_scrub();
            goto out;
        }
    }
    kbd_scrub();
    absorb_clocks(&pool);
    sp_final(&pool, PAD_SHAKE);
    printf("\nEntropy collected. Writing %u pages...\n", pages);

    memset(ha, 0, HDR_LEN);
    memcpy(ha, MAGIC, 8);
    put_u16(ha + 10, pages);
    /* Entropy record (informational, shown by INFO on both copies):
       96 floppy bits, 98 hard-disk bits, 100 clock samples, 102 bits from
       dice or keys, 104 'E', 105 flags (1 = hardware rule waived, 2 = dice) */
    memcpy(ha + 96, hwrec, 6);
    put_u16(ha + 102, (u16)(dice ? 258 : 256));
    ha[104] = 'E';
    ha[105] = (u8)((hwbits < HW_NEED ? 1 : 0) | (dice ? 2 : 0));
    ha[106] = 'K';
    if (g_sealed == 1) { ha[107] = 'X'; memcpy(ha + 108, g_exe_id, 16); }
    sp_squeeze(&pool, ha + 16, 16);              /* book ID */
    fp_start(&fps, ha);                          /* fingerprint: header part */
    memcpy(hb, ha, HDR_LEN);
    ha[8] = 'A'; hb[8] = 'B';
    sp_squeeze(&pool, ha + 64, 32);              /* per-side RNG seeds */
    sp_squeeze(&pool, hb + 64, 32);

    /* Exclusive creation: if either name has appeared since the check
       at the start, or cannot be made, nothing is overwritten, and only
       a file this run created (still empty) is removed. */
    fa = fopen_new(pa);
    fb = fa ? fopen_new(pb) : NULL;
    if (!fa || !fb) {
        printf("Cannot create %s (it exists, or the disk is full or\n"
               "write-protected). Nothing written.\n", fa ? pb : pa);
        if (fa) { fclose(fa); remove(pa); }
        wipe(&pool, sizeof pool);
        goto out;
    }
    if (setvbuf(fa, IOB_BOOK, _IOFBF, 512) != 0 ||
        setvbuf(fb, IOB_TEXT, _IOFBF, 512) != 0) err = 1;
    if (fwrite(ha, 1, HDR_LEN, fa) != HDR_LEN) err = 1;
    if (fwrite(hb, 1, HDR_LEN, fb) != HDR_LEN) err = 1;
    for (i = 0; i < pages && !err; i++) {
        if (fputc(0, fa) == EOF || fputc(0, fb) == EOF) err = 1;
    }
    for (i = 0; i < pages && !err; i++) {
        sp_squeeze(&pool, key, KEY_LEN);
        page_leaf(ha + 16, i, key, leaf);
        sp_absorb(&fps, leaf, 32);
        if (fwrite(key, 1, KEY_LEN, fa) != KEY_LEN) err = 1;
        if (fwrite(key, 1, KEY_LEN, fb) != KEY_LEN) err = 1;
        if (i % 50 == 0) bar(i, pages);
    }
    sp_final(&fps, PAD_SHA3);                    /* fingerprint over every key */
    sp_squeeze(&fps, ha + 32, 32);
    memcpy(hb + 32, ha + 32, 32);
    if (!err) {
        if (fseek(fa, 32L, SEEK_SET) != 0 || fseek(fb, 32L, SEEK_SET) != 0) err = 1;
        else if (fwrite(ha + 32, 1, 32, fa) != 32 || fwrite(hb + 32, 1, 32, fb) != 32) err = 1;
    }
    if (!err) bar(pages, pages);
    if (!err && (disk_commit(fa) || disk_commit(fb))) err = 1;
    if (sclose(fa, IOB_BOOK) != 0) err = 1;
    if (sclose(fb, IOB_TEXT) != 0) err = 1;
    wipe(key, KEY_LEN); wipe(leaf, 32); wipe(&fps, sizeof fps); wipe(&pool, sizeof pool);
    wipe(g_lastkey, sizeof g_lastkey); wipe(hwrec, sizeof hwrec);
    wipe(ha + 64, 32); wipe(hb + 64, 32);

    if (err) {
        printf("\nWrite failed (disk full?). Wiping both partial files.\n");
        ea = wipe_file(pa);
        eb = wipe_file(pb);
        if (ea || eb) {
            printf("WARNING: could not wipe %s%s%s. It holds part of a\n"
                   "codebook that must never be used: QBOOK WIPE it once the fault\n"
                   "is fixed.\n", ea ? pa : "", (ea && eb) ? " and " : "", eb ? pb : "");
        }
        goto out;
    }
    printf("\n\nCreated %s (keep) and %s (give to the other party).\n", pa, pb);
    printf("Each side can send %u messages.\n", pages / 2);
    printf("Fingerprint: "); print_fp(ha + 32, 16);
    printf("\nThis covers every key in the book. After handover, each of you runs\n"
           "QBOOK INFO on your own copy and you read the fingerprints to each other.\n");
    printf("Then QBOOK WIPE every other copy of %s, including the one\n", pb);
    printf("on the transfer disk.\n");
    rc = 0;

out:                                    /* every exit: clear working state */
    wipe(key, KEY_LEN); wipe(leaf, 32); wipe(&fps, sizeof fps); wipe(&pool, sizeof pool);
    wipe(g_lastkey, sizeof g_lastkey); wipe(hwrec, sizeof hwrec);
    wipe(ha, HDR_LEN); wipe(hb, HDR_LEN);
    wipe(mapstate, sizeof mapstate); wipe(map, sizeof map); wipe(line, sizeof line);
    wipe(cnt, sizeof cnt);
    return rc;
}

/* ------------------------------------------------------------------ */
/* WIPE                                                                 */
/*                                                                      */
/* A file is overwritten three times (00, FF, random) right out to the  */
/* end of its last cluster, so the slack after end-of-file goes too,    */
/* and each pass is committed to the disk before the next starts.  It   */
/* is then renamed to an anonymous name, cut to zero length (freeing    */
/* its clusters and clearing the size and start cluster in the         */
/* directory entry) and deleted, so UNDELETE finds an empty QBWIPEnn.$$$ */
/* ------------------------------------------------------------------ */

#define WIPE_BUF 1024
#define MAXWIPE  64
static u8 WBUF[WIPE_BUF];
static char WLIST[MAXWIPE][80];
static int prefix_len(const char *path)
{
    int i, n = 0;
    for (i = 0; path[i]; i++)
        if (path[i] == '\\' || path[i] == '/' || path[i] == ':') n = i + 1;
    return n;
}

static int wipe_file(const char *path)
{
    FILE *f;
    long size = -1, len, done, at = -1;
    u32 clus;
    u16 n, w, pass;
    SPONGE rs;
    char tmp[160];
    int err = 0, i, plen, attr = -1;

    if (strlen(path) >= 140) { printf("  %s: path too long - NOT wiped.\n", path); return 1; }
    f = fopen(path, "r+b");
#ifdef __TURBOC__
    if (!f) {                                    /* read-only? clear it, note it */
        attr = _chmod(path, 0);
        if (attr != -1 && (attr & FA_RDONLY) && _chmod(path, 1, attr & ~FA_RDONLY) != -1)
            f = fopen(path, "r+b");
        else attr = -1;
    }
#endif
    if (!f) { printf("  %s: cannot open for writing - NOT wiped.\n", path); goto keep; }
    if (is_device(f)) { fclose(f); printf("  %s: is a device, not a file.\n", path); goto keep; }
    if (setvbuf(f, NULL, _IONBF, 0) != 0 ||      /* every write goes straight to DOS */
        fseek(f, 0L, SEEK_END) != 0 || (size = ftell(f)) < 0) {
        fclose(f);
        printf("  %s: cannot find its size - NOT wiped.\n", path);
        goto keep;
    }
    clus = cluster_size(path);
    len = size;
    if (len > 0 && (len % (long)clus) != 0) {    /* out to the end of the cluster */
        if (len <= 0x7FFFFFFFL - (long)clus) len += (long)clus - (len % (long)clus);
    }

    sp_init(&rs);
    sp_absorb_str(&rs, "QBOOK-WIPE");
    absorb_clocks(&rs);
    sp_final(&rs, PAD_SHAKE);
    for (pass = 0; pass < 3 && !err; pass++) {
        if (pass < 2) memset(WBUF, pass ? 0xFF : 0x00, WIPE_BUF);
        if (fseek(f, 0L, SEEK_SET) != 0) { err = 1; break; }
        for (done = 0; done < len; done += n) {
            n = (len - done) > WIPE_BUF ? WIPE_BUF : (u16)(len - done);
            if (pass == 2) sp_squeeze(&rs, WBUF, n);
            w = (u16)fwrite(WBUF, 1, n, f);
            if (w != n) { err = 1; at = done + w; break; }
        }
        if (!err && disk_commit(f)) err = 1;
        /* Only a failure past the end of the file, after every byte of the
           file itself was written, is the slack limitation of a full disk.
           Then wipe just the file's own length.  Anything else is an error. */
        if (err && at >= size && len > size) {
            clearerr(f);
            printf("  %s: no room to wipe past end of file; wiping the file only.\n", path);
            err = 0; at = -1; len = size; pass--;
        }
    }
    if (fclose(f) != 0) err = 1;
    wipe(WBUF, WIPE_BUF);
    wipe(&rs, sizeof rs);
    if (err) {
        printf("  %s: write error - wipe incomplete, file left in place.\n", path);
        goto keep;
    }

    plen = prefix_len(path);
    strcpy(tmp, path);                       /* fall back to the real name */
    if (plen < 140) {
        for (i = 0; i < 100; i++) {
            strncpy(tmp, path, plen);
            sprintf(tmp + plen, "QBWIPE%02d.$$$", i);
            if (!file_exists(tmp)) break;
        }
        if (i == 100 || rename(path, tmp) != 0) strcpy(tmp, path);
    }
    f = fopen(tmp, "wb");                    /* truncate to zero */
    if (f) fclose(f);
    if (remove(tmp) != 0) {
        printf("  %s: overwritten, but could not be deleted (%s).\n", path, tmp);
        return 1;
    }
    return 0;

keep:                                        /* file left in place */
#ifdef __TURBOC__
    if (attr != -1) _chmod(path, 1, attr);   /* put read-only back */
#else
    (void)attr;
#endif
    return 1;
}

/* Overwrite all free space on a drive with zeros, catching anything
   an editor, COPY CON or an earlier delete left in unallocated clusters. */
static int wipe_free(const char *where)
{
    char path[96];
    FILE *f;
    u32 total = 0, x;
    u16 n, j;
    int l, why = 0, err = 0;         /* why: 1 short write, 2 error, 3 stopped, 4 size cap */
    long left;
    SPONGE rs;

    if (strlen(where) > 80) { printf("Path too long.\n"); return 1; }
    strcpy(path, where);
    l = (int)strlen(path);
    if (l > 0 && path[l - 1] != '\\' && path[l - 1] != '/' && path[l - 1] != ':')
        strcat(path, SEP);
    strcat(path, "QBFILL.$$$");
    if (file_exists(path)) {            /* never delete a file we did not make */
        printf("%s already exists, probably left by an interrupted\n"
               "WIPE /F.  Check what it is, remove it (QBOOK WIPE %s),\n"
               "then run WIPE /F again.\n", path, path);
        return 1;
    }
    f = fopen_new(path);
    if (!f) { printf("Cannot create %s\n", path); return 1; }
    setvbuf(f, NULL, _IONBF, 0);
    /* Incompressible filler (xorshift32, seeded from the clocks): zeros
       would shrink to nothing on DoubleSpace/DriveSpace/Stacker drives
       and never reach the old sectors. */
    sp_init(&rs); sp_absorb_str(&rs, "QBOOK-FILL"); absorb_clocks(&rs);
    sp_final(&rs, PAD_SHAKE); sp_squeeze(&rs, WBUF, 4); wipe(&rs, sizeof rs);
    x = get_u32(WBUF) | 1;
    g_break = 0;
    printf("Overwriting free space on %s (Ctrl-C stops safely)...\n", where);
    for (;;) {
        for (j = 0; j < WIPE_BUF; j += 4) {
            x ^= x << 13; x ^= x >> 17; x ^= x << 5;
            put_u32(WBUF + j, x);
        }
        n = (u16)fwrite(WBUF, 1, WIPE_BUF, f);
        total += n;
        if (g_break) { why = 3; break; }
        if (n != WIPE_BUF) { why = 1; break; }       /* normally: the disk is full */
        if (ferror(f)) { why = 2; break; }
        if (total >= 0x7FF00000UL) { why = 4; break; }   /* FAT file size limit */
        if ((total & 0xFFFFUL) == 0) {
            printf("\r  %lu KB", (unsigned long)(total >> 10));
            fflush(stdout);
        }
    }
    /* A short write is only "done" if the drive really has no room left
       (less than one cluster) while the filler is still there. */
    clearerr(f);
    if (disk_commit(f)) err = 1;
    left = free_bytes(path);
    if (fclose(f) != 0) err = 1;
    wipe(WBUF, WIPE_BUF);
    printf("\r  %lu KB of free space overwritten.\n", (unsigned long)(total >> 10));
    if (why == 3) printf("STOPPED EARLY: not all free space was covered.\n");
    else if (why == 4) printf("INCOMPLETE: the 2 GB file size limit was reached before the\n"
                              "drive was full; not all free space was covered.\n");
    else if (why == 2 || err) printf("INCOMPLETE: a write error stopped it; not all free space was\n"
                                     "covered.\n");
    else if (left < 0 || left >= (long)cluster_size(path))
        printf("INCOMPLETE: writing stopped with %ld bytes still free; not all free\n"
               "space was covered.\n", left);
    if (remove(path) != 0) {
        printf("WARNING: could not delete %s; the drive is still full.\n"
               "Delete it yourself (it holds only random filler).\n", path);
        return 1;
    }
    return (why == 1 && !err && left >= 0 && left < (long)cluster_size(path)) ? 0 : 1;
}

static int add_wipe(const char *p, u16 *n)
{
    if (*n >= MAXWIPE) { printf("Too many files (max %u at once).\n", MAXWIPE); return 1; }
    if (strlen(p) > 79) { printf("Path too long: %s\n", p); return 1; }
    strcpy(WLIST[(*n)++], p);
    return 0;
}

static int cmd_wipe(char **args, int nargs, int yes)
{
    u16 n = 0, i, k;
    int a, bad = 0;
#ifdef __TURBOC__
    struct ffblk ff;
    int done, plen;
    char full[80];
#endif

    for (a = 0; a < nargs; a++) {
#ifdef __TURBOC__
        if (strchr(args[a], '*') || strchr(args[a], '?')) {
            plen = prefix_len(args[a]);
            done = findfirst(args[a], &ff, 0);
            if (done) printf("No files match %s\n", args[a]);
            while (!done) {
                if (plen + strlen(ff.ff_name) < 80) {
                    strncpy(full, args[a], plen);
                    full[plen] = 0;
                    strcat(full, ff.ff_name);
                    if (add_wipe(full, &n)) return 1;
                }
                done = findnext(&ff);
            }
            continue;
        }
#endif
        if (!file_exists(args[a])) { printf("No such file: %s\n", args[a]); bad = 1; continue; }
        if (add_wipe(args[a], &n)) return 1;
    }
    if (n == 0) { printf("Nothing to wipe.\n"); return 1; }
    if (!yes) {
        printf("Securely wipe and delete %u file%s? This cannot be undone.\n", n, n == 1 ? "" : "s");
        for (i = 0; i < n && i < 10; i++) printf("  %s\n", WLIST[i]);
        if (n > 10) printf("  ...and %u more\n", n - 10);
        printf("Press Y to confirm: ");
        fflush(stdout);
        kbd_flush();
        k = key_get() & 0xFF;
        printf("%c\n", (k >= 32 && k < 127) ? k : ' ');
        if (k != 'Y' && k != 'y') { printf("Cancelled. Nothing changed.\n"); return 1; }
    }
    for (i = 0; i < n; i++) {
        printf("Wiping %s\n", WLIST[i]);
        if (wipe_file(WLIST[i])) bad = 1;
    }
    printf(bad ? "Finished, with errors.\n" : "Done.\n");
    return bad;
}

/* ------------------------------------------------------------------ */
/* ENC                                                                  */
/* ------------------------------------------------------------------ */

#define MAXTYPED 16000U

/* Take a message from the keyboard (or redirected input) straight into
   memory.  The keyboard is read through the BIOS rather than DOS line
   input, so DOSKEY never sees the text and keeps no history of it. */
/* Redraw display rows first..last of the typed buffer (lines from top). */
static void editor_rows(const u8 far *buf, u16 n, u16 top, u16 first, u16 last, u16 total)
{
    u16 k, pos, end, nxt, len;
    u8 line[81];
    pos = line_start(buf, n, (u16)g_cols, first);
    for (k = first; k <= last && k < top + TROWS; k++) {
        if (k < total) {
            end = line_end(buf, n, pos, (u16)g_cols, &nxt);
            len = 0;
            while (pos < end && len < (u16)g_cols) { if (buf[pos] != 13) line[len++] = buf[pos]; pos++; }
            if (k == total - 1 && len < (u16)g_cols) line[len++] = '_';   /* cursor */
            disp_line((int)(k - top), line, len);
            pos = nxt;
        } else {
            disp_line((int)(k - top), line, 0);
        }
    }
    wipe(line, sizeof line);
}

/* ------------------------------------------------------------------ */
/* /S: scrambled keyboard for typed messages                            */
/*                                                                      */
/* The screen shows a fixed grid of the characters you can type, each   */
/* with the key to press for it.  After every accepted key the keys     */
/* are dealt out again at random over the 36 letter and digit keys.    */
/* The key you press is then uniformly random and independent of the    */
/* character, so a recording of the keyboard alone (radio emissions,    */
/* sound, a camera on your hands, a keylogger) tells an eavesdropper    */
/* only how many keys you pressed and when.  Nothing typed is echoed;   */
/* the screen shows only the grid and a count, so the screen alone      */
/* gives nothing away either.  An attacker needs both, for every key.  */
/* Keys are matched by the character they produce, so the grid labels   */
/* match the keycaps whatever the keyboard layout.  Space, new line,    */
/* delete and the page change are in the grid too, so the keyboard     */
/* does not show where they happen.  Only Ctrl-Z and Esc are fixed.     */
/* ------------------------------------------------------------------ */

#define SK_N    36
#define SK_SPC  ' '
#define SK_RET  13
#define SK_DEL  8
#define SK_PG   1
static const char SK_KEYS[] = "abcdefghijklmnopqrstuvwxyz0123456789";
static const u8 SK_PAGE[2][SK_N] = {
    { 'A','B','C','D','E','F','G','H','I','J','K','L','M','N','O','P','Q','R',
      'S','T','U','V','W','X','Y','Z','.',',','?','\'','-','!',
      SK_SPC, SK_RET, SK_DEL, SK_PG },
    { '0','1','2','3','4','5','6','7','8','9','.',',','"',';',':','(',')','+',
      '=','@','#','&','*','%','$','_','/','<','>','[',']','\\',
      SK_SPC, SK_RET, SK_DEL, SK_PG }
};

/* Deal a fresh map: perm[slot] = index into SK_KEYS.  The sponge state
   chains from map to map and takes in the book's RNG (via seed), the
   timing of the key just pressed and the clocks each time. */
static void sk_deal(u8 *state, const u8 *timing, u8 *perm)
{
    SPONGE m;
    u8 b, t;
    int i, j, lim;
    sp_init(&m);
    sp_absorb_str(&m, "QBOOK-SKBD");
    sp_absorb(&m, state, 32);
    sp_absorb(&m, timing, 12);
    absorb_clocks(&m);
    sp_final(&m, PAD_SHAKE);
    sp_squeeze(&m, state, 32);
    for (i = 0; i < SK_N; i++) perm[i] = (u8)i;
    for (i = SK_N - 1; i > 0; i--) {             /* Fisher-Yates, no bias */
        lim = 256 - (256 % (i + 1));
        do sp_squeeze(&m, &b, 1); while (b >= lim);
        j = b % (i + 1);
        t = perm[i]; perm[i] = perm[j]; perm[j] = t;
    }
    wipe(&m, sizeof m);
}

static void sk_label(u8 c, int page, char *out)
{
    if (c == SK_SPC) strcpy(out, "SPC");
    else if (c == SK_RET) strcpy(out, "RET");
    else if (c == SK_DEL) strcpy(out, "DEL");
    else if (c == SK_PG) strcpy(out, page ? "ABC" : "123");
    else { out[0] = ' '; out[1] = ' '; out[2] = (char)c; out[3] = 0; }
}

/* Text for the /S screen, in the same 40 columns as the grid. */
static void sk_text(int row, const char *s)
{
    char t[81];
    int off = (g_cols - 40) / 2;
    memset(t, ' ', (size_t)off);
    strcpy(t + off, s);
    disp_text(row, t);
}

/* The grid: 5 cells of 8 columns a row, centred in the screen width. */
static void sk_draw(const u8 *perm, int page, u16 n)
{
    u8 row[80];
    char lab[4], st[48];
    int r, c, i, x, off = (g_cols - 40) / 2;
    sk_text(1, page ? "Page 2: digits and symbols" : "Page 1: letters");
    for (r = 0; r < 8; r++) {
        memset(row, ' ', sizeof row);
        for (c = 0; c < 5; c++) {
            i = r * 5 + c;
            if (i >= SK_N) break;
            sk_label(SK_PAGE[page][i], page, lab);
            x = off + c * 8;
            memcpy(row + x, lab, 3);
            row[x + 4] = '[';
            row[x + 5] = (u8)(SK_KEYS[perm[i]] >= 'a' ? SK_KEYS[perm[i]] - 32 : SK_KEYS[perm[i]]);
            row[x + 6] = ']';
        }
        disp_rowbuf(3 + r * 2, row);
    }
    wipe(row, sizeof row);
    sprintf(st, "Characters: %u", n);
    sk_text(20, st);
}

static void sk_frame(void)
{
    disp_clear();
    sk_text(0, "QBOOK ENC - scrambled keyboard (/S)");
    sk_text(21, "Press the key in [ ] beside what you");
    sk_text(22, "want. The keys change after each one.");
    sk_text(STROW, "Ctrl-Z = done   Esc = abandon");
}

/* Wait for a key, noting its timing (which a keyboard eavesdropper
   cannot see precisely).  Returns 0 if idle_secs passed first. */
static int sk_key(u16 idle_secs, u16 *key, u8 *timing)
{
    u32 spins = 0, t0 = bios_ticks(), lim = (u32)idle_secs * 182UL / 10UL;
    u16 fold = 0;
    while (!key_ready()) {
        if (g_break) { *key = 27; return 1; }
        if (idle_secs && bios_ticks() - t0 >= lim) return 0;
        spins++;
        fold = (u16)(((fold << 3) | (fold >> 13)) ^ pit_read());
    }
    put_u16(timing, pit_read());
    put_u32(timing + 2, spins);
    put_u16(timing + 6, fold);
    put_u32(timing + 8, bios_ticks());
    *key = key_get();
    return 1;
}

/* Returns 1 to encrypt, 0 to abandon. */
static int sk_review(const u8 far *buf, u16 n)
{
    u16 k;
    char st[48];
    for (;;) {
        disp_clear();
        sprintf(st, "Message taken: %u characters.", n);
        disp_text(6, st);
        disp_text(9, "V     = view it first (shown on");
        disp_text(10, "        screen, like DEC)");
        disp_text(12, "Enter = encrypt");
        disp_text(14, "Esc   = abandon");
        wait_key(0, &k);
        if ((k & 0xFF) == 13) return 1;
        if ((k & 0xFF) == 27) return 0;
        if ((k & 0xFF) == 'v' || (k & 0xFF) == 'V') view_text(buf, n);
    }
}

static u8 HUGEP *sk_message(u16 *len, const u8 *seed)
{
    u8 HUGEP *buf;
    u8 state[32], perm[SK_N], timing[12];
    u16 n = 0, k;
    int page = 0, c, i, slot;
    u8 sym;

    buf = (u8 HUGEP *)FARALLOC(MAXTYPED);
    if (!buf) { printf("Not enough memory.\n"); return NULL; }
    memcpy(state, seed, 32);
    memset(timing, 0, sizeof timing);
    sk_deal(state, timing, perm);
    disp_begin();
    sk_frame();
    sk_draw(perm, page, n);
    kbd_flush();
    for (;;) {
        if (!sk_key(g_idle, &k, timing)) {       /* idle: blank, then a new map */
            disp_clear();
            disp_text(STROW, "Blanked (idle). Any key to continue.");
            wait_key(0, &k);
            if ((k & 0xFF) == 27) goto abandon;
            sk_deal(state, timing, perm);
            sk_frame();
            sk_draw(perm, page, n);
            kbd_flush();
            continue;
        }
        c = k & 0xFF;
        if (c == 26) {
            if (sk_review((const u8 far *)buf, n)) break;
            goto abandon;
        }
        if (c == 27) goto abandon;
        if (c >= 'A' && c <= 'Z') c += 32;
        for (i = 0; i < SK_N && SK_KEYS[i] != c; i++) ;
        if (i == SK_N) continue;                 /* not one of the 36 keys */
        for (slot = 0; perm[slot] != (u8)i; slot++) ;
        sym = SK_PAGE[page][slot];
        if (sym == SK_PG) page ^= 1;
        else if (sym == SK_DEL) {
            if (n > 0 && buf[n - 1] == 10) { buf[--n] = 0; if (n > 0 && buf[n - 1] == 13) buf[--n] = 0; }
            else if (n > 0) buf[--n] = 0;
        } else if (sym == SK_RET) {
            if (n + 2 <= MAXTYPED) { buf[n++] = 13; buf[n++] = 10; }
        } else if (n + 1 <= MAXTYPED) buf[n++] = sym;
        sym = 0; c = 0; i = 0; slot = 0;
        sk_deal(state, timing, perm);
        sk_draw(perm, page, n);
        kbd_flush();             /* keys pressed while the old map showed */
    }
    disp_end();
    kbd_scrub();
    wipe(state, sizeof state); wipe(perm, sizeof perm); wipe(timing, sizeof timing);
    printf("Message taken (%u bytes). Screen cleared.\n", n);
    *len = n;
    return buf;
abandon:
    disp_end();
    kbd_scrub();
    wipe(state, sizeof state); wipe(perm, sizeof perm); wipe(timing, sizeof timing);
    far_wipe((void far *)buf, MAXTYPED); FARFREE(buf);
    printf("Abandoned. Screen cleared.\n");
    return NULL;
}

/* Take a message from the keyboard (or redirected input) straight into
   memory.  Keys are read through the BIOS, so DOSKEY never sees them, and
   echoed only through the display layer (or, with /N, not at all). */
/* The buffer lives in far memory, outside the 64 KB data segment.  It is
   16000 bytes and the near heap is only about 16 KB, so keeping it there
   left nothing for DOS to open a file with, whichever order the two were
   done in. */
static u8 HUGEP *read_message(u16 *len, const u8 *seed)
{
    u8 HUGEP *buf;
    u16 n = 0, k, total = 1, prev = 1, top = 0;
    int c = 0;
    char st[48];

    buf = (u8 HUGEP *)FARALLOC(MAXTYPED);
    if (!buf) { printf("Not enough memory.\n"); return NULL; }
    if (!tty_in()) {
        setvbuf(stdin, IOB_TEXT, _IOFBF, 512);
        while (n < MAXTYPED && (c = getchar()) != EOF) buf[n++] = (u8)c;
        if (ferror(stdin)) {
            printf("Error reading the redirected input. Nothing sent.\n");
            far_wipe((void far *)buf, MAXTYPED); wipe(IOB_TEXT, 512); FARFREE(buf); return NULL;
        }
        if (n == MAXTYPED && getchar() != EOF) {
            printf("Message too long for typed input (max %u bytes). Use a file.\n", MAXTYPED);
            far_wipe((void far *)buf, MAXTYPED); wipe(IOB_TEXT, 512); FARFREE(buf); return NULL;
        }
        wipe(IOB_TEXT, 512);
        *len = n;
        return buf;
    }
    if (g_scramble) { FARFREE(buf); return sk_message(len, seed); }

    disp_begin();
    disp_clear();
    if (g_noecho) {
        disp_text(9, "Typing with no echo.");
        disp_text(11, "Characters: 0");
        disp_text(14, "Ctrl-Z = done   Esc = abandon");
    } else {
        disp_text(0, "_");
        disp_text(STROW, "Ctrl-Z=done Esc=abandon (never on disk)");
    }
    for (;;) {
        if (!wait_key(g_noecho ? 0 : g_idle, &k)) {
            disp_clear();
            disp_text(STROW, "Blanked (idle). Any key to continue.");
            wait_key(0, &k);
            disp_clear();
            editor_rows((const u8 far *)buf, n, top, top, (u16)(top + TROWS - 1), total);
            disp_text(STROW, "Ctrl-Z=done Esc=abandon (never on disk)");
            continue;
        }
        c = k & 0xFF;
        if (c == 26) break;
        if (c == 27) {
            disp_end(); kbd_scrub();
            printf("Abandoned. Screen cleared.\n");
            far_wipe((void far *)buf, MAXTYPED); FARFREE(buf); return NULL;
        }
        if (c == 13) {
            if (n + 2 > MAXTYPED) continue;
            buf[n++] = 13; buf[n++] = 10;
        } else if (c == 8) {
            if (n == 0) continue;
            if (buf[n - 1] == 10) { buf[--n] = 0; if (n > 0 && buf[n - 1] == 13) buf[--n] = 0; }
            else buf[--n] = 0;          /* clear deleted text at once */
        } else if (c == 9 || c >= 32) {
            if (n + 1 > MAXTYPED) continue;
            buf[n++] = (u8)c;
        } else continue;

        if (g_noecho) {
            sprintf(st, "Characters: %u", n);
            disp_text(11, st);
            continue;
        }
        prev = total;
        total = count_lines((const u8 far *)buf, n, (u16)g_cols);
        if (total - 1 < top || total - 1 >= top + TROWS) {
            top = (u16)(total - 1);              /* page flip */
            disp_clear();
            editor_rows((const u8 far *)buf, n, top, top, (u16)(top + TROWS - 1), total);
            disp_text(STROW, "Ctrl-Z=done Esc=abandon (never on disk)");
        } else {
            editor_rows((const u8 far *)buf, n, top, (u16)((prev < total ? prev : total) - 1),
                        (u16)((prev > total ? prev : total) - 1), total);
        }
    }
    disp_end();
    kbd_scrub();
    printf("Message taken (%u bytes). Screen cleared.\n", n);
    *len = n;
    return buf;
}

static int cmd_enc(const char *bookp, const char *inp, const char *outp, int keep)
{
    BOOK bk;
    FILE *in = NULL, *out;
    long len;
    u32 left;
    u16 p, lo, hi, n, i, mlen = 0, mpos = 0;
    u8 key[KEY_LEN], hdr[MSG_HDR], tag[HTAG_LEN], buf[CHUNK], ks[CHUNK], leaf[32];
    u8 HUGEP *mem = NULL;
    B32ENC e;
    int c, err = 0, typed, out_dev = 0, rerr = 0, in_bad = 0;

    typed = (strcmp(inp, "-") == 0);
    if (same_file(outp, bookp) || (!typed && same_file(inp, bookp))) {
        printf("Refusing: that would overwrite or encrypt the codebook itself.\n");
        return 1;
    }
    if (!typed && same_file(inp, outp)) {
        printf("Refusing: input and output are the same file.\n");
        return 1;
    }
    if (book_open(bookp, &bk)) return 1;
    note_book_exe(bk.h);

    send_range(&bk, bk.side, &lo, &hi);
    for (p = lo; p < hi; p++) {
        c = book_status(&bk, p);
        if (c == 0) break;
        if (c == ST_ERR) { printf("Cannot read the codebook's page list.\n"); book_close(&bk); return 1; }
        if (c == ST_BAD) {
            printf("Page %u has an unknown status: the codebook is damaged or from a\n"
                   "newer QBOOK. Run QBOOK INFO on it.\n", p);
            book_close(&bk); return 1;
        }
    }
    if (p >= hi) {
        printf("Codebook exhausted: no unused sending pages left on side %c.\n", bk.side);
        book_close(&bk); return 1;
    }

    /* The output must be a new file (so nothing else is overwritten), or
       a device such as PRN.  Ciphertext is text: DOS text mode gives CRLF.
       This happens before a typed message is read, for two reasons.  You
       find out that the name is unusable before typing rather than after.
       And the 16000-byte typed-message buffer leaves only a few bytes of
       the near heap, which is not enough for DOS to open a file at all:
       that was the "Cannot create" at the end of a typed message. */
    out = NULL;
    if (path_is_device(outp)) { out = fopen(outp, "w"); out_dev = 1; }
    else out = fopen_new_mode(outp, 1);
    if (!out) {
        printf(file_exists(outp) ? "%s already exists. Pick another name.\n"
                                 : "Cannot create %s\n", outp);
        book_close(&bk); return 1;
    }
    /* Give it a buffer out of static memory when a message is to be typed,
       because by then the near heap has none to give. */
    if (typed && setvbuf(out, IOB_TEXT, _IOFBF, 512) != 0) {
        printf("Cannot set up file buffering.\n");
        fclose(out); if (!out_dev) remove(outp);
        book_close(&bk); return 1;
    }

    if (typed) {
        u8 seed[32];
        book_rng(&bk, seed, 32);         /* /S map seed; harmless otherwise */
        mem = read_message(&mlen, seed);
        wipe(seed, sizeof seed);
        if (!mem) {
            fclose(out); if (!out_dev) remove(outp);
            book_close(&bk); return 1;
        }
        len = (long)mlen;
        if (mlen == 0) {
            printf("Empty message; nothing sent.\n");
            far_wipe((void far *)mem, MAXTYPED); FARFREE(mem);
            fclose(out); if (!out_dev) remove(outp);
            book_close(&bk); return 1;
        }
    } else {
        in = fopen(inp, "rb");
        if (!in) {
            printf("Cannot open %s\n", inp);
            fclose(out); if (!out_dev) remove(outp);
            book_close(&bk); return 1;
        }
        if (is_device(in)) {
            printf("%s is a device. To type a message use - as the input.\n", inp);
            fclose(in);
            fclose(out); if (!out_dev) remove(outp);
            book_close(&bk); return 1;
        }
        len = -1;
        if (setvbuf(in, IOB_TEXT, _IOFBF, 512) == 0 &&
            fseek(in, 0L, SEEK_END) == 0) len = ftell(in);
        if (len < 0 || fseek(in, 0L, SEEK_SET) != 0) {
            printf("Cannot size %s\n", inp);
            sclose(in, IOB_TEXT);
            fclose(out); if (!out_dev) remove(outp);
            book_close(&bk); return 1;
        }
    }

    hdr[0] = 'Q'; hdr[1] = '2';
    memcpy(hdr + 2, bk.h + 16, 8);
    put_u16(hdr + 10, p);
    book_rng(&bk, hdr + 12, 16);
    put_u32(hdr + 28, (u32)len);

    /* Take the key, then burn the page BEFORE producing any ciphertext,
       so a crash can never lead to the same page being used twice. */
    if (book_read_key(&bk, p, key)) { printf("Codebook read failed. Nothing sent.\n"); c = 1; }
    else {
        page_leaf(bk.h + 16, p, key, leaf);
        c = book_burn(&bk, p, leaf);
        if (book_close(&bk)) c = 1;
        if (c) { printf("Nothing sent.\n"); burn_failed(p, 0); }
    }
    wipe(leaf, 32);
    if (c) {
        if (in) sclose(in, IOB_TEXT);
        if (mem) { far_wipe((void far *)mem, MAXTYPED); FARFREE(mem); }
        fclose(out); if (!out_dev) remove(outp);
        book_close(&bk); wipe(key, KEY_LEN);
        return 1;
    }

    derive(key, hdr);
    wipe(key, KEY_LEN);

    fprintf(out, "-----BEGIN QBOOK MESSAGE-----\n");
    e.f = out; e.acc = 0; e.nbits = 0; e.col = 0;
    b32_putn(&e, hdr, MSG_HDR);
    left = (u32)len;
    while (left > 0) {
        n = left > CHUNK ? CHUNK : (u16)left;
        if (mem) { far_copy(buf, (const u8 far *)(mem + mpos), n); mpos = (u16)(mpos + n); }
        else if (fread(buf, 1, n, in) != n) { rerr = 1; break; }
        sp_squeeze(&ENC_SP, ks, n);
        for (i = 0; i < n; i++) buf[i] ^= ks[i];
        sp_absorb(&MAC_SP, buf, n);
        hm_update(&HM_SP, buf, n);
        b32_putn(&e, buf, n);
        left -= n;
    }
    /* The input must have been exactly the size measured at the start. */
    if (in && !rerr && (fgetc(in) != EOF || ferror(in))) rerr = 2;
    if (!rerr) {                        /* no tags or footer on a short read */
        sp_final(&MAC_SP, PAD_SHA3);
        sp_squeeze(&MAC_SP, tag, TAG_LEN);
        b32_putn(&e, tag, TAG_LEN);
        hm_final(&HM_SP, tag);
        b32_putn(&e, tag, HTAG_LEN);
        wipe(tag, HTAG_LEN);
        b32_flush(&e);
        fprintf(out, "-----END QBOOK MESSAGE-----\n");
        if (!out_dev && disk_commit(out)) err = 1;
    }
    if (ferror(out)) err = 1;
    if (fclose(out) != 0) err = 1;
    if (in && sclose(in, IOB_TEXT) != 0) in_bad = 1;   /* then keep the input */
    if (mem) { far_wipe((void far *)mem, MAXTYPED); FARFREE(mem); }
    wipe(ks, CHUNK); wipe(buf, CHUNK); wipe(tag, HTAG_LEN); wipe_msg_state();

    if (rerr || err) {
        if (rerr == 2) printf("%s changed size while it was being read.\n", inp);
        else if (rerr) printf("Error reading %s.\n", inp);
        else printf("Error writing %s.\n", outp);
        if (!out_dev) {
            if (remove(outp) == 0) printf("Incomplete output deleted (it held only ciphertext).\n");
            else printf("Could not delete the incomplete %s; do not send it.\n", outp);
        }
        printf("Page %u is burned; run ENC again to resend.\n", p);
        if (!typed) printf("%s has NOT been wiped.\n", inp);
        return 1;
    }
    printf("Encrypted %ld bytes with page %u. %u sending pages left.\n",
           len, p, (u16)(hi - p - 1));
    if (!typed && !keep) {
        if (out_dev || in_bad) {
            printf(out_dev ? "Output went to a device, not a file, so %s has been kept.\n"
                           : "Closing %s reported an error, so it has been kept.\n", inp);
            printf("QBOOK WIPE it once the message is safely sent.\n");
            return 0;
        }
        printf("Wiping plaintext %s\n", inp);
        if (wipe_file(inp)) { printf("WARNING: the plaintext was NOT fully wiped.\n"); return 1; }
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* DEC                                                                  */
/* ------------------------------------------------------------------ */

#define MEMMAX 16000U
static SPONGE MAC2;

static int cmd_dec(const char *bookp, const char *inp, const char *outp)
{
    BOOK bk;
    B32DEC d;
    FILE *out = NULL;
    u32 len, left, pos;
    u16 p, lo, hi, n, i, escs = 0;
    u8 key[KEY_LEN], hdr[MSG_HDR], tag[TAG_LEN + HTAG_LEN], want[TAG_LEN + HTAG_LEN];
    u8 buf[CHUNK], ks[CHUNK], leaf[32];
    u8 diff;
    u8 HUGEP *mem = NULL;
    int err = 0, screen = (outp == NULL), out_dev = 0, st;

    if (outp && (same_file(outp, bookp) || same_file(outp, inp))) {
        printf("Refusing: output would overwrite the codebook or the message.\n");
        return 1;
    }
    /* Writing plaintext over an existing file frees its old clusters
       without wiping them, so refuse rather than leave that behind. */
    if (outp && file_exists(outp) && !path_is_device(outp)) {
        printf("%s already exists. QBOOK WIPE it first, or pick another name.\n", outp);
        return 1;
    }
    if (book_open(bookp, &bk)) return 1;
    note_book_exe(bk.h);
    d.f = fopen(inp, "r");
    if (!d.f) { printf("Cannot open %s\n", inp); book_close(&bk); return 1; }
    if (dec_reset(&d)) { printf("Cannot read %s\n", inp); goto fail; }

    if (dec_bytes(&d, hdr, MSG_HDR)) {
        if (ferror(d.f)) printf("Error reading %s\n", inp);
        else printf(d.seen ? "Message is truncated.\n" : "No QBOOK message found in %s\n", inp);
        goto fail;
    }
    if (hdr[0] == 'Q' && hdr[1] == '1') {
        printf("This message was made by QBOOK 1.5 or earlier, which used one\n"
               "authentication tag. 1.6 requires two (SHA-3 and HMAC-SHA-384).\n"
               "Decrypt it with QBOOK 1.5, or ask the sender to resend with 1.6.\n");
        goto fail;
    }
    if (hdr[0] != 'Q' || hdr[1] != '2') { printf("Not a QBOOK message this version understands.\n"); goto fail; }
    if (memcmp(hdr + 2, bk.h + 16, 8) != 0) {
        printf("This message was made with a different codebook.\n"); goto fail;
    }
    p = get_u16(hdr + 10);
    len = get_u32(hdr + 28);
    if (p >= bk.pages) { printf("Page number out of range.\n"); goto fail; }
    send_range(&bk, bk.side, &lo, &hi);
    if (p >= lo && p < hi) {
        printf("Page %u is one of YOUR sending pages. Refusing (reflected message?).\n", p);
        goto fail;
    }
    st = book_status(&bk, p);
    if (st == ST_ERR) { printf("Cannot read page %u's status in the codebook.\n", p); goto fail; }
    if (st == ST_BAD) {
        printf("Page %u has an unknown status: the codebook is damaged or from a\n"
               "newer QBOOK. Run QBOOK INFO on it.\n", p);
        goto fail;
    }
    if (st != 0) {
        printf("Page %u is already burned. Replay or duplicate - refusing.\n", p);
        goto fail;
    }
    if (book_read_key(&bk, p, key)) { printf("Codebook read failed.\n"); goto fail; }
    page_leaf(bk.h + 16, p, key, leaf);
    derive(key, hdr);
    wipe(key, KEY_LEN);
    memcpy(&MAC2, &MAC_SP, sizeof MAC2);    /* for re-checking a second read */
    memcpy(&HM2, &HM_SP, sizeof HM2);

    /* Create the output first, while the near heap is still free.  Pass 1
       below can take all of it, and DOS cannot open a file without a few
       hundred bytes of heap; this is the same trap ENC fell into with a
       typed message.  An empty file reveals nothing, and every path out of
       here removes it again; no plaintext is written until the tags have
       verified and the page has been burned. */
    if (!screen) {
        /* A new file only (made exclusively, so nothing else is ever
           overwritten), or a device such as PRN. */
        if (path_is_device(outp)) { out = fopen(outp, "wb"); out_dev = 1; }
        else out = fopen_new(outp);
        if (!out) {
            printf(file_exists(outp) ? "%s already exists. QBOOK WIPE it first.\n"
                                     : "Cannot create %s\n", outp);
            printf("Page %u not burned.\n", p);
            goto fail;
        }
        if (setvbuf(out, IOB_TEXT, _IOFBF, 512) != 0) {
            printf("Cannot set up file buffering. Page %u not burned.\n", p);
            goto fail;
        }
    }

    /* Pass 1: authenticate.  Messages up to MEMMAX bytes are kept in
       memory so that what is decrypted is exactly what was checked; the
       file is not read a second time.  (len is checked before it is
       narrowed to size_t: on a 16-bit compiler malloc takes 16 bits.) */
    if (len <= MEMMAX) mem = (u8 HUGEP *)FARALLOC(len ? (u32)len : 1UL);
    left = len;
    pos = 0;
    while (left > 0) {
        n = left > CHUNK ? CHUNK : (u16)left;
        if (dec_bytes(&d, buf, n)) {
            printf(ferror(d.f) ? "Error reading the message file.\n" : "Message is truncated.\n");
            goto fail;
        }
        sp_absorb(&MAC_SP, buf, n);
        hm_update(&HM_SP, buf, n);
        if (mem) far_copy((u8 far *)(mem + pos), buf, n);
        pos += n;
        left -= n;
    }
    if (dec_bytes(&d, tag, TAG_LEN + HTAG_LEN)) {
        printf(ferror(d.f) ? "Error reading the message file.\n" : "Message is truncated.\n");
        goto fail;
    }
    sp_final(&MAC_SP, PAD_SHA3);
    sp_squeeze(&MAC_SP, want, TAG_LEN);
    hm_final(&HM_SP, want + TAG_LEN);
    diff = 0;                           /* both tags, no early exit */
    for (i = 0; i < TAG_LEN + HTAG_LEN; i++) diff |= (u8)(tag[i] ^ want[i]);
    if (diff) {
        printf("AUTHENTICATION FAILED. Message altered, mistyped or forged.\n");
        printf("Nothing written; page %u not burned.\n", p);
        goto fail;
    }
    if (screen && !mem) {
        printf("Message is %lu bytes, too big to show on screen only (max %u).\n",
               (unsigned long)len, MEMMAX);
        printf("Decrypt it to a file instead. Page %u not burned.\n", p);
        goto fail;
    }
    /* Burn the page BEFORE any plaintext is released, and close the book
       so the update is complete.  If that fails, refuse: otherwise the
       message could be replayed and the book would keep a key it should not. */
    st = book_burn(&bk, p, leaf);
    if (book_close(&bk)) st = 1;
    wipe(leaf, 32);
    if (st) {
        printf("Refusing to decrypt.\n");
        burn_failed(p, 1);
        goto fail;
    }

    /* Pass 2: decrypt, from memory if we have it.  A message too big for
       memory is read again, checked again as it goes, and the output is
       wiped if the second reading differs (err 2). */
    if (!mem && (dec_reset(&d) || dec_bytes(&d, want, MSG_HDR) ||
                 memcmp(want, hdr, MSG_HDR) != 0)) err = 2;
    left = len;
    pos = 0;
    while (left > 0 && !err) {
        n = left > CHUNK ? CHUNK : (u16)left;
        if (mem) far_copy(buf, (const u8 far *)(mem + pos), n);
        else {
            if (dec_bytes(&d, buf, n)) { err = 1; break; }
            sp_absorb(&MAC2, buf, n);
            hm_update(&HM2, buf, n);
        }
        sp_squeeze(&ENC_SP, ks, n);
        for (i = 0; i < n; i++) {
            buf[i] ^= ks[i];
            if (buf[i] == 27) escs++;
        }
        if (screen) far_copy((u8 far *)(mem + pos), buf, n);  /* plaintext in memory */
        else if (fwrite(buf, 1, n, out) != n) { err = 1; break; }
        pos += n;
        left -= n;
    }
    if (!mem && !err) {
        /* The file was read twice; make sure it said the same thing. */
        if (dec_bytes(&d, tag, TAG_LEN + HTAG_LEN)) err = 2;
        sp_final(&MAC2, PAD_SHA3);
        sp_squeeze(&MAC2, want, TAG_LEN);
        hm_final(&HM2, want + TAG_LEN);
        diff = 0;
        for (i = 0; i < TAG_LEN + HTAG_LEN; i++) diff |= (u8)(tag[i] ^ want[i]);
        if (diff) err = 2;
    }
    fclose(d.f);
    wipe(ks, CHUNK); wipe(buf, CHUNK); wipe(tag, sizeof tag); wipe(want, sizeof want);
    wipe_msg_state(); wipe(&MAC2, sizeof MAC2); wipe(&HM2, sizeof HM2);

    if (screen) {
        printf("Authentic. Page %u (now burned), %lu bytes.\n", p, (unsigned long)len);
        fflush(stdout);
        kbd_flush();
        disp_begin();
        view_text((const u8 far *)mem, (u16)len);
        disp_end();
        kbd_scrub();
        far_wipe((void far *)mem, (u32)len); FARFREE(mem);
        printf("Page %u burned; message was shown on screen only%s.\n", p,
               g_break ? " (stopped by Ctrl-Break)" : "");
        return 0;
    }
    if (mem) { far_wipe((void far *)mem, (u32)len); FARFREE(mem); }
    if (!err && !out_dev && disk_commit(out)) err = 1;
    if (sclose(out, IOB_TEXT) != 0 && !err) err = 1;
    if (err) {
        if (err == 2) printf("MESSAGE FILE CHANGED WHILE IT WAS BEING READ.\n");
        else printf("Error writing %s.\n", outp);
        if (out_dev) printf("Output went to a device; QBOOK cannot take it back.\n");
        else if (wipe_file(outp) == 0) printf("Partial output wiped.\n");
        else printf("WARNING: partial PLAINTEXT may remain in %s. Wipe it\n"
                    "(QBOOK WIPE, or WIPE /F on that drive) once the fault is fixed.\n", outp);
        printf("Page %u is burned; ask the sender to send again.\n", p);
        return 1;
    }
    printf("Authentic. Decrypted %lu bytes from page %u (now burned).\n", (unsigned long)len, p);
    if (escs)
        printf("WARNING: it contains %u ESC characters. Do not TYPE it with ANSI.SYS loaded.\n", escs);
    printf("When done with it: QBOOK WIPE %s\n", outp);
    return 0;

fail:
    if (out) {                          /* nothing was written to it yet */
        fclose(out);
        if (!out_dev && remove(outp) != 0)
            printf("Note: the empty %s could not be removed.\n", outp);
    }
    fclose(d.f); book_close(&bk);
    if (mem) { far_wipe((void far *)mem, (u32)len); FARFREE(mem); }
    wipe(buf, CHUNK); wipe(ks, CHUNK); wipe(tag, sizeof tag); wipe(want, sizeof want);
    wipe(key, KEY_LEN); wipe(leaf, 32); wipe(hdr, MSG_HDR);
    wipe_msg_state(); wipe(&MAC2, sizeof MAC2); wipe(&HM2, sizeof HM2);
    return 1;
}

/* ------------------------------------------------------------------ */
/* INFO, TEST                                                           */
/* ------------------------------------------------------------------ */

/* Unused pages in [lo, hi), or -1 if the list cannot be read or holds
   a status this version does not know. */
static long count_free(BOOK *b, u16 lo, u16 hi)
{
    u16 p;
    long n = 0;
    int c;
    if (fseek(b->f, status_off(b, lo), SEEK_SET) != 0) return -1L;
    for (p = lo; p < hi; p++) {
        c = fgetc(b->f);
        if (c == EOF || c > 1) return -1L;
        if (c == 0) n++;
    }
    return n;
}

/* ------------------------------------------------------------------ */
/* LOCK / UNLOCK: passphrase protection for a codebook off the machine  */
/*                                                                      */
/* A locked book is a container, not a book: QBOOK refuses to use it    */
/* until UNLOCK turns it back into the exact bytes that went in.  The   */
/* whole book is encrypted, keys, page list and header alike.          */
/*                                                                      */
/* The hard truth about this: whoever holds the container attacks the   */
/* passphrase on their own machine, where the attempt counter cannot    */
/* see them, and modern hardware runs Keccak some 10^5 times faster     */
/* than a 286.  Two things answer that, and only two:                   */
/*   - Key stretching, which multiplies the cost of every guess.  A     */
/*     standard PBKDF2-HMAC-SHA-384 pass, then ROMix (the core of       */
/*     scrypt) with Keccak as its mixing function, which needs a large  */
/*     buffer per guess and so takes away much of a GPU's advantage.    */
/*     Both legs are calibrated on this machine and recorded, so the    */
/*     attacker knows them; that is normal and changes nothing.         */
/*   - The passphrase itself, which is what really decides it.  All the */
/*     stretching here is worth about 2^13; a numeric PIN is worth      */
/*     2^27 and falls in hours.  /G generates one from the book's own   */
/*     measured entropy instead of leaving it to a human.               */
/* ------------------------------------------------------------------ */

#define LK_MAGIC   "QBLOCK\032\001"
#define LK_HDR     144            /* container header, before ciphertext */
#define LK_MACED   56            /* header bytes the tags cover */
#define LK_BLK     64            /* ROMix block */
#define PASS_MAX   120
#define PASS_MIN   12
#define LK_MAXBODY 2000000L

/* A bar for the one thing in QBOOK that can run for a quarter of an
   hour.  On a 286 the key derivation gives no sign of life at all
   otherwise, and the only way to tell a slow machine from a hung one is
   to watch something move.  Printing is throttled to whole percents,
   because DOS console output is slow enough to matter.  Nothing about
   the work is revealed: only how far along it is. */
static u32 g_prog_t0, g_prog_total, g_prog_pct;
static int g_prog_on;
static char g_prog_what[24];

static void prog_start(const char *what, u32 total)
{
    g_prog_on = (total > 0 && isatty(1));
    g_prog_total = total;
    g_prog_t0 = bios_ticks();
    g_prog_pct = 101;                            /* force the first draw */
    strncpy(g_prog_what, what, 22);
    g_prog_what[22] = 0;
    if (!g_prog_on && total > 0) { printf("  %s\n", what); fflush(stdout); }
}

static void prog_step(u32 done)
{
    u32 pct, el, eta;
    char bar[21];
    int i;

    if (!g_prog_on) return;
    pct = (u32)((done / 16UL) * 100UL / (g_prog_total / 16UL + 1UL));
    if (pct > 100UL) pct = 100UL;
    if (pct == g_prog_pct) return;
    g_prog_pct = pct;
    for (i = 0; i < 20; i++) bar[i] = (u32)(i * 5) < pct ? '#' : '.';
    bar[20] = 0;
    el = bios_ticks() - g_prog_t0;
    printf("\r  %-22s[%s] %3lu%%", g_prog_what, bar, (unsigned long)pct);
    if (pct >= 2 && pct < 100) {                 /* 2%% in: a usable estimate */
        eta = (100UL - pct) * el / pct;          /* ticks; a day of them still fits */
        eta = eta * 10UL / 182UL;                /* seconds */
        if (eta >= 90UL) printf("  about %lu min left ", (unsigned long)((eta + 30UL) / 60UL));
        else printf("  about %lu s left   ", (unsigned long)eta);
    } else printf("              ");
    fflush(stdout);
}

static void prog_end(void)
{
    u32 el;
    if (!g_prog_on) return;
    el = (bios_ticks() - g_prog_t0) * 10UL / 182UL;
    printf("\r  %-22s[####################] done in %lu s        \n", g_prog_what,
           (unsigned long)el);
    g_prog_on = 0;
}

/* PBKDF2 (RFC 8018) with HMAC-SHA-384. */
static void pbkdf2(const u8 *pw, u16 pwlen, const u8 *salt, u16 slen,
                   u32 iter, u8 *out, u16 outlen)
{
    HMAC384 m;
    u8 u[48], t[48], ib[4];
    u16 blk, j, n;
    u32 c;

    for (blk = 1; outlen; blk++) {
        ib[0] = (u8)(blk >> 24); ib[1] = (u8)(blk >> 16);     /* big-endian */
        ib[2] = (u8)(blk >> 8);  ib[3] = (u8)blk;
        hm_init(&m, pw, pwlen);
        hm_update(&m, salt, slen);
        hm_update(&m, ib, 4);
        hm_final(&m, u);
        memcpy(t, u, 48);
        for (c = 1; c < iter; c++) {
            hm_init(&m, pw, pwlen);
            hm_update(&m, u, 48);
            hm_final(&m, u);
            for (j = 0; j < 48; j++) t[j] ^= u[j];
            if ((c & 63) == 0) {
                prog_step((u32)(blk - 1) * iter + c);
                if (g_break) { wipe(&m, sizeof m); wipe(u, 48); wipe(t, 48); return; }
            }
        }
        n = outlen > 48 ? 48 : outlen;
        memcpy(out, t, n);
        out += n; outlen = (u16)(outlen - n);
    }
    wipe(&m, sizeof m); wipe(u, 48); wipe(t, 48);
}

static void romix_h(const u8 *in, u8 *out)
{
    SPONGE s;
    sp_init(&s);
    sp_absorb_str(&s, "QBOOK-ROMIX");
    sp_absorb(&s, in, LK_BLK);
    sp_final(&s, PAD_SHAKE);
    sp_squeeze(&s, out, LK_BLK);
    wipe(&s, sizeof s);
}

/* ROMix: fill n blocks in order, then make n pseudorandom-indexed passes
   over them.  An attacker must keep the whole buffer for each guess. */
static int romix(u8 *x, u32 n, u32 r)
{
    u8 HUGEP *v;
    u8 far *q;
    u8 t[LK_BLK];
    u32 i, j, pass;
    u16 k;

    v = (u8 HUGEP *)FARALLOC((unsigned long)n * LK_BLK);
    if (!v) return 1;
    for (pass = 0; pass < r && !g_break; pass++) {
        for (i = 0; i < n && !g_break; i++) {
            /* The huge pointer normalises, then 64 bytes within one block
               cannot cross a segment, so the inner loop can stay far. */
            q = (u8 far *)(v + (unsigned long)i * LK_BLK);
            for (k = 0; k < LK_BLK; k++) q[k] = x[k];
            romix_h(x, t);
            memcpy(x, t, LK_BLK);
            if ((i & 31) == 0) prog_step(pass * 2 * n + i);
        }
        for (i = 0; i < n && !g_break; i++) {
            j = get_u32(x) % n;
            q = (u8 far *)(v + (unsigned long)j * LK_BLK);
            for (k = 0; k < LK_BLK; k++) t[k] = (u8)(x[k] ^ q[k]);
            romix_h(t, x);
            if ((i & 31) == 0) prog_step(pass * 2 * n + n + i);
        }
    }
    for (i = 0; i < n; i++) {                    /* leave no trace of it */
        q = (u8 far *)(v + (unsigned long)i * LK_BLK);
        for (k = 0; k < LK_BLK; k++) q[k] = 0;
    }
    FARFREE(v);
    wipe(t, sizeof t);
    return g_break ? 1 : 0;
}

typedef struct { u8 kenc[32], kmac[32], khm[48]; } LKKEYS;

/* passphrase + salt + recorded parameters -> the three keys.  This is
   the slow step, and deliberately so. */
static int lk_derive(const char *pw, const u8 *hdr, LKKEYS *k)
{
    u8 seed[LK_BLK], kd[64];
    HMAC384 m;
    SPONGE s;
    u32 iter, n, r;
    u16 pwlen = (u16)strlen(pw);

    iter = get_u32(hdr + 40); n = get_u32(hdr + 44); r = get_u32(hdr + 48);
    if (n < 16 || n > 2048UL || r < 1 || r > 4096UL || iter < 1) {
        printf("The locked file asks for key settings this QBOOK will not use.\n");
        return 1;
    }
    printf("Working out the key. This is meant to be slow; Ctrl-C stops it.\n");
    prog_start("Stretching passphrase", iter * 2UL);   /* 64 bytes = 2 blocks */
    pbkdf2((const u8 *)pw, pwlen, hdr + 8, 32, iter, seed, LK_BLK);
    if (g_break) { prog_end(); printf("Stopped.\n"); wipe(seed, sizeof seed); return 1; }
    prog_end();
    prog_start("Mixing memory", (u32)(2UL * n * r));
    if (romix(seed, n, r)) {
        prog_end();
        printf("%s\n", g_break ? "Stopped."
                                : "Not enough free memory for this file's settings.");
        wipe(seed, sizeof seed);
        return 1;
    }
    prog_end();
    sp_init(&s);
    sp_absorb_str(&s, "QBOOK-LOCKKDF");
    sp_absorb(&s, seed, LK_BLK);
    sp_absorb(&s, hdr, LK_MACED);
    sp_final(&s, PAD_SHAKE);
    sp_squeeze(&s, kd, 64);
    memcpy(k->kenc, kd, 32);
    memcpy(k->kmac, kd + 32, 32);
    /* The SHA-2 leg keys itself from the stretched secret directly, so it
       never depends on Keccak's key derivation. */
    hm_init(&m, seed, LK_BLK);
    hm_update_str(&m, "QBOOK-LOCKHK");
    hm_update(&m, hdr, LK_MACED);
    hm_final(&m, k->khm);
    wipe(seed, sizeof seed); wipe(kd, sizeof kd); wipe(&s, sizeof s); wipe(&m, sizeof m);
    return 0;
}

/* Choose settings that cost about secs seconds here, and as much memory
   as this machine can spare.  A faster machine makes a stronger file. */
static void lk_calibrate(u8 *hdr, u16 secs)
{
    u8 t[LK_BLK];
    u32 t0, ticks, n, r, iter, maxn, cnt, mps, ips, est;
    HMAC384 m;
    unsigned long avail;

#ifdef __TURBOC__
    avail = farcoreleft();
#else
    avail = 1048576UL;
#endif
    if (avail > 2000000UL) avail = 2000000UL;
    maxn = (u32)(avail / 2 / LK_BLK);            /* blocks this machine can spare */
    n = 256;                                     /* 16 KB floor, power of two */
    while (n * 2 <= maxn && n < 2048UL) n <<= 1; /* 128 KB ceiling: UNLOCK needs
                                                    as much free memory as LOCK
                                                    had, and a 286 may have less */

    /* Measure against the 18.2 Hz tick counter, starting on a tick edge
       and running until several ticks have passed.  A fixed count of 128
       mixes can finish inside one tick on a 486, and then everything
       built on that figure is wrong: the first build of this did exactly
       that and asked a 486 for 45 seconds when told 30. */
    memset(t, 0x5A, LK_BLK);
    printf("Timing this machine");
    fflush(stdout);
    t0 = bios_ticks();
    while (bios_ticks() == t0) ;
    t0 = bios_ticks();
    for (cnt = 0; bios_ticks() - t0 < 6UL; cnt++) romix_h(t, t);
    ticks = bios_ticks() - t0;
    mps = cnt * 182UL / (ticks * 10UL);           /* mixes a second */
    if (mps < 1) mps = 1;
    r = (((u32)secs / 2) * mps) / (2 * n);        /* half the budget on ROMix */
    if (r < 1) r = 1;
    if (r > 4096UL) r = 4096UL;

    t0 = bios_ticks();
    while (bios_ticks() == t0) ;
    t0 = bios_ticks();
    for (cnt = 0; bios_ticks() - t0 < 6UL; cnt++) {
        hm_init(&m, t, 16); hm_update(&m, t, 48); hm_final(&m, t);
    }
    ticks = bios_ticks() - t0;
    ips = cnt * 182UL / (ticks * 10UL);           /* PBKDF2 rounds a second */
    if (ips < 1) ips = 1;
    iter = ((u32)secs / 2) * ips;
    if (iter < 1000UL) iter = 1000UL;
    if (iter > 5000000UL) iter = 5000000UL;

    put_u32(hdr + 40, iter);
    put_u32(hdr + 44, n);
    put_u32(hdr + 48, r);
    est = iter / ips + (2UL * n * r) / mps;
    wipe(&m, sizeof m); wipe(t, sizeof t);
    printf("\rKey settings: %lu PBKDF2 rounds, then %lu KB mixed %lu time%s.\n",
           (unsigned long)iter, (unsigned long)(n * LK_BLK / 1024),
           (unsigned long)r, r == 1 ? "" : "s");
    printf("That is about %lu s to lock and the same to unlock, on a machine this\n",
           (unsigned long)est);
    printf("fast, with %lu KB free. A 286 is roughly 25 times slower than a\n",
           (unsigned long)(n * LK_BLK / 1024));
    printf("486DX2/66 at this, so if the other end is older, /C:n cuts it down:\n");
    printf("on a 286 that would be about %lu minutes.\n",
           (unsigned long)((est * 25UL + 30UL) / 60UL));
}

/* Trim a path to a bare 8-character base name, as GEN does. */
static void base_name(const char *name, char *out)
{
    int i, start = 0;
    strcpy(out, name);
    for (i = 0; out[i]; i++)
        if (out[i] == '\\' || out[i] == '/' || out[i] == ':') start = i + 1;
    for (i = start; out[i] && out[i] != '.' && i - start < 8; i++) ;
    out[i] = 0;
}

/* Read a passphrase with nothing at all echoed: no characters, no count,
   because the length alone is worth having.  0 if taken, 1 if abandoned. */
static int ask_pass(const char *prompt, char *buf, u16 maxlen)
{
    u16 n = 0;
    int c;

    printf("%s (nothing is shown; Esc abandons)\n> ", prompt);
    fflush(stdout);
    for (;;) {
        if (g_break) { printf("\n"); wipe(buf, maxlen); return 1; }
        c = key_get() & 0xFF;
        if (c == 27) { printf("\n"); wipe(buf, maxlen); return 1; }
        if (c == 13 || c == 10) break;
        if (c == 8 || c == 127) { if (n > 0) buf[--n] = 0; continue; }
        if (c < 32 || c > 126) continue;
        if (n + 1 >= maxlen) continue;
        buf[n++] = (char)c;
    }
    buf[n] = 0;
    printf("\n");
    kbd_scrub();
    return 0;
}

/* The built-in words: consonant-vowel-consonant-vowel-consonant, five
   letters, exactly 16 bits each.  A real word list would cost 6 KB of
   the 64 KB data segment this program lives in, and a typed message
   already takes 16 KB of what is left, so the words are made rather
   than stored.  /W: takes a list of your own instead. */
static const char PASS_C[17] = "bdfghjklmnprstvz";
static const char PASS_V[5]  = "aeio";

static void pass_word(u16 v, char *out)
{
    out[0] = PASS_C[v & 15];
    out[1] = PASS_V[(v >> 4) & 3];
    out[2] = PASS_C[(v >> 6) & 15];
    out[3] = PASS_V[(v >> 10) & 3];
    out[4] = PASS_C[(v >> 12) & 15];
    out[5] = 0;
}

/* Count the words in a list file, or fetch word number idx into out.
   Words are runs of printable characters, 1 to 20 long. */
static long wordlist_scan(const char *path, long idx, char *out)
{
    FILE *f;
    char w[24];
    long count = 0;
    int c, n = 0;

    f = fopen(path, "r");
    if (!f) return -1L;
    for (;;) {
        c = fgetc(f);
        if (c > ' ' && c <= '~') { if (n < 21) w[n++] = (char)c; else n = 22; continue; }
        if (n > 0 && n <= 21) {
            w[n] = 0;
            if (out && count == idx) { strcpy(out, w); fclose(f); return count; }
            count++;
        }
        n = 0;
        if (c == EOF) break;
    }
    fclose(f);
    return (out && idx >= 0) ? -1L : count;
}

/* Build a passphrase of nw words.  Returns its strength in bits, 0 on
   failure.  rng must already be finalised for squeezing. */
static u16 gen_pass(SPONGE *rng, const char *wlist, u16 nw, char *out, u16 maxlen)
{
    char w[24];
    u8 b[4];
    u16 i, bits = 16, len = 0;
    long count = 0, idx;
    u32 pool = 65536UL, v;

    if (wlist) {
        count = wordlist_scan(wlist, -1L, NULL);
        if (count < 256) {
            printf("%s has %ld words; a list needs at least 256.\n", wlist, count);
            return 0;
        }
        for (bits = 8, pool = 256; (long)(pool * 2) <= count && bits < 20; bits++) pool <<= 1;
    }
    out[0] = 0;
    for (i = 0; i < nw; i++) {
        sp_squeeze(rng, b, 4);
        v = get_u32(b) & (pool - 1);             /* a power of two: no bias */
        if (wlist) {
            idx = (long)v;
            if (wordlist_scan(wlist, idx, w) < 0) { printf("Cannot read %s\n", wlist); return 0; }
        } else pass_word((u16)v, w);
        if (len + strlen(w) + 2 > maxlen) break;
        if (i) { strcat(out, " "); len++; }
        strcat(out, w); len = (u16)(len + strlen(w));
    }
    wipe(b, sizeof b); wipe(w, sizeof w);
    return (u16)(bits * nw);
}

/* The one place bytes move in or out of a container.  enc: input is
   plaintext and the output is ciphertext.  mac: compute both tags over
   the ciphertext.  cmpf: compare the result with that file instead of
   writing it.  0 ok, 1 read, 2 write, 3 stopped, 4 mismatch. */
static int lk_stream(FILE *in, FILE *out, FILE *cmpf, const LKKEYS *k,
                     const u8 *hdr, u32 len, u8 *tag1, u8 *tag2, int enc, int mac)
{
    SPONGE ks, mc;
    HMAC384 hm;
    u8 buf[CHUNK], pad[CHUNK], ref[CHUNK];
    u32 done;
    u16 n, i;
    int err = 0;

    sp_init(&ks); sp_absorb_str(&ks, "QBOOK-LOCKENC");
    sp_absorb(&ks, k->kenc, 32); sp_final(&ks, PAD_SHAKE);
    if (mac) {
        sp_init(&mc); sp_absorb_str(&mc, "QBOOK-LOCKMAC");
        sp_absorb(&mc, k->kmac, 32); sp_absorb(&mc, hdr, LK_MACED);
        hm_init(&hm, k->khm, 48);
        hm_update_str(&hm, "QBOOK-LOCKHM");
        hm_update(&hm, hdr, LK_MACED);
    }
    for (done = 0; done < len && !err; done += n) {
        n = (len - done) > CHUNK ? CHUNK : (u16)(len - done);
        if (fread(buf, 1, n, in) != n) { err = 1; break; }
        sp_squeeze(&ks, pad, n);
        if (enc) for (i = 0; i < n; i++) buf[i] ^= pad[i];     /* now ciphertext */
        if (mac) { sp_absorb(&mc, buf, n); hm_update(&hm, buf, n); }
        if (!enc) for (i = 0; i < n; i++) buf[i] ^= pad[i];    /* now plaintext */
        if (cmpf) {
            if (fread(ref, 1, n, cmpf) != n) err = 1;
            else if (memcmp(ref, buf, n) != 0) err = 4;
        } else if (out && fwrite(buf, 1, n, out) != n) err = 2;
        if (g_break) err = 3;
    }
    if (mac && !err) {
        sp_final(&mc, PAD_SHA3); sp_squeeze(&mc, tag1, 32);
        hm_final(&hm, tag2);
    }
    wipe(buf, CHUNK); wipe(pad, CHUNK); wipe(ref, CHUNK);
    wipe(&ks, sizeof ks); wipe(&mc, sizeof mc); wipe(&hm, sizeof hm);
    return err;
}

/* Turn one book into one container. */
static int lk_one(const char *bpath, const char *lpath, const char *pass,
                  const u8 *params, SPONGE *rng, int keep)
{
    FILE *bf, *lf;
    LKKEYS k;
    u8 hdr[LK_HDR], t1[32], t2[48];
    long size;
    int e, rc = 1;

    bf = fopen(bpath, "rb");
    if (!bf) { printf("Cannot read %s\n", bpath); return 1; }
    if (fseek(bf, 0L, SEEK_END) != 0 || (size = ftell(bf)) <= 0 ||
        fseek(bf, 0L, SEEK_SET) != 0) {
        printf("Cannot size %s\n", bpath); fclose(bf); return 1;
    }
    memset(hdr, 0, LK_HDR);
    memcpy(hdr, LK_MAGIC, 8);
    sp_squeeze(rng, hdr + 8, 32);                /* a salt of its own */
    memcpy(hdr + 40, params + 40, 12);           /* iter, N, R */
    put_u32(hdr + 52, (u32)size);
    if (lk_derive(pass, hdr, &k)) { fclose(bf); return 1; }

    lf = fopen_new(lpath);
    if (!lf) {
        printf(file_exists(lpath) ? "%s already exists.\n" : "Cannot create %s\n", lpath);
        fclose(bf); wipe(&k, sizeof k); return 1;
    }
    printf("Locking %s -> %s\n", bpath, lpath);
    if (fwrite(hdr, 1, LK_HDR, lf) != LK_HDR) e = 2;
    else e = lk_stream(bf, lf, NULL, &k, hdr, (u32)size, t1, t2, 1, 1);
    if (!e) {
        memcpy(hdr + 64, t1, 32);
        memcpy(hdr + 96, t2, 48);
        if (fseek(lf, 0L, SEEK_SET) != 0 || fwrite(hdr, 1, LK_HDR, lf) != LK_HDR) e = 2;
    }
    if (!e && disk_commit(lf)) e = 2;
    if (fclose(lf) != 0) e = 2;
    fclose(bf);
    if (e) {
        printf("%s\n", e == 3 ? "Stopped." : "Write failed (disk full or write-protected?).");
        remove(lpath);
        wipe(&k, sizeof k);
        return 1;
    }

    /* Read it back and check it gives the original bytes exactly, before
       anything is wiped.  The keys are still in hand, so this is quick. */
    lf = fopen(lpath, "rb");
    bf = fopen(bpath, "rb");
    if (lf && bf && fread(hdr, 1, LK_HDR, lf) == LK_HDR) {
        e = lk_stream(lf, NULL, NULL, &k, hdr, (u32)size, t1, t2, 0, 1);
        if (!e && (memcmp(t1, hdr + 64, 32) || memcmp(t2, hdr + 96, 48))) e = 4;
        if (!e && fseek(lf, (long)LK_HDR, SEEK_SET) == 0)
            e = lk_stream(lf, NULL, bf, &k, hdr, (u32)size, NULL, NULL, 0, 0);
        else if (!e) e = 1;
    } else e = 1;
    if (lf) fclose(lf);
    if (bf) fclose(bf);
    wipe(&k, sizeof k);
    if (e) {
        printf("The locked file does not read back as the original. Not keeping it.\n");
        remove(lpath);
        return 1;
    }
    printf("  checked: it unlocks to exactly the original %lu bytes.\n", (unsigned long)size);
    rc = 0;
    if (!keep) {
        printf("  wiping %s\n", bpath);
        if (wipe_file(bpath)) { printf("WARNING: %s was NOT wiped.\n", bpath); rc = 1; }
    }
    return rc;
}

static int cmd_lock(const char *name, int gen, u16 nwords, const char *wlist,
                    u16 secs, int keep)
{
    char bn[16], pa[32], pb[32], la[32], lb[32];
    static char pass[PASS_MAX], pass2[PASS_MAX];
    BOOK bk;
    SPONGE rng;
    u8 params[LK_HDR];
    u16 bits;
    int ha, hb, rc = 1;

    base_name(name, bn);
    strcpy(pa, bn); strcat(pa, ".QBA");
    strcpy(pb, bn); strcat(pb, ".QBB");
    strcpy(la, bn); strcat(la, ".LKA");
    strcpy(lb, bn); strcat(lb, ".LKB");
    ha = file_exists(pa); hb = file_exists(pb);
    if (!ha && !hb) { printf("Neither %s nor %s is here.\n", pa, pb); return 1; }
    if ((ha && file_exists(la)) || (hb && file_exists(lb))) {
        printf("%s already exists. Move it aside first.\n", ha && file_exists(la) ? la : lb);
        return 1;
    }
    /* Check the book over before locking it, and borrow the random
       generator state it was given at GEN time for the salts and, if
       asked, the passphrase: that entropy was measured and recorded. */
    if (book_open_mode(ha ? pa : pb, &bk, 0)) return 1;
    sp_init(&rng);
    sp_absorb_str(&rng, "QBOOK-LOCKRNG");
    sp_absorb(&rng, bk.h + 64, 32);
    sp_absorb(&rng, bk.h + 16, 16);
    absorb_clocks(&rng);
    sp_final(&rng, PAD_SHAKE);
    book_close(&bk);

    if (gen) {
        bits = gen_pass(&rng, wlist, nwords, pass, PASS_MAX);
        if (!bits) { wipe(&rng, sizeof rng); return 1; }
        printf("\nYour passphrase (%u bits of strength):\n\n    %s\n\n", bits, pass);
        if (bits < 64)
            printf("WARNING: under 64 bits. Ask for more words (/G:n), or use a longer\n"
                   "word list: a short list gives few bits per word.\n\n");
        printf("Write it down now, on paper, and send it to the other party by a\n");
        printf("different route from the locked file. QBOOK cannot recover it.\n");
        printf("Anyone watching this screen has it, so clear the screen when done.\n\n");
        if (ask_pass("Type it back to show you have it", pass2, PASS_MAX)) goto done;
        if (strcmp(pass, pass2) != 0) { printf("That does not match. Nothing locked.\n"); goto done; }
    } else {
        if (ask_pass("Passphrase", pass, PASS_MAX)) goto done;
        if (strlen(pass) < PASS_MIN) {
            printf("At least %d characters, please. A passphrase you thought of is\n", PASS_MIN);
            printf("probably weaker than it looks: /G makes a strong one for you.\n");
            goto done;
        }
        if (ask_pass("Again", pass2, PASS_MAX)) goto done;
        if (strcmp(pass, pass2) != 0) { printf("They do not match. Nothing locked.\n"); goto done; }
        printf("Strength unknown - QBOOK cannot judge a passphrase you chose.\n");
    }

    memset(params, 0, LK_HDR);
    lk_calibrate(params, secs);
    rc = 0;
    if (ha && lk_one(pa, la, pass, params, &rng, keep)) rc = 1;
    if (hb && lk_one(pb, lb, pass, params, &rng, keep)) rc = 1;
    if (!rc) {
        printf("\nDone. Send the locked file; keep the passphrase on another route.\n");
        printf("QBOOK SPLIT can halve a locked file as well, if you want both.\n");
    }
done:
    wipe(pass, PASS_MAX); wipe(pass2, PASS_MAX); wipe(&rng, sizeof rng);
    return rc;
}

/* Returns 1 if the file is a locked container, and fills hdr if given. */
static int lk_is_container(const char *path, u8 *hdr)
{
    FILE *f;
    u8 h[LK_HDR];
    int ok;

    f = fopen(path, "rb");
    if (!f) return 0;
    ok = (fread(h, 1, LK_HDR, f) == LK_HDR && memcmp(h, LK_MAGIC, 8) == 0);
    fclose(f);
    if (ok && hdr) memcpy(hdr, h, LK_HDR);
    return ok;
}

static int unlock_one(const char *lpath, const char *bpath, const char *pass)
{
    FILE *lf, *bf;
    BOOK bk;
    LKKEYS k;
    u8 hdr[LK_HDR], t1[32], t2[48];
    u32 len;
    u16 tries;
    int e, rc = 1;

    /* Opened for writing because the attempt count lives in the file and
       is written before the passphrase is tried, so that pulling the plug
       cannot undo it.  Write-protected media therefore cannot be
       unlocked in place; that is deliberate. */
    lf = fopen(lpath, "r+b");
    if (!lf) {
        printf("Cannot open %s for writing. If it is on a write-protected disk,\n", lpath);
        printf("copy it to a writable disk and unlock it there: QBOOK records the\n");
        printf("count of wrong passphrases inside the file itself.\n");
        return 1;
    }
    if (fread(hdr, 1, LK_HDR, lf) != LK_HDR || memcmp(hdr, LK_MAGIC, 8) != 0) {
        printf("%s is not a locked QBOOK file.\n", lpath);
        fclose(lf); return 1;
    }
    len = get_u32(hdr + 52);
    if (len < HDR_LEN || len > (u32)LK_MAXBODY) {
        printf("%s gives an impossible length; it is damaged.\n", lpath);
        fclose(lf); return 1;
    }
    if (file_exists(bpath)) {
        printf("%s already exists. Move it aside first.\n", bpath);
        fclose(lf); return 1;
    }
    tries = hdr[56];
    if (tries < 255) tries++;
    hdr[56] = (u8)tries;
    if (fseek(lf, 56L, SEEK_SET) != 0 || fputc((int)tries, lf) == EOF || disk_commit(lf)) {
        printf("Cannot record the attempt in %s. Not trying the passphrase.\n", lpath);
        fclose(lf); return 1;
    }
    if (tries > 1) printf("Wrong passphrases so far on this file: %u\n", (u16)(tries - 1));

    if (lk_derive(pass, hdr, &k)) { fclose(lf); return 1; }
    if (fseek(lf, (long)LK_HDR, SEEK_SET) != 0) { printf("Cannot read %s\n", lpath); goto out; }
    e = lk_stream(lf, NULL, NULL, &k, hdr, len, t1, t2, 0, 1);
    if (e) { printf("%s\n", e == 3 ? "Stopped." : "Cannot read the whole file."); goto out; }
    if (memcmp(t1, hdr + 64, 32) != 0 || memcmp(t2, hdr + 96, 48) != 0) {
        printf("\nWRONG PASSPHRASE (or the file has been altered). Nothing written.\n");
        printf("Attempts recorded in the file: %u. There is no limit and nothing is\n", tries);
        printf("destroyed, but see the README: a copy of this file can be attacked\n");
        printf("elsewhere without the count ever moving.\n");
        goto out;
    }
    /* Authentic.  Only now is any plaintext written. */
    bf = fopen_new(bpath);
    if (!bf) { printf("Cannot create %s\n", bpath); goto out; }
    if (fseek(lf, (long)LK_HDR, SEEK_SET) != 0) e = 1;
    else e = lk_stream(lf, bf, NULL, &k, hdr, len, NULL, NULL, 0, 0);
    if (!e && disk_commit(bf)) e = 2;
    if (fclose(bf) != 0) e = 2;
    if (e) {
        printf("Error writing %s.\n", bpath);
        if (wipe_file(bpath)) printf("WARNING: a partial codebook may remain in %s.\n", bpath);
        goto out;
    }
    if (book_open_mode(bpath, &bk, 0)) {
        printf("The unlocked file is not a valid codebook. Removing it.\n");
        wipe_file(bpath);
        goto out;
    }
    book_close(&bk);
    printf("Unlocked %s -> %s (%lu bytes). Run QBOOK INFO %s to check its\n",
           lpath, bpath, (unsigned long)len, bpath);
    printf("fingerprint against the other party's.\n");
    hdr[56] = 0;                                 /* a good passphrase clears it */
    if (fseek(lf, 56L, SEEK_SET) == 0 && fputc(0, lf) != EOF && !disk_commit(lf))
        rc = 0;
    else {
        printf("NOTE: %s is unlocked, but the attempt count could not be cleared.\n", lpath);
        rc = 0;
    }
out:
    if (fclose(lf) != 0 && rc == 0) printf("NOTE: closing %s reported an error.\n", lpath);
    wipe(&k, sizeof k);
    return rc;
}

static int cmd_unlock(const char *name)
{
    char bn[16], pa[32], pb[32], la[32], lb[32];
    static char pass[PASS_MAX];
    int ha, hb, rc = 1;

    base_name(name, bn);
    strcpy(pa, bn); strcat(pa, ".QBA");
    strcpy(pb, bn); strcat(pb, ".QBB");
    strcpy(la, bn); strcat(la, ".LKA");
    strcpy(lb, bn); strcat(lb, ".LKB");
    ha = file_exists(la); hb = file_exists(lb);
    if (!ha && !hb) { printf("Neither %s nor %s is here.\n", la, lb); return 1; }
    if (ask_pass("Passphrase", pass, PASS_MAX)) { wipe(pass, PASS_MAX); return 1; }
    rc = 0;
    if (ha && unlock_one(la, pa, pass)) rc = 1;
    if (hb && unlock_one(lb, pb, pass)) rc = 1;
    if (!rc) printf("The locked file is left in place; QBOOK WIPE it when you are sure.\n");
    wipe(pass, PASS_MAX);
    return rc;
}

/* ------------------------------------------------------------------ */
/* SPLIT / JOIN: two shares that are useless apart                      */
/*                                                                      */
/* share1 is random; share2 is the file XOR share1.  Either alone says  */
/* nothing about the file beyond its length.  Where LOCK leans on a     */
/* passphrase an attacker can grind at, this leans on nothing: send one */
/* share by email and the other on a floppy by post, and both routes    */
/* must be compromised.  The pad comes from the same measured hardware  */
/* entropy GEN uses, expanded with SHAKE256, so it is secure at 256     */
/* bits rather than information-theoretically perfect.                  */
/* ------------------------------------------------------------------ */

#define SP_MAGIC "QBSPLIT\032"
#define SP_HDR   72

static void sp_describe(const u8 *h, u16 n)
{
    if (n >= 8 && memcmp(h, MAGIC, 8) == 0) printf("  It is a QBOOK codebook.\n");
    else if (n >= 8 && memcmp(h, LK_MAGIC, 8) == 0) printf("  It is a locked QBOOK file.\n");
    else printf("  It is not something QBOOK recognises; check it is the right file.\n");
}

static int cmd_split(const char *inp, const char *o1, const char *o2, int waive)
{
    FILE *in, *f1, *f2;
    SPONGE pool, h1, h2;
    u8 hdr[SP_HDR], buf[CHUNK], pad[CHUNK], rec[10], dig[32];
    long size;
    u32 done;
    u16 n, i, bits;
    u8 fdrive;
    int e = 0;

    if (file_exists(o1) || file_exists(o2)) {
        printf("%s already exists.\n", file_exists(o1) ? o1 : o2); return 1;
    }
    in = fopen(inp, "rb");
    if (!in) { printf("Cannot open %s\n", inp); return 1; }
    if (fseek(in, 0L, SEEK_END) != 0 || (size = ftell(in)) <= 0 ||
        fseek(in, 0L, SEEK_SET) != 0) {
        printf("Cannot size %s\n", inp); fclose(in); return 1;
    }
    if (size > LK_MAXBODY) {
        printf("%s is larger than %ld bytes.\n", inp, LK_MAXBODY); fclose(in); return 1;
    }
    if (fread(hdr, 1, 8, in) == 8) sp_describe(hdr, 8);
    fseek(in, 0L, SEEK_SET);

    /* The pad must be as unguessable as the keys it hides, so it is built
       from the same hardware measurement GEN insists on. */
    sp_init(&pool);
    sp_absorb_str(&pool, "QBOOK-SPLITPOOL");
    absorb_clocks(&pool);
    memset(rec, 0, sizeof rec);
    fdrive = (u8)((o1[0] && o1[1] == ':' && (o1[0] | 0x20) == 'b') ? 1 : 0);
    bits = hw_leg(&pool, fdrive, rec);
    if (g_disk_changed) { disk_changed_msg(fdrive); fclose(in); wipe(&pool, sizeof pool); return 1; }
    if (bits < HW_NEED) {
        if (!waive) {
            printf("Only %u bits of hardware entropy (%u needed). Nothing split.\n", bits, HW_NEED);
            printf("Put a formatted disk in %c: and try again, or /X to go ahead with\n", 'A' + fdrive);
            printf("a pad built from the clocks alone, which is much weaker.\n");
            fclose(in); wipe(&pool, sizeof pool); return 1;
        }
        printf("WARNING: /X given - this pad rests on %u bits of hardware entropy.\n", bits);
    }
    absorb_clocks(&pool);
    sp_final(&pool, PAD_SHAKE);

    memset(hdr, 0, SP_HDR);
    memcpy(hdr, SP_MAGIC, 8);
    hdr[8] = 1;
    sp_squeeze(&pool, hdr + 16, 16);             /* pair ID, same in both */
    put_u32(hdr + 32, (u32)size);

    f1 = fopen_new(o1);
    if (!f1) { printf("Cannot create %s\n", o1); fclose(in); wipe(&pool, sizeof pool); return 1; }
    sp_init(&h1);
    if (fwrite(hdr, 1, SP_HDR, f1) != SP_HDR) e = 2;
    for (done = 0; done < (u32)size && !e; done += n) {
        n = ((u32)size - done) > CHUNK ? CHUNK : (u16)((u32)size - done);
        sp_squeeze(&pool, pad, n);
        sp_absorb(&h1, pad, n);
        if (fwrite(pad, 1, n, f1) != n) e = 2;
        if (g_break) e = 3;
    }
    wipe(&pool, sizeof pool);
    if (!e) {
        sp_final(&h1, PAD_SHA3); sp_squeeze(&h1, dig, 32);
        memcpy(hdr + 40, dig, 32);
        if (fseek(f1, 0L, SEEK_SET) != 0 || fwrite(hdr, 1, SP_HDR, f1) != SP_HDR) e = 2;
    }
    if (!e && disk_commit(f1)) e = 2;
    if (fclose(f1) != 0) e = 2;
    if (e) {
        printf("%s\n", e == 3 ? "Stopped." : "Write failed (disk full?).");
        fclose(in); remove(o1); wipe(pad, CHUNK); return 1;
    }

    /* Read share 1 back as the pad, so share 2 is built from what is
       actually on the disk rather than from memory. */
    f1 = fopen(o1, "rb");
    f2 = fopen_new(o2);
    if (!f1 || !f2) {
        printf("Cannot open %s\n", f1 ? o2 : o1);
        if (f1) fclose(f1);
        if (f2) { fclose(f2); remove(o2); }
        fclose(in); return 1;
    }
    hdr[8] = 2;
    memset(hdr + 40, 0, 32);
    sp_init(&h2);
    if (fseek(f1, (long)SP_HDR, SEEK_SET) != 0) e = 1;
    else if (fwrite(hdr, 1, SP_HDR, f2) != SP_HDR) e = 2;
    for (done = 0; done < (u32)size && !e; done += n) {
        n = ((u32)size - done) > CHUNK ? CHUNK : (u16)((u32)size - done);
        if (fread(pad, 1, n, f1) != n || fread(buf, 1, n, in) != n) { e = 1; break; }
        for (i = 0; i < n; i++) buf[i] ^= pad[i];
        sp_absorb(&h2, buf, n);
        if (fwrite(buf, 1, n, f2) != n) e = 2;
        if (g_break) e = 3;
    }
    if (!e) {
        sp_final(&h2, PAD_SHA3); sp_squeeze(&h2, dig, 32);
        memcpy(hdr + 40, dig, 32);
        if (fseek(f2, 0L, SEEK_SET) != 0 || fwrite(hdr, 1, SP_HDR, f2) != SP_HDR) e = 2;
    }
    if (!e && disk_commit(f2)) e = 2;
    if (fclose(f2) != 0) e = 2;
    fclose(f1); fclose(in);
    wipe(buf, CHUNK); wipe(pad, CHUNK);
    if (e) {
        printf("%s\n", e == 3 ? "Stopped." : "Failed while writing the second share.");
        remove(o2); remove(o1);
        return 1;
    }
    printf("\nSplit into %s and %s (%lu bytes each plus a header).\n",
           o1, o2, (unsigned long)size);
    printf("Send them by two routes that would not be compromised together.\n");
    printf("Either share alone gives nothing away. QBOOK JOIN puts them back.\n");
    if (!file_exists(inp)) return 0;
    printf("QBOOK WIPE %s when both shares are safely away.\n", inp);
    return 0;
}

static int cmd_join(const char *i1, const char *i2, const char *outp)
{
    FILE *f1, *f2, *out;
    SPONGE h1, h2;
    u8 a[SP_HDR], b[SP_HDR], ba[CHUNK], bb[CHUNK], d1[32], d2[32], first[8];
    u32 len, done;
    u16 n, i;
    int e = 0, got = 0;

    if (file_exists(outp)) { printf("%s already exists.\n", outp); return 1; }
    f1 = fopen(i1, "rb"); f2 = fopen(i2, "rb");
    if (!f1 || !f2) {
        printf("Cannot open %s\n", f1 ? i2 : i1);
        if (f1) fclose(f1);
        if (f2) fclose(f2);
        return 1;
    }
    if (fread(a, 1, SP_HDR, f1) != SP_HDR || fread(b, 1, SP_HDR, f2) != SP_HDR ||
        memcmp(a, SP_MAGIC, 8) != 0 || memcmp(b, SP_MAGIC, 8) != 0) {
        printf("Those are not both QBOOK split shares.\n");
        fclose(f1); fclose(f2); return 1;
    }
    if (memcmp(a + 16, b + 16, 16) != 0) {
        printf("These two shares are from different splits. Find the matching pair.\n");
        fclose(f1); fclose(f2); return 1;
    }
    if (a[8] == b[8]) {
        printf("Both files are share %u. You need share 1 and share 2.\n", (u16)a[8]);
        fclose(f1); fclose(f2); return 1;
    }
    len = get_u32(a + 32);
    if (len != get_u32(b + 32) || len == 0 || len > (u32)LK_MAXBODY) {
        printf("The two shares disagree about the length; one is damaged.\n");
        fclose(f1); fclose(f2); return 1;
    }
    out = fopen_new(outp);
    if (!out) { printf("Cannot create %s\n", outp); fclose(f1); fclose(f2); return 1; }
    sp_init(&h1); sp_init(&h2);
    for (done = 0; done < len && !e; done += n) {
        n = (len - done) > CHUNK ? CHUNK : (u16)(len - done);
        if (fread(ba, 1, n, f1) != n || fread(bb, 1, n, f2) != n) { e = 1; break; }
        sp_absorb(&h1, ba, n); sp_absorb(&h2, bb, n);
        for (i = 0; i < n; i++) ba[i] ^= bb[i];
        if (!got) { memcpy(first, ba, n < 8 ? n : 8); got = (int)(n < 8 ? n : 8); }
        if (fwrite(ba, 1, n, out) != n) e = 2;
        if (g_break) e = 3;
    }
    sp_final(&h1, PAD_SHA3); sp_squeeze(&h1, d1, 32);
    sp_final(&h2, PAD_SHA3); sp_squeeze(&h2, d2, 32);
    if (!e && memcmp(d1, a + 40, 32) != 0) e = 4;
    if (!e && memcmp(d2, b + 40, 32) != 0) e = 5;
    if (!e && disk_commit(out)) e = 2;
    if (fclose(out) != 0) e = 2;
    fclose(f1); fclose(f2);
    wipe(ba, CHUNK); wipe(bb, CHUNK);
    if (e) {
        if (e == 4 || e == 5) printf("%s is damaged: its contents do not match its own\n"
                                     "checksum. The file was corrupted in transit.\n",
                                     e == 4 ? i1 : i2);
        else printf("%s\n", e == 3 ? "Stopped." : e == 1 ? "A share ended early."
                                                         : "Write failed.");
        if (wipe_file(outp)) printf("WARNING: a partial file may remain in %s.\n", outp);
        return 1;
    }
    printf("Joined into %s (%lu bytes).\n", outp, (unsigned long)len);
    sp_describe(first, (u16)got);
    printf("Wipe both shares once you have checked it.\n");
    return 0;
}

static int cmd_info(const char *bookp)
{
    BOOK bk;
    u8 lh[LK_HDR];
    u16 lo, hi, olo, ohi;
    long fs, fr;
    int i, fe;
    if (lk_is_container(bookp, lh)) {
        printf("File        : %s\n", bookp);
        printf("State       : LOCKED (QBOOK UNLOCK to open it)\n");
        printf("Holds       : %lu bytes\n", (unsigned long)get_u32(lh + 52));
        printf("Key settings: %lu PBKDF2-HMAC-SHA-384 rounds, then ROMix over\n",
               (unsigned long)get_u32(lh + 40));
        printf("              %lu KB x %lu passes\n",
               (unsigned long)(get_u32(lh + 44) * 64UL / 1024UL),
               (unsigned long)get_u32(lh + 48));
        printf("Wrong tries : %u recorded in this file\n", (u16)lh[56]);
        printf("Nothing else can be told without the passphrase, including whether\n");
        printf("the codebook inside is sound.\n");
        return 0;
    }
    if (book_open_mode(bookp, &bk, 0)) return 1;
    send_range(&bk, bk.side, &lo, &hi);
    send_range(&bk, (u8)(bk.side == 'A' ? 'B' : 'A'), &olo, &ohi);
    printf("Codebook    : %s\n", bookp);
    printf("Side        : %c\n", bk.side);
    printf("Book ID     : ");
    for (i = 0; i < 8; i++) printf("%02X", bk.h[16 + i]);
    if (bk.h[106] == 'K') {
        u8 fp[32];
        printf("\nFingerprint : ");
        fflush(stdout);
        if ((fe = book_fingerprint(&bk, fp)) != 0) {
            printf(fe == 2 ? "CANNOT CHECK: a page has an unknown status value.\n"
                           : "CANNOT CHECK: the book could not be read.\n");
            printf("              Do not use this book until it can be checked.\n");
            book_close(&bk);
            return 3;
        } else if (memcmp(fp, bk.h + 32, 32) != 0) {
            print_fp(fp, 16);
            printf("\n              DOES NOT MATCH the value stored at GEN (");
            print_fp(bk.h + 32, 4);
            printf("...).\n              This book has been altered or damaged. Do not use it.\n");
            book_close(&bk);
            return 2;
        } else {
            print_fp(fp, 16);
            printf("\n              (recomputed from all %u pages; compare with the other party)", bk.pages);
        }
    } else {
        /* Showing the stored value would let a tampered 1.6 book, with its
           'K' marker cleared, display the genuine fingerprint's opening
           digits.  So old-format books show none. */
        printf("\nFingerprint : NONE. Book made before QBOOK 1.6, whose fingerprint did\n"
               "              not cover the keys. Its integrity cannot be checked;\n"
               "              make a new book with 1.6.");
    }
    printf("\nPages       : %u total\n", bk.pages);
    if (bk.h[107] == 'X') {
        printf("Made by     : QBOOK.EXE "); print_fp(bk.h + 108, 8);
        if (g_sealed == 1)
            printf(memcmp(bk.h + 108, g_exe_id, 16) == 0 ? " (this QBOOK.EXE)\n"
                                                         : " (NOT the QBOOK.EXE running now)\n");
        else printf("\n");
    }
    if (bk.h[104] == 'E') {
        printf("Entropy     : hardware %u bits (floppy %u, hard disk %u), %s %u bits\n",
               get_u16(bk.h + 96) + get_u16(bk.h + 98), get_u16(bk.h + 96),
               get_u16(bk.h + 98), (bk.h[105] & 2) ? "dice" : "keystrokes", get_u16(bk.h + 102));
        if (bk.h[105] & 1)
            printf("              MADE WITH /X: hardware requirement waived. Someone who\n"
                   "              recorded the keyboard and screen could rebuild this book.\n");
    } else {
        printf("Entropy     : not recorded (book made before QBOOK 1.4)\n");
    }
    fs = count_free(&bk, lo, hi);
    fr = count_free(&bk, olo, ohi);
    if (fs < 0 || fr < 0) {
        printf("Pages       : CANNOT READ the page list. Do not use this book.\n");
        book_close(&bk);
        return 3;
    }
    printf("Can send    : %ld more (pages %u-%u)\n", fs, lo, hi - 1);
    printf("Can receive : %ld more (pages %u-%u)\n", fr, olo, ohi - 1);
    book_close(&bk);
    return 0;
}

static int hexeq(const u8 *d, const char *hex)
{
    int i, n = (int)(strlen(hex) / 2);
    char t[3];
    for (i = 0; i < n; i++) {
        sprintf(t, "%02x", d[i]);
        if (t[0] != hex[2 * i] || t[1] != hex[2 * i + 1]) return 0;
    }
    return 1;
}

#ifdef __TURBOC__
/* TEST /V: the same text drawn with hard edges and with the TEMPEST
   rendering, for comparing by eye - or with a receiver held near the
   monitor, which is the test that actually matters. */
static void vga_demo(void)
{
    static const char *txt[4] = {
        "THE QUICK BROWN FOX JUMPS OVER THE LAZY",
        "dog. 0123456789 !\"#$%&'()*+,-./:;<=>?@[",
        "Meet at the BBS at 2300. Bring the 5.25",
        "inch disks and the codebook. ||||| #####" };
    u8 row[40];
    u16 k;
    int i, j, filt;
    disp_begin();
    disp_text(0, "QBOOK TEMPEST display test");
    for (filt = 0; filt < 2; filt++) {
        disp_text(filt ? 12 : 2, filt ? "Filtered, random low bits (QBOOK /V):"
                                       : "Hard-edged (ordinary rendering):");
        for (i = 0; i < 4; i++) {
            for (j = 0; j < 40; j++) row[j] = (u8)(txt[i][j] ? txt[i][j] : ' ');
            vga_row((filt ? 14 : 4) + i * 2, row, filt);
        }
    }
    disp_text(STROW, "Esc to exit");
    do wait_key(0, &k); while ((k & 0xFF) != 27);
    disp_end();
}
#endif

static int cmd_test(void)
{
    static u8 big[200], big2[512];
    static HMAC384 hm;
    u8 out[48];
    SPONGE s;
    u32 t0, t1, n;
    u16 q, i;
    static const u16 SQSTEP[8] = { 1, 7, 135, 1, 136, 137, 64, 31 };
    int ok = 1, r;

    sha3_256((const u8 *)"", 0, out);
    r = hexeq(out, "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a");
    printf("SHA3-256('')            %s\n", r ? "ok" : "FAIL"); ok &= r;

    sha3_256((const u8 *)"abc", 3, out);
    r = hexeq(out, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    printf("SHA3-256('abc')         %s\n", r ? "ok" : "FAIL"); ok &= r;

    memset(big, 0xA3, 200);
    sha3_256(big, 200, out);
    r = hexeq(out, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787");
    printf("SHA3-256(200 x A3)      %s\n", r ? "ok" : "FAIL"); ok &= r;

    sp_init(&s); sp_final(&s, PAD_SHAKE); sp_squeeze(&s, out, 32);
    r = hexeq(out, "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f");
    printf("SHAKE256('', 32)        %s\n", r ? "ok" : "FAIL"); ok &= r;

    /* The two tests below cover absorbing and squeezing in several calls,
       across the sponge's 136-byte rate boundary, which is where hand-written
       Keccak code goes wrong (CVE-2022-37454 was exactly this).  QBOOK uses
       these paths for every message: the keystream is squeezed 512 bytes at
       a time and the MAC absorbs the ciphertext in the same pieces. */
    sp_init(&s);                                 /* 200 x A3, awkward splits */
    sp_absorb(&s, big, 1); sp_absorb(&s, big + 1, 134); sp_absorb(&s, big + 135, 0);
    sp_absorb(&s, big + 135, 1); sp_absorb(&s, big + 136, 64);
    sp_final(&s, PAD_SHA3); sp_squeeze(&s, out, 32);
    r = hexeq(out, "79f38adec5c20307a98ef76e8324afbfd46cfd81b22e3973c65fa1bd9de31787");
    printf("SHA3-256 split absorb   %s\n", r ? "ok" : "FAIL"); ok &= r;

    sp_init(&s); sp_final(&s, PAD_SHAKE);        /* SHAKE256('', 512 bytes) */
    for (q = 0, i = 0; q < 512; i++) {
        u16 k = SQSTEP[i & 7];
        if (q + k > 512) k = (u16)(512 - q);
        sp_squeeze(&s, big2 + q, k); sp_squeeze(&s, big2 + q, 0);
        q = (u16)(q + k);
    }
    sha3_256(big2, 512, out);
    r = hexeq(out, "f758de459963f104daad27582204ddb6730c73b12dfbb359a10d97ed77ffd09b");
    printf("SHAKE256 split squeeze  %s\n", r ? "ok" : "FAIL"); ok &= r;

    sha384((const u8 *)"", 0, out);
    r = hexeq(out, "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b");
    printf("SHA-384('')             %s\n", r ? "ok" : "FAIL"); ok &= r;

    sha384((const u8 *)"abc", 3, out);
    r = hexeq(out, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    printf("SHA-384('abc')          %s\n", r ? "ok" : "FAIL"); ok &= r;

    sha384((const u8 *)"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
           "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112, out);
    r = hexeq(out, "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039");
    printf("SHA-384(112 bytes)      %s\n", r ? "ok" : "FAIL"); ok &= r;

    memset(big, 0x0B, 20);
    hm_init(&hm, big, 20); hm_update_str(&hm, "Hi There"); hm_final(&hm, out);
    r = hexeq(out, "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6");
    printf("HMAC-SHA-384 RFC4231 #1 %s\n", r ? "ok" : "FAIL"); ok &= r;

    hm_init(&hm, (const u8 *)"Jefe", 4); hm_update_str(&hm, "what do ya want for nothing?");
    hm_final(&hm, out);
    r = hexeq(out, "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649");
    printf("HMAC-SHA-384 RFC4231 #2 %s\n", r ? "ok" : "FAIL"); ok &= r;

    memset(big, 0xAA, 131);
    hm_init(&hm, big, 131); hm_update_str(&hm, "Test Using Larger Than Block-Size Key - Hash Key First");
    hm_final(&hm, out);
    r = hexeq(out, "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952");
    printf("HMAC-SHA-384 RFC4231 #6 %s\n", r ? "ok" : "FAIL"); ok &= r;

    printf("Timing Keccak-f[1600]...");
    fflush(stdout);
    t0 = bios_ticks();
    while ((t1 = bios_ticks()) == t0) ;
    n = 0;
    while (bios_ticks() - t1 < 37) { keccakf(s.st); n++; }   /* ~2 s */
    printf(" %lu per second (about %lu bytes/s encrypting)\n",
           (unsigned long)(n * 182UL / 370UL),
           (unsigned long)(n * 182UL / 370UL * 136UL / 2UL));
    printf("Program self-check takes about %lu s here (one SHA3-256 pass).\n",
           (unsigned long)(90000UL / 136UL * 370UL / 182UL / (n ? n : 1UL)) + 1UL);
    printf("Timing SHA-384...");
    fflush(stdout);
    t0 = bios_ticks();
    while ((t1 = bios_ticks()) == t0) ;
    n = 0;
    while (bios_ticks() - t1 < 37) { sha512_block(hm.in.H, big); n++; }   /* ~2 s */
    printf(" %lu blocks per second (about %lu bytes/s of HMAC)\n",
           (unsigned long)(n * 182UL / 370UL), (unsigned long)(n * 182UL / 370UL * 128UL));
    self_check(1);
    printf("Program seal            %s\n", g_sealed == 1 ? "ok" : g_sealed == -2 ? "BROKEN (file altered)" :
           g_sealed == -3 ? "n/a (host build)" : "NONE (not sealed)");
    if (g_sealed == -2) ok = 0;
    printf(ok ? "All self-tests passed.\n" : "SELF-TEST FAILED. Do not use this build.\n");
#ifdef __TURBOC__
    if (ok && g_want_vga) vga_demo();
#endif
    return ok ? 0 : 2;
}

/* ------------------------------------------------------------------ */

static void usage(void)
{
    printf("QBOOK 1.8.3 - post-quantum codebook cipher (SHA-3/SHAKE256 + HMAC-SHA-384)\n\n");
    printf("  QBOOK GEN  name [pages] [/D] [/X]  new codebook pair name.QBA + name.QBB\n");
    printf("                                     (default %u pages, max %u; /D = dice;\n", DEFPAGES, MAXPAGES);
    printf("                                     /X = allow without hardware entropy)\n");
    printf("  QBOOK ENC  book infile outfile [/K] encrypt, then wipe infile (/K keeps it)\n");
    printf("  QBOOK ENC  book - outfile          type the message; never touches disk\n");
    printf("  QBOOK DEC  book infile             verify, decrypt to screen only\n");
    printf("  QBOOK DEC  book infile outfile     verify, decrypt to a file\n");
    printf("  QBOOK WIPE file [file...] [/Y]     overwrite 3x and delete (wildcards ok)\n");
    printf("  QBOOK WIPE /F drive                overwrite all free space, e.g. A:\n");
    printf("  QBOOK INFO book                    show side, fingerprint, pages left\n");
    printf("  QBOOK TEST [/V]                    self-test; /V adds a display test\n");
    printf("  QBOOK SAMPLE file [A:|B:] [/R:n]   record raw hardware timings to file\n");
    printf("  QBOOK ASSESS file                  re-score a SAMPLE file\n");
    printf("  QBOOK VERIFY [file]                SHA-384/SHA3-256 of a file; seal check\n");
    printf("  QBOOK CHECK                        seal, launch chain, resident programs\n");
    printf("Display options (also from SET QBOOK=...):\n");
    printf("  /V  TEMPEST display: filtered font, random low bits (VGA/MCGA)\n");
    printf("  /L  show messages one line at a time   /N  no echo when typing\n");
    printf("  LOCK/UNLOCK book   passphrase-protect both halves for transit\n");
    printf("  SPLIT file a b     two shares, useless apart; JOIN a b file\n");
    printf("  /G[:n]  LOCK makes the passphrase (n words, default 5)\n");
    printf("  /W:file LOCK takes its words from that list instead\n");
    printf("  /C:n    seconds to spend deriving the key (default 30)\n");
    printf("  /S  scrambled keyboard when typing a message: a new random key\n");
    printf("      for every character, shown on screen (implies /N)\n");
    printf("  /T:n  blank the screen after n idle seconds (default 30, 0 = off)\n");
}

static int is_flag(const char *s, int c)
{
    return (s[0] == '/' || s[0] == '-') && (s[1] == c || s[1] == c + 32) && s[2] == 0;
}

/* Display options, allowed both on the command line and in the QBOOK
   environment variable (e.g. SET QBOOK=/V /L /T:20 in AUTOEXEC.BAT). */
static int display_flag(const char *s)
{
    long t;
    if (is_flag(s, 'V')) { g_want_vga = 1; return 1; }
    if (is_flag(s, 'L')) { g_line_mode = 1; return 1; }
    if (is_flag(s, 'N')) { g_noecho = 1; return 1; }
    if (is_flag(s, 'S')) { g_scramble = 1; g_noecho = 1; return 1; }
    if ((s[0] == '/' || s[0] == '-') && (s[1] == 'T' || s[1] == 't') && s[2] == ':') {
        t = atol(s + 3);
        if (t < 0 || t > 3600 || (s[3] < '0' || s[3] > '9')) return 0;
        g_idle = (u16)t;
        return 1;
    }
    return 0;
}

static int env_flags(void)
{
    static char e[80];
    char *v = getenv("QBOOK"), *tok;
    if (!v) return 0;
    strncpy(e, v, sizeof e - 1);
    e[sizeof e - 1] = 0;
    for (tok = strtok(e, " \t"); tok; tok = strtok(NULL, " \t"))
        if (!display_flag(tok)) {
            printf("Unknown option in QBOOK environment variable: %s\n", tok);
            return 1;
        }
    return 0;
}

#define MAXARGS 80
static char *POS[MAXARGS];

int main(int argc, char **argv)
{
    int i, np = 0, dice = 0, keep = 0, yes = 0, freesp = 0, waive = 0, gen = 0;
    long nwords = 5, lsecs = 30;
    char *wlist = NULL;
    long revs = 400;
    long pages = DEFPAGES;
    char *cmd;

    signal(SIGINT, on_break);
#ifdef __TURBOC__
    harderr(crit_handler);
#endif
    if (argc >= 1 && argv[0]) g_self = argv[0];
    if (argc < 2) { usage(); return 1; }
    if (env_flags()) return 1;
    cmd = argv[1];
    for (i = 2; i < argc; i++) {
        if (display_flag(argv[i])) continue;
        if (is_flag(argv[i], 'D')) dice = 1;
        else if (is_flag(argv[i], 'X')) waive = 1;
        else if ((argv[i][0] == '/' || argv[i][0] == '-') && (argv[i][1] | 0x20) == 'r'
                 && argv[i][2] == ':') {
            revs = atol(argv[i] + 3);
            if (revs < 20 || revs > 4000) { printf("/R:n must be 20-4000.\n"); return 1; }
        }
        else if (is_flag(argv[i], 'G')) gen = 1;
        else if ((argv[i][0] == '/' || argv[i][0] == '-') && (argv[i][1] | 0x20) == 'g'
                 && argv[i][2] == ':') {
            gen = 1; nwords = atol(argv[i] + 3);
            if (nwords < 4 || nwords > 16) { printf("/G:n must be 4-16 words.\n"); return 1; }
        }
        else if ((argv[i][0] == '/' || argv[i][0] == '-') && (argv[i][1] | 0x20) == 'w'
                 && argv[i][2] == ':') wlist = argv[i] + 3;
        else if ((argv[i][0] == '/' || argv[i][0] == '-') && (argv[i][1] | 0x20) == 'c'
                 && argv[i][2] == ':') {
            lsecs = atol(argv[i] + 3);
            if (lsecs < 5 || lsecs > 600) { printf("/C:n must be 5-600 seconds.\n"); return 1; }
        }
        else if (is_flag(argv[i], 'K')) keep = 1;
        else if (is_flag(argv[i], 'Y')) yes = 1;
        else if (is_flag(argv[i], 'F')) freesp = 1;
        else if ((argv[i][0] == '/' || argv[i][0] == '-') && argv[i][1] && argv[i][2] == 0) {
            printf("Unknown option %s\n", argv[i]); return 1;
        }
        else if (np < MAXARGS) POS[np++] = argv[i];
        else { printf("Too many arguments.\n"); return 1; }
    }

    if (g_want_vga && !vga_available()) {
        printf("/V needs a VGA or MCGA display adapter, and none was found.\n");
        printf("No TEMPEST-protected display is possible on this machine.\n");
        return 1;
    }
    /* Anything that touches keys or plaintext first checks the program. */
    if (streqi(cmd, "GEN") || streqi(cmd, "ENC") || streqi(cmd, "DEC") ||
        streqi(cmd, "WIPE") || streqi(cmd, "INFO") || streqi(cmd, "LOCK") ||
        streqi(cmd, "UNLOCK") || streqi(cmd, "SPLIT") || streqi(cmd, "JOIN")) {
        if (self_check(0)) return 2;
        if (!streqi(cmd, "WIPE") && !streqi(cmd, "INFO") && !streqi(cmd, "JOIN"))
            launch_warnings();
    }
    if (streqi(cmd, "VERIFY") && np <= 1) return cmd_verify(np ? POS[0] : NULL);
    if (streqi(cmd, "CHECK") && np == 0) return cmd_check();
    if (streqi(cmd, "GEN") && (np == 1 || np == 2)) {
        if (np == 2) pages = atol(POS[1]);
        if (pages < 2 || pages > (long)MAXPAGES) {
            printf("Pages must be 2-%u.\n", MAXPAGES); return 1;
        }
        return cmd_gen(POS[0], (u16)pages, dice, waive);
    }
    if (streqi(cmd, "ENC") && np == 3) return cmd_enc(POS[0], POS[1], POS[2], keep);
    if (streqi(cmd, "DEC") && np == 2) return cmd_dec(POS[0], POS[1], NULL);
    if (streqi(cmd, "DEC") && np == 3) return cmd_dec(POS[0], POS[1], POS[2]);
    if (streqi(cmd, "WIPE") && freesp && np == 1) return wipe_free(POS[0]);
    if (streqi(cmd, "WIPE") && !freesp && np >= 1) return cmd_wipe(POS, np, yes);
    if (streqi(cmd, "INFO") && np == 1) return cmd_info(POS[0]);
    if (streqi(cmd, "LOCK") && np == 1)
        return cmd_lock(POS[0], gen, (u16)nwords, wlist, (u16)lsecs, keep);
    if (streqi(cmd, "UNLOCK") && np == 1) return cmd_unlock(POS[0]);
    if (streqi(cmd, "SPLIT") && np == 3) return cmd_split(POS[0], POS[1], POS[2], waive);
    if (streqi(cmd, "JOIN") && np == 3) return cmd_join(POS[0], POS[1], POS[2]);
    if (streqi(cmd, "ASSESS") && np == 1) return cmd_assess(POS[0]);
    if (streqi(cmd, "SAMPLE") && (np == 1 || np == 2)) {
        u8 fd = (u8)((np == 2 && (POS[1][0] | 0x20) == 'b') ? 1 : 0);
        return cmd_sample(POS[0], fd, (u16)revs);
    }
    if (streqi(cmd, "TEST")) return cmd_test();
    usage();
    return 1;
}
