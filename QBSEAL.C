/*
 * QBSEAL.C  -  seal or check a QBOOK.EXE, under DOS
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
 * Version 1.6
 *
 *   QBSEAL QBOOK.EXE        seal it (replaces an existing seal)
 *   QBSEAL /C QBOOK.EXE     check a seal and show the file's hashes
 *
 * The seal is 88 bytes after the DOS program image, which DOS never
 * loads: "QBSEAL01", SHA3-256 of the image, SHA-384 of the image.
 * QBOOK checks it before handling keys, so a damaged, infected or
 * carelessly patched copy refuses to run.
 *
 * A seal is not a signature: anyone can reseal a changed program.  What
 * you trust is the SHA-384 of the whole sealed file, which this program
 * prints, and which you get from the builder by some other route.
 *
 * The hashing and the seal check are in QBHASH.H, the same code QBOOK.C
 * uses.  Before sealing anything QBSEAL runs known-answer tests on both
 * hashes, so a build with broken hashing cannot write a bad seal.
 *
 *   Build:  tcc -ms -O -G -Z QBSEAL.C       (add -1 for 186/286 code)
 *   Host:   gcc -x c -std=c89 -O2 -o qbseal QBSEAL.C
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

#ifndef __TURBOC__
#define far
#endif

#define QBH_NO_HMAC
#include "QBHASH.H"

static int hex_is(const u8 *d, const char *hex)
{
    int i, n = (int)(strlen(hex) / 2);
    char t[3];
    for (i = 0; i < n; i++) {
        sprintf(t, "%02x", d[i]);
        if (t[0] != hex[2 * i] || t[1] != hex[2 * i + 1]) return 0;
    }
    return 1;
}

/* FIPS 202 and FIPS 180-4 known answers, plus one message long enough
   to need two SHA-384 blocks. */
static int self_test(void)
{
    u8 out[48];
    int ok = 1;
    sha3_256((const u8 *)"abc", 3, out);
    ok &= hex_is(out, "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532");
    sha384((const u8 *)"abc", 3, out);
    ok &= hex_is(out, "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7");
    sha384((const u8 *)"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmn"
           "hijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", 112, out);
    ok &= hex_is(out, "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039");
    return ok;
}

static void show_hashes(const char *path, EXEINFO *x)
{
    printf("File        : %s, %ld bytes\n", path, x->size);
    printf("SHA-384     : "); print_groups(x->file384, 48, "              ");
    printf("SHA3-256    : "); print_groups(x->file3, 32, "              ");
}

static void usage(void)
{
    printf("QBSEAL 1.6 - seal or check a QBOOK.EXE\n\n");
    printf("  QBSEAL file        seal it (replaces an existing seal)\n");
    printf("  QBSEAL /C file     check its seal and show its hashes\n\n");
    printf("A seal catches damage and viruses; it is not a signature.  Trust the\n");
    printf("SHA-384 of the sealed file, checked against one you got another way.\n");
}

int main(int argc, char **argv)
{
    static EXEINFO x;
    static u8 seal[SEAL_LEN];
    FILE *f;
    const char *path;
    int check = 0, rc;

    if (argc == 3 && (argv[1][0] == '/' || argv[1][0] == '-') &&
        (argv[1][1] == 'C' || argv[1][1] == 'c') && argv[1][2] == 0) {
        check = 1; path = argv[2];
    } else if (argc == 2) {
        path = argv[1];
    } else {
        usage(); return 1;
    }

    if (!self_test()) {
        printf("QBSEAL's own hash self-test FAILED. This build cannot be trusted\n"
               "to make or check seals. Nothing done.\n");
        return 3;
    }

    printf("Hashing %s...", path); fflush(stdout);
    rc = exe_examine(path, &x, 1);
    printf(" done\n");
    if (rc == 3) { printf("Cannot read %s\n", path); return 1; }
    if (rc == 4) { printf("%s is not a DOS program (.EXE). Nothing done.\n", path); return 1; }

    if (check) {
        show_hashes(path, &x);
        printf("Seal        : %s\n", rc == 0 ? "intact (SHA3-256 and SHA-384 of the image both match)"
                                     : rc == 1 ? "none" : "BROKEN - this program has been altered");
        return rc == 0 ? 0 : 2;
    }

    /* Seal.  The only thing allowed after the image is an old seal. */
    if (x.size != x.image && !(x.size == x.image + SEAL_LEN && memcmp(x.seal, SEALMAGIC, 8) == 0)) {
        printf("%s has %ld unexpected bytes after the program image.\n"
               "Not sealing: find out what they are first.\n", path, x.size - x.image);
        return 2;
    }
    if (rc == 2)
        printf("Note: the old seal did not match. Resealing - make sure this is\n"
               "the build you meant to seal.\n");
    memcpy(seal, SEALMAGIC, 8);
    memcpy(seal + 8, x.img3, 32);
    memcpy(seal + 40, x.img384, 48);
    f = fopen(path, "r+b");
    if (!f) { printf("Cannot open %s for writing (write-protected?)\n", path); return 1; }
    if (fseek(f, x.image, SEEK_SET) != 0 || fwrite(seal, 1, SEAL_LEN, f) != SEAL_LEN) {
        fclose(f);
        printf("Write failed. %s may now be damaged: rebuild it.\n", path);
        return 1;
    }
    if (fclose(f) != 0) { printf("Write failed. %s may now be damaged.\n", path); return 1; }

    /* Read it back and check it the way QBOOK will. */
    rc = exe_examine(path, &x, 1);
    if (rc != 0) { printf("The seal did not read back correctly. Rebuild and try again.\n"); return 2; }
    printf("Sealed.\n");
    show_hashes(path, &x);
    printf("Write the SHA-384 down.  The other party should check their copy\n"
           "against it, by some route other than the disk the program came on.\n");
    return 0;
}
