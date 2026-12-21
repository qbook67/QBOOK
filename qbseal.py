#!/usr/bin/env python3
"""qbseal.py - seal a QBOOK.EXE you have built and checked.

  python3 qbseal.py QBOOK.EXE          seal it (replaces any old seal)
  python3 qbseal.py --check QBOOK.EXE  check a seal and print the hashes

The seal is 88 bytes appended after the DOS program image (which DOS
never loads): "QBSEAL01", SHA3-256 of the image, SHA-384 of the image.
QBOOK checks it before handling keys, so a damaged, infected or
carelessly patched copy refuses to run.  A seal is not a signature:
anyone can reseal a modified program.  What you trust is the SHA-384 of
the whole sealed file, obtained from the builder by another route.

Copyright (C) 2026 qbook67
SPDX-License-Identifier: GPL-3.0-or-later

Free software under the GNU General Public License, version 3 or later,
with additional terms under section 7 of that licence: the origin of this
software must not be misrepresented, a modified version must be marked as
different and must not be called QBOOK, and the author attribution and
security notices in README.TXT must be preserved.  See LICENSE and
LICENSE-ADDITIONAL.txt.  There is NO WARRANTY.
"""
import hashlib, struct, sys

MAGIC = b"QBSEAL01"


def image_len(data):
    if data[:2] != b"MZ":
        sys.exit("Not a DOS .EXE file.")
    last, pages = struct.unpack_from("<HH", data, 2)
    n = pages * 512 - (512 - last if last else 0)
    if n > len(data):
        sys.exit("EXE header claims more data than the file holds.")
    return n


def main():
    args = sys.argv[1:]
    check = "--check" in args
    args = [a for a in args if a != "--check"]
    if len(args) != 1:
        sys.exit(__doc__)
    path = args[0]
    data = open(path, "rb").read()
    n = image_len(data)
    img, tail = data[:n], data[n:]
    seal = MAGIC + hashlib.sha3_256(img).digest() + hashlib.sha384(img).digest()
    if check:
        state = ("intact" if tail == seal else "none" if not tail else "BROKEN")
        print(f"{path}: seal {state}")
    else:
        if tail and not tail.startswith(MAGIC):
            sys.exit("Unexpected data after the program image; not sealing.")
        data = img + seal
        open(path, "wb").write(data)
        print(f"Sealed {path}.")
    print("SHA-384 (whole file):", hashlib.sha384(data).hexdigest())
    print("SHA3-256 (whole file):", hashlib.sha3_256(data).hexdigest())


if __name__ == "__main__":
    main()
