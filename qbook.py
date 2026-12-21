#!/usr/bin/env python3
"""qbook.py 1.8.1 - modern-machine companion to QBOOK.EXE (same file formats).

Independent implementation using Python's hashlib (SHA-3, SHAKE, SHA-384)
and hmac, so one party can be on DOS and the other on anything with
Python 3.6+.  Message format Q2 (QBOOK 1.6 and later): every message
carries a SHA3-256 tag and an HMAC-SHA-384 tag, and both must verify.

  qbook.py gen  NAME [pages]            (uses os.urandom; pages 2-30000)
  qbook.py lock   NAME [opts]           lock both halves with a passphrase
  qbook.py unlock NAME                  undo it (exactly the same bytes)
  qbook.py split  FILE SHARE1 SHARE2    two shares, useless apart
  qbook.py join   SHARE1 SHARE2 FILE    put them back together

lock options: --generate[=N] a passphrase of N words (default 5, 16 bits
each), --words FILE to draw them from your own list, --iter N and
--passes N for the key derivation.  The defaults are deliberately modest
because the other party may be unlocking this on a 286: raise them only
if both machines are fast.
  qbook.py enc  BOOK INFILE OUTFILE
  qbook.py dec  BOOK INFILE [OUTFILE]   (no OUTFILE: print to screen only)
  qbook.py info BOOK

Exit status: 0 done; 1 refused or failed before any page was used;
2 the book failed its integrity check; 3 the book could not be updated
cleanly (set it aside and run info); 4 a page was used but the output
could not be written.

Python cannot reliably erase memory: keys and plaintext may stay in the
process's memory until it exits.  Use QBOOK.EXE where that matters.

Copyright (C) 2026 qbook67
SPDX-License-Identifier: GPL-3.0-or-later

Free software under the GNU General Public License, version 3 or later,
with additional terms under section 7 of that licence: the origin of this
software must not be misrepresented, a modified version must be marked as
different and must not be called QBOOK, and the author attribution and
security notices in README.TXT must be preserved.  See LICENSE and
LICENSE-ADDITIONAL.txt.  There is NO WARRANTY.
"""
import hashlib, hmac, os, struct, sys, time, unicodedata

MAGIC = b"QBOOK\x1a\x01\x00"
HDR_LEN, KEY_LEN = 128, 32
MAX_PAGES = 30000
MAX_MSG = 16 * 1024 * 1024          # this version's limit for one message
MAX_FILE = 2000000                  # split/lock ceiling, as QBOOK.EXE

LK_MAGIC = b"QBLOCK\x1a\x01"
LK_HDR, LK_MACED, LK_BLK = 144, 56, 64
SP_MAGIC = b"QBSPLIT\x1a"
SP_HDR = 72
PASS_MIN = 12
PASS_C, PASS_V = "bdfghjklmnprstvz", "aeio"
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"

E_REFUSED, E_INTEGRITY, E_UNCERTAIN, E_OUTPUT = 1, 2, 3, 4


class QBookError(Exception):
    def __init__(self, msg, code=E_REFUSED):
        super().__init__(msg)
        self.code = code


def shake(data, n):
    return hashlib.shake_256(data).digest(n)


def _lock(f, exclusive):
    """Hold a lock on an open book for as long as it is open, so two
    copies of QBOOK cannot interleave updates, and INFO never reads a
    book half way through an update.  POSIX: flock (shared for INFO).
    Windows has no shared lock here, so readers and writers alike take
    an exclusive lock on the first byte: two INFOs at once also wait
    for each other.  Returns an unlock function, or None."""
    try:
        import fcntl
    except ImportError:
        fcntl = None
    if fcntl:
        try:
            fcntl.flock(f.fileno(), (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except OSError:
            raise QBookError(f"Codebook {f.name} is in use by another program.")
        return None
    try:
        import msvcrt
    except ImportError:
        return None                     # no locking available on this system
    try:
        f.seek(0)
        msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
    except OSError:
        raise QBookError(f"Codebook {f.name} is in use by another program.")

    def unlock():
        try:
            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_UNLCK, 1)
        except OSError:
            pass
    return unlock


class Book:
    """An open, locked, validated codebook.  Use as a context manager."""

    def __init__(self, path, writable=True):
        self.path = path
        self.f = open(path, "r+b" if writable else "rb")
        self._unlock = None
        try:
            self._unlock = _lock(self.f, writable)
            self._validate()
        except BaseException:
            self.f.close()
            raise

    def _validate(self):
        h = self.f.read(HDR_LEN)
        if len(h) != HDR_LEN or h[:8] != MAGIC:
            raise QBookError(f"{self.path} is not a QBOOK codebook.")
        self.h = bytearray(h)
        self.side = chr(h[8])
        self.pages = struct.unpack_from("<H", h, 10)[0]
        if self.side not in "AB" or not 2 <= self.pages <= MAX_PAGES or self.pages & 1:
            raise QBookError("Codebook header is damaged or has an unsupported layout.")
        self.f.seek(0, 2)
        if self.f.tell() != HDR_LEN + self.pages * (KEY_LEN + 1):
            raise QBookError("Codebook is the wrong length (truncated copy?).")
        if h[106] == ord("K") and h[32:64] == bytes(32):
            raise QBookError(f"{self.path} is incomplete (generation was interrupted). "
                             "Wipe both copies and make a new book.")
        self.f.seek(HDR_LEN)
        st = self.f.read(self.pages)
        if len(st) != self.pages:
            raise QBookError("Cannot read the codebook's page list.")
        bad = next((p for p, s in enumerate(st) if s > 1), None)
        if bad is not None:
            raise QBookError(f"Page {bad} has an unknown status: the codebook is damaged "
                             "or from a newer QBOOK.", E_INTEGRITY)

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        if exc_type is None:
            self.close()
        else:                           # never let a close error hide the first one
            try:
                self.close()
            except (OSError, QBookError):
                pass

    def close(self, uncertain_page=None):
        """Close the book.  After an update (uncertain_page set), a close
        failure means the update may not be complete."""
        if self.f:
            f, self.f = self.f, None
            try:
                if self._unlock:
                    self._unlock()
            finally:
                try:
                    f.close()
                except OSError as e:
                    if uncertain_page is None:
                        raise
                    raise QBookError(burn_advice(uncertain_page, e), E_UNCERTAIN)

    def send_range(self, side=None):
        half = self.pages // 2
        return (0, half) if (side or self.side) == "A" else (half, self.pages)

    def _read(self, off, n):
        self.f.seek(off)
        d = self.f.read(n)
        if len(d) != n:
            raise QBookError("Codebook read failed.")
        return d

    def status(self, p):
        s = self._read(HDR_LEN + p, 1)[0]
        if s > 1:
            raise QBookError(f"Page {p} has an unknown status.", E_INTEGRITY)
        return s

    def key(self, p):
        return self._read(HDR_LEN + self.pages + p * KEY_LEN, KEY_LEN)

    def rng(self, n):
        out = shake(b"QBOOK-RNG" + bytes(self.h[64:96]) + os.urandom(32)
                    + struct.pack("<d", time.time()), 32 + n)
        self.h[64:96] = out[:32]
        return out[32:]

    def burn(self, p, key):
        """Status first, then the key slot, then the header; stop on the
        first failure.  Any failure leaves the book's state uncertain."""
        # 1.6 books ('K') keep a one-way hash of the key so the
        # fingerprint can still be recomputed; older books get zeros.
        slot = leaf(bytes(self.h[16:32]), p, key) if self.h[106] == ord("K") else bytes(KEY_LEN)
        try:
            self.f.seek(HDR_LEN + p); self.f.write(b"\x01")
            self.f.seek(HDR_LEN + self.pages + p * KEY_LEN); self.f.write(slot)
            self.f.seek(0); self.f.write(self.h)
            self.f.flush(); os.fsync(self.f.fileno())
        except OSError as e:
            raise QBookError(burn_advice(p, e), E_UNCERTAIN)

    def fingerprint(self):
        """Recompute a 'K' book's fingerprint from every page."""
        bid = bytes(self.h[16:32])
        st = hashlib.sha3_256(b"QBOOK-FP2" + fp_header(self.h))
        for p in range(self.pages):
            slot = self.key(p)
            st.update(leaf(bid, p, slot) if self.status(p) == 0 else slot)
        return st.digest()


def burn_advice(p, e):
    # A complete update leaves the fingerprint unchanged, so a match
    # shows the book is consistent, not that nothing was written.
    return (f"The codebook could not be updated for page {p} ({e}). "
            "Run info on it before using it again. If the fingerprint "
            f"matches, the book is consistent and safe to use, but page {p} "
            "may or may not now be marked used (enc takes the next free "
            "page; if dec now calls the message a replay, ask for it to be "
            "sent again). If it does not match, the update stopped half "
            "way: do not use the book again; make a new one. If info itself "
            "cannot finish, treat the book as unusable and make a new one.")


def leaf(bid, p, key):
    return hashlib.sha3_256(b"QBOOK-LEAF" + bid + struct.pack("<H", p) + key).digest()


def fp_header(h):
    return bytes(h[0:8]) + bytes(h[10:12]) + bytes(h[16:32]) + bytes(h[96:128])


def keys(pagekey, hdr):
    kd = shake(b"QBOOK-KDF" + pagekey + hdr, 64)
    return kd[:32], kd[32:]


def tags(pagekey, hdr, kmac, ct):
    """SHA3-256 tag, then HMAC-SHA-384 tag keyed via SHA-2 only."""
    t1 = hashlib.sha3_256(b"QBOOK-MAC" + kmac + hdr + ct).digest()
    khm = hmac.new(pagekey, b"QBOOK-HKDF" + hdr, hashlib.sha384).digest()
    t2 = hmac.new(khm, b"QBOOK-HMAC" + hdr + ct, hashlib.sha384).digest()
    return t1 + t2


def xor_stream(data, kenc):
    out = bytearray(data)
    ks = shake(b"QBOOK-ENC" + kenc, len(out))
    for i, k in enumerate(ks):
        out[i] ^= k
    return out


def safe_text(pt):
    """Plaintext for a terminal: no escape sequences or other controls."""
    s = bytes(pt).decode("cp437").replace("\r\n", "\n")
    return "".join(c if c in "\n\t" or unicodedata.category(c)[0] != "C" else "." for c in s)


def armour(data):
    bits, acc, chars = 0, 0, []
    for b in data:
        acc = (acc << 8) | b; bits += 8
        while bits >= 5:
            bits -= 5; chars.append(B32[(acc >> bits) & 31])
        acc &= (1 << bits) - 1
    if bits:
        chars.append(B32[(acc << (5 - bits)) & 31])
    lines = []
    for i in range(0, len(chars), 50):
        row = "".join(chars[i:i + 50])
        lines.append(" ".join(row[j:j + 5] for j in range(0, len(row), 5)))
    return ("-----BEGIN QBOOK MESSAGE-----\n" + "\n".join(lines)
            + "\n-----END QBOOK MESSAGE-----\n")


def unarmour(text):
    body, state = [], 0
    for line in text.splitlines():
        if state == 0:
            if "BEGIN QBOOK" in line: state = 1
            continue
        if "END QBOOK" in line: break
        body.append(line)
    if state == 0:
        raise QBookError("No QBOOK message found.")
    m = {c: i for i, c in enumerate(B32)}
    m.update({"0": m["O"], "1": m["I"], "8": m["B"]})
    acc = bits = 0; out = bytearray()
    for c in "".join(body).upper():
        if c not in m: continue
        acc = (acc << 5) | m[c]; bits += 5
        if bits >= 8:
            bits -= 8; out.append((acc >> bits) & 0xFF); acc &= (1 << bits) - 1
    return bytes(out)


def same_file(a, b):
    """True if a and b name the same file (or would, once created)."""
    try:
        if os.path.exists(a) and os.path.exists(b):
            return os.path.samefile(a, b)
    except OSError:
        pass
    return os.path.normcase(os.path.realpath(a)) == os.path.normcase(os.path.realpath(b))


def reserve(path):
    """Create a new, private output file; never replaces an existing one."""
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL |
                     getattr(os, "O_BINARY", 0), 0o600)
    except FileExistsError:
        raise QBookError(f"{path} already exists; remove it first or pick another name.")
    except OSError as e:
        raise QBookError(f"Cannot create {path}: {e}")
    try:
        return os.fdopen(fd, "wb")
    except BaseException as e:
        try:
            os.close(fd)
        except OSError:
            pass
        left = discard(None, path)
        raise QBookError(f"Cannot open {path} for writing: {e}." +
                         (f" Left behind: {left}." if left else ""))


def note_left(left):
    """Report an output file that could not be removed during cleanup,
    without replacing the error that caused the cleanup."""
    if left:
        print(f"Also: the empty output file was left behind: {left}. "
              "It holds no message data; delete it.", file=sys.stderr)


def discard(f, path):
    """Close f (if any) ignoring errors, then delete path, which this run
    created.  Returns a description of anything left behind, or None."""
    if f is not None:
        try:
            f.close()
        except OSError:
            pass
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        return f"{path} could not be deleted ({e})"
    return None


def finish(f):
    """Flush, sync and close; raises OSError on any failure."""
    try:
        f.flush()
        os.fsync(f.fileno())
    finally:
        f.close()


def scrub(path):
    """Overwrite a file this run created with zeros, then delete it.
    Returns a description of anything left behind, or None."""
    left = None
    try:
        n = os.path.getsize(path)
        with open(path, "r+b") as f:
            for off in range(0, n, 65536):
                f.write(bytes(min(65536, n - off)))
            f.flush(); os.fsync(f.fileno())
    except OSError as e:
        left = f"{path} could not be overwritten ({e})"
    try:
        os.remove(path)
    except FileNotFoundError:
        pass
    except OSError as e:
        left = (left + "; " if left else "") + f"{path} could not be deleted ({e})"
    return left


# ---------------------------------------------------------------- lock

def find_half(base, ext):
    """Find base+ext whatever case it is in.  Files written under DOS
    often arrive here in lower case, and Linux cares.  Returns the path
    that exists, or None, plus the matching case for its partner."""
    for b in (base, base.lower(), base.upper()):
        for e in (ext, ext.lower(), ext.upper()):
            if os.path.exists(b + e):
                return b + e, b, e.islower()
    return None, base, False


def romix_h(x):
    return hashlib.shake_256(b"QBOOK-ROMIX" + x).digest(LK_BLK)


def romix(x, n, r):
    """scrypt's ROMix with Keccak as the mixing function: n blocks filled
    in order, then n pseudorandom-indexed passes over them.  A file locked
    on a fast machine can ask for thousands of passes, which takes minutes
    here, so say how far along it is."""
    total, done, shown, t0 = 2 * n * r, 0, -1, time.time()
    for _ in range(r):
        v = []
        for _ in range(n):
            v.append(x)
            x = romix_h(x)
        done += n
        for _ in range(n):
            j = struct.unpack_from("<I", x, 0)[0] % n
            x = romix_h(bytes(a ^ b for a, b in zip(x, v[j])))
        done += n
        pct = done * 100 // total
        if pct != shown and sys.stderr.isatty():
            shown = pct
            el = time.time() - t0
            eta = f", about {int((100 - pct) * el / pct)} s left" if pct else ""
            print(f"\r  Mixing memory {pct:3d}%{eta}        ", end="", file=sys.stderr)
    if shown >= 0:
        print(f"\r  Mixing memory done in {int(time.time() - t0)} s        ", file=sys.stderr)
    return x


def lk_derive(passphrase, hdr):
    """Passphrase plus the recorded settings -> the three keys.  Slow on
    purpose: whoever holds the file attacks it offline."""
    it, n, r = struct.unpack_from("<III", hdr, 40)
    if not (16 <= n <= 2048 and 1 <= r <= 4096 and it >= 1):
        raise QBookError("The locked file asks for key settings qbook.py will not use.")
    seed = hashlib.pbkdf2_hmac("sha384", passphrase.encode(), bytes(hdr[8:40]), it, LK_BLK)
    seed = romix(seed, n, r)
    kd = hashlib.shake_256(b"QBOOK-LOCKKDF" + seed + bytes(hdr[:LK_MACED])).digest(64)
    khm = hmac.new(seed, b"QBOOK-LOCKHK" + bytes(hdr[:LK_MACED]), hashlib.sha384).digest()
    return kd[:32], kd[32:], khm


def lk_xor(data, kenc):
    """The lock keystream.  Its own label, separate from a message's: the
    tags cover the ciphertext, so getting this wrong still verifies and
    then decrypts to rubbish."""
    ks = hashlib.shake_256(b"QBOOK-LOCKENC" + kenc).digest(max(1, len(data)))
    return bytes(a ^ b for a, b in zip(data, ks))


def lk_tags(kmac, khm, hdr, ct):
    t1 = hashlib.sha3_256(b"QBOOK-LOCKMAC" + kmac + bytes(hdr[:LK_MACED]) + ct).digest()
    t2 = hmac.new(khm, b"QBOOK-LOCKHM" + bytes(hdr[:LK_MACED]) + ct, hashlib.sha384).digest()
    return t1, t2


def gen_pass(nwords=5, wfile=None):
    if wfile:
        words = [w for w in open(wfile).read().split() if 1 <= len(w) <= 20]
        if len(words) < 256:
            raise QBookError(f"{wfile} has {len(words)} words; a list needs at least 256.")
        bits = 8
        while (1 << (bits + 1)) <= len(words) and bits < 20:
            bits += 1
        pick = lambda v: words[v & ((1 << bits) - 1)]
    else:
        bits = 16
        pick = lambda v: (PASS_C[v & 15] + PASS_V[(v >> 4) & 3] + PASS_C[(v >> 6) & 15]
                          + PASS_V[(v >> 10) & 3] + PASS_C[(v >> 12) & 15])
    out = [pick(struct.unpack("<I", os.urandom(4))[0]) for _ in range(nwords)]
    return " ".join(out), bits * nwords


def ask_pass(prompt, confirm=False):
    import getpass
    p = getpass.getpass(prompt + ": ")
    if confirm and p != getpass.getpass("Again: "):
        raise QBookError("They do not match. Nothing locked.")
    return p


def lock(name, generate=0, wfile=None, it=2000, passes=1, keep=False, pw=None):
    base = os.path.splitext(name)[0]
    halves = []
    for e, l in ((".QBA", ".LKA"), (".QBB", ".LKB")):
        p, b, low = find_half(base, e)
        if p:
            halves.append((p, b + (l.lower() if low else l)))
    if not halves:
        raise QBookError(f"Neither {base}.QBA nor {base}.QBB is here.")
    for b, l in halves:
        if os.path.exists(l):
            raise QBookError(f"{l} already exists. Move it aside first.")
        with Book(b, writable=False):           # check it over before locking
            pass
    if pw is None:
        if generate:
            pw, bits = gen_pass(generate, wfile)
            print(f"\nYour passphrase ({bits} bits of strength):\n\n    {pw}\n")
            if bits < 64:
                print("WARNING: under 64 bits. Ask for more words, or use a longer list.\n")
            print("Write it down now and send it by a different route from the locked\n"
                  "file. It cannot be recovered.\n")
        else:
            pw = ask_pass("Passphrase", confirm=True)
            if len(pw) < PASS_MIN:
                raise QBookError(f"At least {PASS_MIN} characters, please. A passphrase you "
                                 "thought of is probably weaker than it looks: --generate "
                                 "makes a strong one for you.")
    for b, l in halves:
        size = os.path.getsize(b)
        if size > MAX_FILE:
            raise QBookError(f"{b} is larger than {MAX_FILE} bytes.")
        hdr = bytearray(LK_HDR)
        hdr[:8] = LK_MAGIC
        hdr[8:40] = os.urandom(32)              # a salt of its own
        struct.pack_into("<IIII", hdr, 40, it, 2048, passes, size)
        kenc, kmac, khm = lk_derive(pw, hdr)
        ct = lk_xor(open(b, "rb").read(), kenc)
        t1, t2 = lk_tags(kmac, khm, hdr, ct)
        hdr[64:96], hdr[96:144] = t1, t2
        f = reserve(l)
        try:
            f.write(hdr); f.write(ct)
            finish(f)
        except OSError as e:
            discard(None, l)
            raise QBookError(f"Cannot write {l} ({e}).")
        # Read it back and check before anything is wiped.
        raw = open(l, "rb").read()
        if raw != bytes(hdr) + ct:
            discard(None, l)
            raise QBookError(f"{l} did not read back as written.")
        print(f"Locked {b} -> {l} ({size} bytes), checked.")
        if not keep:
            left = scrub(b)
            print(f"  wiped {b}" if not left else f"  WARNING: {left}")
    print("\nSend the locked file; keep the passphrase on another route.")


def unlock(name, pw=None):
    base = os.path.splitext(name)[0]
    halves = []
    for e, l in ((".QBA", ".LKA"), (".QBB", ".LKB")):
        p, b, low = find_half(base, l)
        if p:
            halves.append((p, b + (e.lower() if low else e)))
    if not halves:
        raise QBookError(f"Neither {base}.LKA nor {base}.LKB is here.")
    if pw is None:
        pw = ask_pass("Passphrase")
    rc = 0
    for l, b in halves:
        try:
            f = open(l, "r+b")                  # the attempt count is written first
        except OSError as e:
            raise QBookError(f"Cannot open {l} for writing ({e}). If it is on read-only "
                             "media, copy it somewhere writable and unlock it there: the "
                             "count of wrong passphrases is kept inside the file.")
        with f:
            hdr = bytearray(f.read(LK_HDR))
            if len(hdr) != LK_HDR or bytes(hdr[:8]) != LK_MAGIC:
                raise QBookError(f"{l} is not a locked QBOOK file.")
            size = struct.unpack_from("<I", hdr, 52)[0]
            if not HDR_LEN <= size <= MAX_FILE:
                raise QBookError(f"{l} gives an impossible length; it is damaged.")
            if os.path.exists(b):
                raise QBookError(f"{b} already exists. Move it aside first.")
            tries = min(255, hdr[56] + 1)
            f.seek(56); f.write(bytes([tries])); f.flush(); os.fsync(f.fileno())
            if tries > 1:
                print(f"Wrong passphrases so far on {l}: {tries - 1}")
            f.seek(LK_HDR)
            ct = f.read(size)
            if len(ct) != size:
                raise QBookError(f"{l} ends early; it is damaged.")
            kenc, kmac, khm = lk_derive(pw, hdr)
            t1, t2 = lk_tags(kmac, khm, hdr, ct)
            if not (hmac.compare_digest(t1, bytes(hdr[64:96]))
                    and hmac.compare_digest(t2, bytes(hdr[96:144]))):
                print(f"WRONG PASSPHRASE for {l} (or it has been altered). Nothing written.",
                      file=sys.stderr)
                rc = E_REFUSED
                continue
            out = reserve(b)                    # only now is plaintext written
            try:
                out.write(lk_xor(ct, kenc))
                finish(out)
            except OSError as e:
                discard(None, b)
                raise QBookError(f"Cannot write {b} ({e}).", E_OUTPUT)
            with Book(b, writable=False):
                pass
            print(f"Unlocked {l} -> {b} ({size} bytes). Check its fingerprint with info.")
            f.seek(56); f.write(b"\x00"); f.flush(); os.fsync(f.fileno())
    if rc:
        raise QBookError("", rc)
    print("The locked files are left in place; wipe them when you are sure.")


# --------------------------------------------------------------- split

def describe(head):
    if head[:8] == MAGIC:
        return "  It is a QBOOK codebook."
    if head[:8] == LK_MAGIC:
        return "  It is a locked QBOOK file."
    return "  It is not something QBOOK recognises; check it is the right file."


def split(inp, o1, o2):
    size = os.path.getsize(inp)
    if not 0 < size <= MAX_FILE:
        raise QBookError(f"{inp} must be 1 to {MAX_FILE} bytes.")
    data = open(inp, "rb").read()
    print(describe(data))
    pair = os.urandom(16)
    pad = os.urandom(size)                      # the whole point: real randomness
    other = bytes(a ^ b for a, b in zip(data, pad))
    for path, num, body in ((o1, 1, pad), (o2, 2, other)):
        hdr = bytearray(SP_HDR)
        hdr[:8] = SP_MAGIC
        hdr[8] = num
        hdr[16:32] = pair
        struct.pack_into("<I", hdr, 32, size)
        hdr[40:72] = hashlib.sha3_256(body).digest()
        f = reserve(path)
        try:
            f.write(hdr); f.write(body)
            finish(f)
        except OSError as e:
            discard(None, path)
            raise QBookError(f"Cannot write {path} ({e}).")
    print(f"Split into {o1} and {o2} ({size} bytes each plus a header).")
    print("Send them by two routes that would not be compromised together.")


def join(i1, i2, outp):
    a, b = bytearray(open(i1, "rb").read()), bytearray(open(i2, "rb").read())
    for path, h in ((i1, a), (i2, b)):
        if len(h) < SP_HDR or bytes(h[:8]) != SP_MAGIC:
            raise QBookError(f"{path} is not a QBOOK split share.")
    if bytes(a[16:32]) != bytes(b[16:32]):
        raise QBookError("These two shares are from different splits.")
    if a[8] == b[8]:
        raise QBookError(f"Both files are share {a[8]}. You need share 1 and share 2.")
    size = struct.unpack_from("<I", a, 32)[0]
    if size != struct.unpack_from("<I", b, 32)[0] or not 0 < size <= MAX_FILE:
        raise QBookError("The two shares disagree about the length; one is damaged.")
    for path, h in ((i1, a), (i2, b)):
        body = bytes(h[SP_HDR:SP_HDR + size])
        if len(body) != size or hashlib.sha3_256(body).digest() != bytes(h[40:72]):
            raise QBookError(f"{path} is damaged: it does not match its own checksum.")
    data = bytes(x ^ y for x, y in zip(a[SP_HDR:SP_HDR + size], b[SP_HDR:SP_HDR + size]))
    f = reserve(outp)
    try:
        f.write(data)
        finish(f)
    except OSError as e:
        discard(None, outp)
        raise QBookError(f"Cannot write {outp} ({e}).")
    print(f"Joined into {outp} ({size} bytes).")
    print(describe(data))


def gen(name, pages=1000):
    if not 2 <= pages <= MAX_PAGES:
        raise QBookError(f"Pages must be 2-{MAX_PAGES}.")
    pages += pages & 1
    pa, pb = name + ".QBA", name + ".QBB"
    if os.path.exists(pa) or os.path.exists(pb):
        raise QBookError("Codebook exists; not overwriting.")
    bid = os.urandom(16)
    keyblob = bytearray(os.urandom(pages * KEY_LEN))
    base = bytearray(HDR_LEN)
    base[:8] = MAGIC; struct.pack_into("<H", base, 10, pages)
    base[16:32] = bid
    base[106] = ord("K")          # fingerprint covers the keys; no EXE identity
    st = hashlib.sha3_256(b"QBOOK-FP2" + fp_header(base))
    for p in range(pages):
        st.update(leaf(bid, p, bytes(keyblob[p * KEY_LEN:(p + 1) * KEY_LEN])))
    fp = st.digest()
    made = []                     # only files this run created get removed
    try:
        for path, side in ((pa, b"A"), (pb, b"B")):
            h = bytearray(base)
            h[8:9] = side; h[32:64] = fp; h[64:96] = os.urandom(32)
            f = reserve(path)
            made.append(path)
            try:
                f.write(h); f.write(bytes(pages))
                for off in range(0, len(keyblob), 65536):
                    f.write(keyblob[off:off + 65536])
            finally:
                finish(f)
    except (OSError, QBookError) as e:
        left = [r for r in (scrub(m) for m in made) if r]
        msg = f"Cannot create {path}: {e}."
        msg += (" Partial copies remain and must never be used: " + "; ".join(left)
                if left else " Nothing kept.")
        raise QBookError(msg)
    finally:
        keyblob[:] = bytes(len(keyblob))      # best effort; see the note at the top
    print(f"Created {pa} and {pb}. Fingerprint: {fpstr(fp)}")


def fpstr(fp, n=16):
    return " ".join(fp[i:i + 2].hex().upper() for i in range(0, n, 2))


def enc(bookp, inp, outp):
    if same_file(outp, bookp) or same_file(inp, bookp):
        raise QBookError("Refusing: the codebook cannot be the input or the output.")
    if same_file(inp, outp):
        raise QBookError("Refusing: input and output are the same file.")
    with open(inp, "rb") as fi:
        data = bytearray(fi.read(MAX_MSG + 1))
    if len(data) > MAX_MSG:
        raise QBookError(f"{inp} is too big (max {MAX_MSG} bytes).")
    with Book(bookp) as bk:
        lo, hi = bk.send_range()
        p = next((p for p in range(lo, hi) if bk.status(p) == 0), None)
        if p is None:
            raise QBookError("Codebook exhausted.")
        out = reserve(outp)                     # before the page is used
        try:
            hdr = (b"Q2" + bytes(bk.h[16:24]) + struct.pack("<H", p) + bk.rng(16)
                   + struct.pack("<I", len(data)))
            pk = bk.key(p)
            bk.burn(p, pk)
            bk.close(uncertain_page=p)          # the update is complete only once closed
        except BaseException:
            note_left(discard(out, outp))
            raise
    kenc, kmac = keys(pk, hdr)
    ct = bytes(xor_stream(data, kenc))
    data[:] = bytes(len(data))
    try:
        out.write(armour(hdr + ct + tags(pk, hdr, kmac, ct)).replace("\n", "\r\n").encode("ascii"))
        finish(out)
    except OSError as e:
        left = discard(out, outp)
        raise QBookError(f"Cannot write {outp} ({e}). Page {p} is used; run enc again "
                         "to resend." + (f" Do not send the incomplete file: {left}." if left
                                         else ""), E_OUTPUT)
    print(f"Encrypted {len(ct)} bytes with page {p}.")


def dec(bookp, inp, outp=None):
    if outp and (same_file(outp, bookp) or same_file(outp, inp)):
        raise QBookError("Refusing: output would overwrite the codebook or the message.")
    with open(inp, encoding="latin-1") as fi:
        text = fi.read(3 * MAX_MSG)
    raw = unarmour(text)
    if raw[:2] == b"Q1":
        raise QBookError("Message made by QBOOK 1.5 or earlier (one tag); 1.6 needs two. Use 1.5.")
    if len(raw) < 32 + 80:
        raise QBookError("Message is truncated.")
    hdr = raw[:32]
    if hdr[:2] != b"Q2":
        raise QBookError("Not a QBOOK message this version understands.")
    p, n = struct.unpack_from("<H", hdr, 10)[0], struct.unpack_from("<I", hdr, 28)[0]
    if n > MAX_MSG:
        raise QBookError(f"Message is too big for this version (max {MAX_MSG} bytes).")
    if len(raw) < 32 + n + 80:
        raise QBookError("Message is truncated.")
    ct, tag = raw[32:32 + n], raw[32 + n:32 + n + 80]
    with Book(bookp) as bk:
        if hdr[2:10] != bytes(bk.h[16:24]):
            raise QBookError("Different codebook.")
        lo, hi = bk.send_range()
        if p >= bk.pages:
            raise QBookError("Page out of range.")
        if lo <= p < hi:
            raise QBookError(f"Page {p} is one of YOUR sending pages. Refusing.")
        if bk.status(p):
            raise QBookError(f"Page {p} already burned. Refusing.")
        pk = bk.key(p)
        kenc, kmac = keys(pk, hdr)
        if not hmac.compare_digest(tag, tags(pk, hdr, kmac, ct)):
            raise QBookError("AUTHENTICATION FAILED.")
        out = reserve(outp) if outp else None   # before the page is used
        # Burn before releasing any plaintext, and refuse if the burn fails.
        try:
            bk.burn(p, pk)
            bk.close(uncertain_page=p)          # the update is complete only once closed
        except BaseException:
            if out:
                note_left(discard(out, outp))
            raise
    pt = xor_stream(ct, kenc)
    try:
        if out:
            try:
                out.write(pt)
                finish(out)
            except OSError as e:
                try:                            # whatever closing does, still scrub
                    out.close()
                except OSError:
                    pass
                left = scrub(outp)
                raise QBookError(f"Cannot write {outp} ({e}). Page {p} is used; ask the "
                                 "sender to send again." +
                                 (f" PLAINTEXT MAY REMAIN: {left}." if left else
                                  " Partial output wiped."), E_OUTPUT)
        else:
            print(safe_text(pt))
    finally:
        pt[:] = bytes(len(pt))                  # best effort
    print(f"Authentic. Decrypted {n} bytes from page {p}.")


def info(bookp):
    with Book(bookp, writable=False) as bk:
        lo, hi = bk.send_range()
        olo, ohi = bk.send_range("B" if bk.side == "A" else "A")
        free = lambda a, b: sum(1 for p in range(a, b) if bk.status(p) == 0)
        if bk.h[106] == ord("K"):
            fp = bk.fingerprint()
            if fp != bytes(bk.h[32:64]):
                raise QBookError(f"Fingerprint {fpstr(fp)} DOES NOT MATCH the stored value: "
                                 "this book has been altered or damaged. Do not use it.",
                                 E_INTEGRITY)
            print(f"Side {bk.side}, {bk.pages} pages, fingerprint {fpstr(fp)} "
                  "(recomputed from all pages)")
        else:
            print(f"Side {bk.side}, {bk.pages} pages, fingerprint NONE (made before 1.6; "
                  "integrity cannot be checked - make a new book)")
        if bk.h[107] == ord("X"):
            print(f"Made by QBOOK.EXE {fpstr(bk.h[108:124], 8)}")
        print(f"Can send {free(lo, hi)}, can receive {free(olo, ohi)}")


def main(a):
    opt = {}
    rest = []
    for w in a:                                 # --name or --name=value
        if w.startswith("--") and len(w) > 2:
            k, _, v = w[2:].partition("=")
            opt[k] = v
        else:
            rest.append(w)
    a = rest
    arity = {"gen": (2, 3), "enc": (4, 4), "dec": (3, 4), "info": (2, 2),
             "lock": (2, 2), "unlock": (2, 2), "split": (4, 4), "join": (4, 4)}
    if not a or a[0].lower() not in arity or not arity[a[0].lower()][0] <= len(a) <= arity[a[0].lower()][1]:
        print(__doc__, file=sys.stderr)
        return E_REFUSED
    cmd = a[0].lower()
    try:
        for k in ("iter", "passes", "generate"):
            if k in opt and opt[k]:
                opt[k] = int(opt[k])
        if "generate" in opt and opt["generate"] == "":
            opt["generate"] = 5
        if cmd == "gen":
            try:
                pages = int(a[2]) if len(a) > 2 else 1000
            except ValueError:
                raise QBookError("Pages must be a number.")
            gen(a[1], pages)
        elif cmd == "enc":
            enc(a[1], a[2], a[3])
        elif cmd == "dec":
            dec(a[1], a[2], a[3] if len(a) > 3 else None)
        elif cmd == "lock":
            lock(a[1], generate=opt.get("generate", 0), wfile=opt.get("words"),
                 it=opt.get("iter", 2000), passes=opt.get("passes", 1),
                 keep="keep" in opt)
        elif cmd == "unlock":
            unlock(a[1])
        elif cmd == "split":
            split(a[1], a[2], a[3])
        elif cmd == "join":
            join(a[1], a[2], a[3])
        else:
            info(a[1])
    except QBookError as e:
        if str(e):
            print(e, file=sys.stderr)
        return e.code
    except OSError as e:                # no traceback: it could show data
        print(f"{e.filename or ''}: {e.strerror or e}", file=sys.stderr)
        return E_REFUSED
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
