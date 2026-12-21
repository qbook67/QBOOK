# QBOOK

**A post-quantum codebook cipher for DOS. Runs on a 286.**

QBOOK encrypts messages between two people who share a codebook. The codebook is
generated on the PC itself, from entropy measured off its own floppy and hard
drives, and handed to the other party on a disk. There is no public-key
cryptography and nothing to negotiate: if the two halves of the book match, you
can talk.

Messages come out as plain text in five-letter groups, so you can paste them
into a BBS post or an email, print them, or read them down a phone line.

![An encrypted message](docs/images/shot_message.png)

Version 1.8.4. Written in Turbo C 2.01, tested under emu2 and DOSBox, and on a
real 486DX2/66 and a 286SX.

Free software under the **GNU GPL v3 or later**, with
[additional terms](LICENSE-ADDITIONAL.txt) under section 7: fork it and fix it,
but give your version a name of its own.

---

## Contents

- [Why a codebook](#why-a-codebook)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Cryptography](#cryptography)
- [Entropy: the part that needs real hardware](#entropy-the-part-that-needs-real-hardware)
- [Getting a codebook to the other party](#getting-a-codebook-to-the-other-party)
- [TEMPEST protections](#tempest-protections)
- [Tamper resistance](#tamper-resistance)
- [Commands and switches](#commands-and-switches)
- [Examples](#examples)
- [Building from source](#building-from-source)
- [Verifying what you downloaded](#verifying-what-you-downloaded)
- [Review and testing](#review-and-testing)
- [Honest limitations](#honest-limitations)
- [Files](#files)

---

## Why a codebook

Every public-key system in common use — RSA, Diffie-Hellman, the elliptic-curve
family — is broken by a large enough quantum computer. A codebook is not,
because there is no mathematical structure to attack: the key is simply a random
number that both parties already hold.

Grover's algorithm halves the effective strength of a symmetric key, so a
256-bit page key still gives 128-bit security against a quantum adversary. That
is the whole argument. The cost is that you have to get the book across by hand,
which is also the thing that makes it honest.

A book is a set of pages, each holding one 32-byte random key:

- Side A sends on the first half of the pages, side B on the second half, so the
  two parties can never collide.
- Each page encrypts **one** message and is then burned: its key is overwritten
  with a one-way hash of itself.
- Both copies carry a fingerprint over every page, so `QBOOK INFO` can tell you
  that your copy and theirs are identical, and that neither has been altered.

![QBOOK INFO](docs/images/shot_info.png)

*The fingerprint is recomputed from all 1000 pages every time, not read from the
header. The entropy line says how the book was made — this one was made by the
Python companion, so there is no hardware measurement to record.*

---

## Requirements

| | |
|---|---|
| CPU | 286 or later for the supplied `QBOOK.EXE`; the source also builds for an 8088/8086 |
| DOS | 3.3 or later (3.0–3.2 should work; 2.x is not supported) |
| Memory | 640 KB conventional. `LOCK`/`UNLOCK` want 128 KB free above the program |
| Disk | A floppy drive is strongly recommended — it is the best entropy source |
| Display | Anything. `/V` TEMPEST mode needs VGA or MCGA |

`qbook.py` is a companion for a modern machine (Python 3.6+). It speaks the same
file formats, so one party can be on DOS and the other on Linux, macOS or
Windows.

---

## Quick start

```
QBOOK GEN ALICEBOB            make a codebook (1000 pages)
```

This measures your hardware for entropy, then asks you for keystrokes or dice
rolls. It writes `ALICEBOB.QBA` and `ALICEBOB.QBB`. Keep the `.QBA`, give the
`.QBB` to the other party on a disk, in person. Check with `QBOOK INFO` that the
fingerprints match.

```
QBOOK ENC ALICEBOB.QBA MSG.TXT OUT.TXT    encrypt a file
QBOOK ENC ALICEBOB.QBA - OUT.TXT          type the message straight into memory
QBOOK DEC ALICEBOB.QBB IN.TXT             decrypt, show on screen only
QBOOK DEC ALICEBOB.QBB IN.TXT PLAIN.TXT   decrypt to a file
```

`ENC` wipes the plaintext input afterwards unless you give `/K`. Typing the
message with `-` means it never touches the disk at all.

---

## Cryptography

Two unrelated hash families, both implemented from scratch for 16-bit CPUs with
64-bit words split into 32-bit halves:

- **Keccak-f[1600]** (FIPS 202) — SHA3-256 and SHAKE256. Encryption, key
  derivation, the first tag, and the random number generator.
- **SHA-384** (FIPS 180-4) as **HMAC-SHA-384** (FIPS 198-1) — the second tag,
  and the key stretching for `LOCK`.

Every message carries **both** tags and both must verify. If one family is ever
broken, messages are still authenticated by the other.

### Message format (Q2)

```
header = "Q2" | bookID[0..7] | page (LE16) | nonce (16 random) | length (LE32)

kenc | kmac = SHAKE256("QBOOK-KDF"  | K | header, 64)
khm         = HMAC-SHA-384(K, "QBOOK-HKDF" | header)

ciphertext  = plaintext XOR SHAKE256("QBOOK-ENC" | kenc)
tag1        = SHA3-256("QBOOK-MAC"  | kmac | header | ciphertext)      32 bytes
tag2        = HMAC-SHA-384(khm, "QBOOK-HMAC" | header | ciphertext)    48 bytes

message     = base32(header | ciphertext | tag1 | tag2)
```

The nonce means the keystream never repeats even if a page somehow were reused.
Both tags are compared in constant time over all 80 bytes.

### What `DEC` refuses

| Situation | Why |
|---|---|
| Either tag fails | Altered, mistyped or forged. The page is **not** burned |
| The page is already burned | A replay or a duplicate |
| The page is one of *your* sending pages | Someone is reflecting your own message back at you |
| A different book ID | Wrong codebook |

The page is burned **before** any plaintext is released, and if the codebook
cannot be updated, `DEC` refuses rather than decrypt.

### Strength

| | |
|---|---|
| Page key | 256 bits |
| Against a classical attacker | 256-bit |
| Against a quantum attacker (Grover) | 128-bit |
| Forgery | Must break SHA-3 **and** SHA-2 together |
| Message length | Limited by your disk when encrypting a file; 16,000 bytes typed |

---

## Entropy: the part that needs real hardware

This is where QBOOK is unusual, and where an emulator will not do.

A codebook is only as good as the randomness that made it. A DOS machine has no
`/dev/urandom` and no RDRAND. Most DOS-era crypto asked the user to bash the
keyboard and called it entropy — which fails completely against anyone who was
recording the keyboard and screen.

QBOOK collects from **two independent sources** and the book is safe if either
one is good.

### 1. You

Keystroke timing measured on the 8253 timer at its full 1.193182 MHz (0.84 µs a
tick), or `/D` for 100 dice rolls worth about 2.58 bits each. In dice mode the
keys that stand for each face are **reshuffled at random after every roll**, so
a recording of the keyboard alone does not reveal the rolls.

### 2. The hardware — which never passes through the keyboard or the screen

| Source | How | Credit |
|---|---|---|
| **Floppy drive** | The same sector is read over and over through the BIOS, so each read completes exactly one revolution later. The gaps measure the disk's rotation: motor regulation wobble and mechanical drag make every revolution slightly different | Capped at **2 bits per revolution** |
| **Hard disk** | Every read goes to a new track, walking inwards from both ends so the drive's cache can never answer. Seek time, rotational latency and turbulence-driven spindle variation all contribute (Davis, Ihaka and Fenstermacher, CRYPTO '94) | Capped at **1 bit per access** and 100 bits a minute |
| **Clock** | The PIT sampled against the RTC's own crystal | Mixed in, **never credited** — the 286 data showed it is more predictable than it looks |

### How much is believed

QBOOK does not take a measurement at face value:

1. An **AR(4) predictor** is fitted on the first half of the samples.
2. Credit is taken only from its **prediction errors on the second half**.
3. Each error is scored with the conservative most-common-value min-entropy
   bound from **NIST SP 800-90B 6.3.1**.
4. **Health checks** reject timings that are too regular, repeating values,
   patterned errors, and "revolutions" no real drive could produce. This is how
   emulators get caught.
5. `GEN` needs **256 credited hardware bits** before it will make a book
   (`/X` waives this, and `INFO` records that it was waived).

`QBOOK SAMPLE` writes the raw timings to a file and `QBOOK ASSESS` scores one
with the current rules, so you can see exactly what your machine provides:

![QBOOK ASSESS on a real 486 sample](docs/images/shot_assess.png)

*Real data from a 486DX2/66 with a 3.5" floppy and an IDE hard disk. The floppy
measured 3.59 bits a revolution and was credited 400 bits; the hard disk
measured 5.81 bits an access and was credited 17; the clock was rejected as too
predictable. The caps are deliberately far below what was measured.*

Measured on real machines:

| Machine | Drive | Measured | Credited at the cap |
|---|---|---|---|
| 486DX2/66 | 3.5" 1.44 MB | 3.59 bits/revolution | 2 |
| 286SX | 5.25" 1.2 MB | 4.03 bits/revolution | 2 |

**Run it on real hardware.** Under an emulator the health checks will usually
refuse to credit anything, which is the correct answer: emulated timings are
reproducible, and a book built on them would be too.

---

## Getting a codebook to the other party

Handing the disk over in person is still the best thing you can do. Everything
below is for when you cannot.

### LOCK and UNLOCK — a passphrase

```
QBOOK LOCK ALICEBOB /G        encrypt both halves; QBOOK picks the passphrase
QBOOK UNLOCK ALICEBOB         undo it, giving back the identical bytes
```

![QBOOK LOCK](docs/images/shot_lock.png)

Be clear about what a passphrase can and cannot do. Whoever intercepts the
locked file attacks it **on their own machine**, where the count of wrong
attempts never moves. A modern PC runs Keccak some 100,000 times faster than a
286, so with about 30 seconds of key derivation on your machine an attacker gets
in the order of 10,000 guesses a second:

| Secret | Guesses | Time to break |
|---|---|---|
| 8-digit PIN | 10<sup>8</sup> | hours |
| 8 characters you thought of | about 2<sup>30</sup> | about a day |
| 5 words from `/G` | 2<sup>80</sup> | out of reach |

**The key stretching is worth about 2<sup>13</sup>. The passphrase has to supply
the rest.** That is why `/G` exists: it generates five pronounceable five-letter
words (16 bits each) from the book's own measured entropy, so no human picks it.

The derivation runs **PBKDF2-HMAC-SHA-384** — a standard, and the leg to trust —
and then **ROMix**, the core of scrypt with Keccak as its mixing function, which
needs 128 KB per guess and takes away much of a GPU's advantage. The settings are
measured on your machine and recorded in the file; the attacker knows them
anyway.

Both ends do the same work. A 286SX is about **25 times slower** than a
486DX2/66 at this, so `/C:30` on the 486 means roughly 12 minutes on the 286.
`LOCK` prints what it chose, what it predicts here, and what a 286 would take, so
you can decide before you commit. Both commands show a progress bar with a time
estimate, and Ctrl-C stops cleanly.

The count of wrong passphrases lives in the locked file, so rebooting does not
clear it, and a correct passphrase resets it to zero. **Nothing is ever destroyed
by wrong guesses.** Treat the count as a sign that someone has been at the disk,
not as protection — a copy can be attacked elsewhere without it ever moving.
Because the count must be written before the passphrase is tried, `UNLOCK`
refuses to work on write-protected media.

### SPLIT and JOIN — two routes, no secret at all

```
QBOOK SPLIT ALICEBOB.QBB SHARE1 SHARE2    two shares whose XOR is the file
QBOOK JOIN  SHARE1 SHARE2 ALICEBOB.QBB    put them back
```

Either share alone says nothing about the file beyond its length. Send one by
email and the other on a floppy by post, and **both** routes have to be
compromised.

Where `LOCK` leans on a passphrase somebody can grind at, this leans on nothing:
there is no secret to guess. If you have a second route that can carry a
passphrase, you have a second route — so consider sending half the book down it
instead.

The pad comes from the same measured hardware entropy `GEN` insists on, expanded
with SHAKE256, so the split is secure at 256 bits rather than information-
theoretically perfect. Each share carries a SHA3-256 of its own contents, so
`JOIN` can tell you which one was corrupted in transit.

`SPLIT` works on any file, **including a locked one**, so you can lock a book and
then split the locked file for both protections at once.

---

## TEMPEST protections

Monitors and keyboards radiate. With a software-defined radio, a modest antenna
and tools like TempestSDR, a screen can be reconstructed from the next room or
the street. QBOOK does what software can do. It cannot make your hardware quiet.

### The scrambled keyboard (`/S`)

![The scrambled keyboard](docs/images/shot_scramble.png)

The screen shows a fixed grid of everything you can type, each with the key to
press for it — and **the keys are dealt out again at random after every
character**. To type `E` above you press `S`; next time `E` will be somewhere
else.

The deal is a uniform shuffle over the 36 letter and digit keys, so the key you
press is random and independent of the character. A recording of the keyboard
alone — its radio emissions, its sound, a camera on your hands, a keylogger in
the cable — shows how many keys you pressed and when, and nothing else. Nothing
typed is displayed, only the grid and a count, so the screen alone shows nothing
either. **An attacker needs both, in step, for every key.**

Space, new line, delete and the page change are in the grid too, so the keyboard
does not show where words, lines, corrections or digits fall. Only Ctrl-Z and Esc
are fixed. Keys are matched by the character they produce, so the labels match
your keycaps on any layout.

It costs time: allow 3–5 seconds a character.

### The filtered display (`/V`, VGA or MCGA)

![The TEMPEST display test](docs/images/shot_tempest.png)

*`QBOOK TEST /V` draws the same text both ways. Top: ordinary hard-edged
characters. Bottom: QBOOK's filtered rendering.*

QBOOK switches to 320×200 graphics and draws its own 40-column text:

- **Softened letters.** Each glyph is smoothed horizontally with an 11-tap
  low-pass filter using 32 grey levels. Most of the radiated signal comes from
  sharp horizontal edges, following Kuhn and Anderson's *Soft Tempest* work. The
  filter's overshoots are kept deliberately — clipping them puts the sharp edges
  back.
- **Random low bits.** Each pixel uses one of 8 palette entries differing only in
  randomised lowest bits, re-chosen on every redraw, which scrambles the bit
  patterns that leak from LCD links.
- **Low contrast.** Grey on dark grey keeps the signal swing down.

Measured in DOSBox: the high-frequency content of the picture is **14–21 dB
lower** than ordinary text, and 87.5% of pixels get new low bits on each redraw
(the 7-in-8 you would expect). Those figures describe the pixels QBOOK draws, not
actual radio emissions. Kuhn and Anderson measured 10–20 dB of real RF reduction
from font filtering, roughly one TEMPEST zone.

### The rest

- The viewer shows one page, or one line with `/L`, and blanks after 30 seconds
  (`/T:n`).
- `/N` shows only a character count while you type.
- `GEN` using keystroke timing warns that a TEMPEST attacker can read it. The
  hardware entropy leg does not have this problem.

### What software cannot fix

PS/2 and AT keyboards have been read from about 20 m away. CGA, EGA, MDA and
Hercules cards have hard on/off pixels with nothing to filter, so `/V` refuses to
run on them. And the physical side does most of the work anyway: distance,
shielding, short cables with ferrite chokes, battery power, and other screens
nearby showing different content.

---

## Tamper resistance

| | |
|---|---|
| **Program seal** | `QBSEAL` appends a SHA3-256 and a SHA-384 of the program image. `QBOOK.EXE` checks its own seal before every command that touches keys, and refuses to run if it is missing or broken |
| **Key-bound fingerprint** | The book's fingerprint covers every page key, so a book cannot be swapped or edited without `INFO` noticing |
| **EXE identity** | A book records which `QBOOK.EXE` made it |
| **`QBOOK CHECK`** | Shows the launch chain, interrupt vector owners, and whether another file would run ahead of `QBOOK.EXE` on your PATH |
| **`QBOOK VERIFY`** | Prints the whole-file SHA-384 and SHA3-256, matching `sha384sum` on another machine |
| **Secure wiping** | `QBOOK WIPE` overwrites with zeros, ones and random data out to the end of the cluster, then renames and deletes. `WIPE /F` overwrites all free space |

---

## Commands and switches

### Commands

| Command | What it does |
|---|---|
| `QBOOK GEN name [pages] [/D] [/X]` | Make a codebook. Pages 2–30000, default 1000 |
| `QBOOK ENC book infile outfile [/K]` | Encrypt a file; wipes the input unless `/K` |
| `QBOOK ENC book - outfile` | Type the message straight into memory |
| `QBOOK DEC book infile` | Decrypt, show on screen only |
| `QBOOK DEC book infile outfile` | Decrypt to a new file |
| `QBOOK INFO book` | Pages left and fingerprint; on a locked file, its settings |
| `QBOOK LOCK book [/G[:n]] [/W:f] [/C:n] [/K]` | Passphrase-protect both halves |
| `QBOOK UNLOCK book` | Undo it |
| `QBOOK SPLIT file share1 share2 [/X]` | Two shares, useless apart |
| `QBOOK JOIN share1 share2 file` | Put them back |
| `QBOOK WIPE file [file...] [/Y]` | Securely wipe and delete; wildcards work |
| `QBOOK WIPE /F drive` | Overwrite all free space |
| `QBOOK SAMPLE file [A:\|B:] [/R:n]` | Record raw hardware timings |
| `QBOOK ASSESS file` | Re-score a sample with this version's rules |
| `QBOOK CHECK` | Launch chain, interrupt owners, PATH shadowing |
| `QBOOK VERIFY [file]` | SHA-384 and SHA3-256, and the seal |
| `QBOOK TEST [/V]` | Self-tests; `/V` adds the TEMPEST display test |
| `QBSEAL file` / `QBSEAL /C file` | Seal a build you made, or check one |

### Switches

| Switch | Applies to | Meaning |
|---|---|---|
| `/D` | `GEN` | Dice rolls instead of keystroke timing |
| `/X` | `GEN`, `SPLIT` | Proceed without the hardware entropy (recorded in `INFO`) |
| `/K` | `ENC`, `LOCK` | Keep the input rather than wiping it |
| `/Y` | `WIPE` | Do not ask for confirmation |
| `/F` | `WIPE` | Free-space mode |
| `/R:n` | `SAMPLE` | Floppy revolutions, 20–4000 (default 400) |
| `/G[:n]` | `LOCK` | Generate the passphrase, n words (default 5) |
| `/W:file` | `LOCK` | Draw words from your own list (256 words or more) |
| `/C:n` | `LOCK` | Seconds to spend deriving the key (default 30) |
| `/N` | `ENC` typed | No echo, only a character count |
| `/S` | `ENC` typed | Scrambled keyboard (implies `/N`) |
| `/V` | display | TEMPEST-filtered 320×200 display (VGA/MCGA) |
| `/L` | display | One line at a time |
| `/T:n` | display | Blank the screen after n seconds idle (0 = never) |

---

## Examples

**Make a book and hand it over**

```
QBOOK GEN ALICEBOB 1000
QBOOK INFO ALICEBOB.QBA          write the fingerprint down
COPY ALICEBOB.QBB A:\
```

**Send a message you never want on disk**

```
QBOOK ENC ALICEBOB.QBA - MSG.TXT /S /V
```

**Receive one**

```
QBOOK DEC ALICEBOB.QBA IN.TXT /V /L
```

**Post the book when you cannot meet**

```
QBOOK LOCK ALICEBOB /G /C:60     write the passphrase on paper
QBOOK SPLIT ALICEBOB.LKB S1 S2   belt and braces
```

Email `S1`, post `S2` on a floppy, and read the passphrase down the phone. At the
other end:

```
QBOOK JOIN S1 S2 ALICEBOB.LKB
QBOOK UNLOCK ALICEBOB
QBOOK INFO ALICEBOB.QBB          fingerprints must match
```

**Clean up**

```
QBOOK WIPE MSG.TXT PLAIN.TXT
QBOOK WIPE /F C:
```

---

## Building from source

Turbo C 2.0/2.01, Turbo C++ 1.0+ or Borland C++:

```
tcc -ms -O -G -Z QBSEAL.C            8086 code, runs anywhere
tcc -mm -O -G -Z QBOOK.C
```

or, for 186/286 instructions:

```
tcc -ms -O -G -Z -1 QBSEAL.C
tcc -mm -O -G -Z -1 QBOOK.C
```

`QBOOK` needs the **medium** memory model (`-mm`): its code passed 64 KB when
`LOCK` and `SPLIT` went in. Data still lives in one near 64 KB segment, which is
the tighter limit — and the reason the words `LOCK /G` uses are generated from
syllables rather than read from a stored word list.

`QBHASH.H` must be in the same directory. Then seal your build, on the same DOS
machine:

```
QBSEAL QBOOK.EXE
```

The build is expected to produce **zero warnings**.

---

## Verifying what you downloaded

```
QBOOK VERIFY
```

or on another machine:

```
sha384sum QBOOK.EXE
certutil -hashfile QBOOK.EXE SHA384
```

Release 1.8.4 changes only the licence and the documentation; the binaries are
the 1.8.3 build, so `QBOOK.EXE` still reports 1.8.3 when it runs.

| File | Bytes | SHA-384 |
|---|---|---|
| `QBOOK.EXE` | 122296 | `42359e4d0d0cb1957b419e798d79ec598c0a606de1503f3f80cc2bb6998d6045d086efb1e23b508c2ab64247fa1c62d0` |
| `QBSEAL.EXE` | 19314 | `d4406838c186d83d7c94bc2fbd5a2011ddd6bb7c01b4d8416b8d458aaa14f7c76f8054782a713a5b225ca72c8b62ed35` |

An unsealed or altered `QBOOK.EXE` refuses to handle keys.

---

## Review and testing

### Independent review

Versions 1.7.1 to 1.7.5 were shaped by an independent source-code review of the
DOS C and the Python companion, carried out by OpenAI's ChatGPT Daybreak Blue
over five rounds. It was a reading of the source, not execution, and it was
useful precisely because it went after the paths that are hard to test: what
happens when two things fail at once.

Every finding was reproduced before it was fixed. The classes of problem it
found:

| Area | Examples |
|---|---|
| **Error propagation** | Flush, DOS commit and close results discarded; a failed seek not noticed before writing |
| **Destructive defaults** | `ENC` could wipe its input before the output was known good; `WIPE /F` deleted a pre-existing `QBFILL.$$$` it had not made |
| **Overwriting** | `qbook.py` could write ciphertext over the codebook it had just burned; output files created without exclusivity |
| **Dishonest reporting** | `DEC` said "output wiped" whether or not the wipe worked; `INFO` printed page counts it had failed to read |
| **Cleanup** | A cleanup error masking the error that caused it; empty output files left behind; exit codes collapsing to 1 |
| **Recovery advice** | **The best catch.** QBOOK told you a matching fingerprint after a failed update meant nothing had changed. It does not — the fingerprint is the same before and after a *complete* update by design, so a match shows the book is consistent, not untouched |

Three recommendations were **not** taken, for reasons documented in
`README.TXT`: staging plaintext in a temporary file (it moves the exposure rather
than removing it), full transaction locking on DOS (SHARE cannot be relied on, so
it is documented instead), and a journal for interrupted page updates (the write
order already fails safe).

### What testing found that review did not

- **A keystream label mismatch.** `qbook.py` used the message keystream label
  where it should have used the lock one. Both tags still verified — they cover
  the ciphertext — and the file then decrypted to rubbish. Only locking in Python
  and unlocking on DOS exposed it.
- **A gap in the self-test.** A review of the Keccak cryptanalysis literature
  pointed at incremental absorb/squeeze bookkeeping as the realistic failure mode
  for hand-written SHA-3 (CVE-2022-37454 lived exactly there). `QBOOK TEST` did
  not cover it: its SHAKE check squeezed 32 bytes, which fits inside one block.
  Changing one character of the squeeze boundary — enough to leak the sponge's
  secret capacity — left every existing self-test passing. 1.7.6 added
  known-answer tests for multi-call absorb and squeeze; the broken version now
  fails.
- **A calibration bug.** `LOCK /C:30` asked a 486 for 45 seconds, because
  calibration timed a fixed 128 mixes, which can finish inside one 55 ms clock
  tick.
- **A near-heap exhaustion.** `ENC book - out.txt` failed at the end with
  "Cannot create". The 16,000-byte typed-message buffer left 16 bytes of the near
  heap, so DOS handed out the file handle and the C library could not build a
  stream on it. The buffer now lives in far memory.

### Verification

Against Python's `hashlib`, with QBOOK's own sponge compiled with a true 16-bit
`int`: single-shot SHA3-256 at every length to 2048; multi-call absorb at those
lengths with random splits; absorb split at **every offset** of every length from
130 to 290; 80 KB of SHAKE256 squeezed in random pieces; and squeeze split at
every offset of 410 bytes. All 36,000-odd cases matched. SHA-384 and HMAC were
fuzzed against `hashlib`/`hmac` over lengths 0–600 and key lengths 0–300 with
zero mismatches.

Messages from 0 to 40000 bytes, including every sponge rate and chunk boundary,
round-trip between `QBOOK.EXE` and `qbook.py` in both directions.

Not tested: real Windows, and an actual power cut part way through a page update.

---

## Honest limitations

- **The keyboard leaks and no software can stop it.** `/S` makes what leaks
  meaningless on its own, at a large cost in typing time.
- **Wiping is not verified physical erasure.** On flash media (CF, SD, USB
  sticks, SSDs), compressed drives and network drives, old data can survive.
- **One live copy per side, always.** No backup program, sync folder, cloud
  drive, file history or disk snapshot should ever touch a live book: an old copy
  brings burned pages back, and with them the keys. If a book is lost or damaged,
  make a new one — never go back to an older copy.
- **`LOCK` is only as strong as the passphrase.** See the table above.
- **A split is computationally secure at 256 bits**, not information-
  theoretically perfect.
- **Fault injection and power analysis** need physical access to the running
  machine, and nothing here defends against them. A *persistent* fault is caught,
  because QBOOK hashes its own image before every command that touches keys; a
  transient, targeted one is not.
- **This code has not been through a professional cryptographic audit.** It has
  been reviewed, fuzzed and cross-tested, which is not the same thing.

---

## Files

| File | |
|---|---|
| `QBOOK.C` | Turbo C source of QBOOK |
| `QBSEAL.C` | Turbo C source of QBSEAL |
| `QBHASH.H` | SHA-3, SHA-384, HMAC and seal code, compiled into both, so the seal maker and checker cannot disagree |
| `QBOOK.EXE` | The program, sealed |
| `QBSEAL.EXE` | Seals a build you made, or checks one |
| `qbook.py` | Python 3 companion; same file formats |
| `qbsample.py` | Python analyser for `SAMPLE` files |
| `qbseal.py` | `QBSEAL` in Python; byte-identical seals |
| `486.SMP`, `286.SMP` | Real-hardware entropy samples |
| `README.TXT` | The full manual, including the design rationale and test notes |
| `COPYING.TXT` | The GPL v3, as shipped in the DOS release (`LICENSE` here) |
| `LICENSE.TXT` | The section 7 additional terms (`LICENSE-ADDITIONAL.txt` here) |

`README.TXT` is the authoritative document. This page is a summary.

---

## Licence

Copyright (C) 2026 qbook67.

QBOOK is free software under the **GNU General Public License, version 3 or
later** ([LICENSE](LICENSE)). You may run it, study it, modify it and
redistribute it; anything you distribute that is based on it must come with
source under the same licence.

**Additional terms apply under section 7 of that licence**
([LICENSE-ADDITIONAL.txt](LICENSE-ADDITIONAL.txt)):

- the origin of this software must not be misrepresented;
- a modified version must be marked as different from the original, and must
  not be called QBOOK;
- the author attribution and the security notices in `README.TXT` must be
  preserved.

Those exist for one reason. `QBOOK.EXE` seals its own image and publishes its
SHA-384, so you can tell whether the copy you are running is the copy that was
published. A modified build still calling itself QBOOK would make that check
meaningless — someone comparing hashes would find a mismatch and have no way to
tell an improvement from an attack.

**Please fork it.** Fix it, improve it, publish it. Just give it a name of its
own when you do.

It comes with **no warranty whatsoever**, and in particular no warranty that it
is fit to protect anything you care about. See [Honest
limitations](#honest-limitations), and read `README.TXT` before trusting it with
something that matters.
