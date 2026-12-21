QBOOK 1.8.4 - post-quantum codebook cipher for DOS
===================================================

Release 1.8.4 adds the licence and nothing else.  QBOOK.EXE and
QBSEAL.EXE are the same files as in 1.8.3, with the same SHA-384s
below, so QBOOK.EXE still calls itself 1.8.3 when it runs.  That is
expected: the only changes are comments in the source and this file,
which do not alter the compiled program.

QBOOK encrypts messages between two people who share a codebook.  The
supplied QBOOK.EXE and QBSEAL.EXE need a 286 or later; the source
also builds for an 8088 or 8086 (see "Building").  It runs under DOS
3.3 or later.  (DOS 3.0-3.2 should work: they have no "commit file"
call, so QBOOK pushes data to disk by duplicating and closing the
file handle instead, but that has not been tried on real 3.0-3.2.
DOS 2.x is not supported, because QBOOK needs its own file name to
check itself.)  The codebook is generated on the
PC itself and handed over on a floppy.  Messages come out as plain
text in five-letter groups, so you can paste them into a BBS post or
an email, print them, or read them down a phone line.

Files
-----
  QBOOK.C      Turbo C source of QBOOK
  QBSEAL.C     Turbo C source of QBSEAL
  QBHASH.H     SHA-3, SHA-384, HMAC and seal code, compiled into both
               programs, so the seal maker and checker cannot disagree
  QBOOK.EXE    DOS executable, built with Turbo C 2.01 in the medium
               memory model using 186/286 instructions (-1), so it needs
               a 286 or later.  Rebuild without -1 for an 8088/8086.
               Sealed by QBSEAL.EXE (see "Tamper resistance").
               SHA-384 of the file:
               42359e4d0d0cb1957b419e798d79ec598c0a606de1503f3f80cc2bb6998d6045d086efb1e23b508c2ab64247fa1c62d0
               Keep the master copy on a write-protected floppy.
  QBSEAL.EXE   DOS tool that seals a QBOOK.EXE you have built, or
               checks one (QBSEAL /C).  Same build options.
               SHA-384 of the file:
               d4406838c186d83d7c94bc2fbd5a2011ddd6bb7c01b4d8416b8d458aaa14f7c76f8054782a713a5b225ca72c8b62ed35
  qbook.py     Python 3 version for a modern machine; same file formats,
               so one party can be on DOS and the other on Linux/Windows
  qbsample.py  Python 3 analyser for QBOOK SAMPLE files (see "Hardware
               entropy" below)
  qbseal.py    the same as QBSEAL, in Python 3, for a modern machine
               (optional; gives byte-identical seals)
  486.SMP, 286.SMP  the real-hardware samples quoted below
  README.TXT   this file
  COPYING.TXT  the GNU General Public License, version 3
  LICENSE.TXT  the additional terms under section 7 of that licence

Building
--------
  Turbo C 2.0/2.01, Turbo C++ 1.0+ or Borland C++:

      tcc -ms -O -G -Z QBSEAL.C           8086 code, runs anywhere
      tcc -mm -O -G -Z QBOOK.C
  or
      tcc -ms -O -G -Z -1 QBSEAL.C        186/286 instructions
      tcc -mm -O -G -Z -1 QBOOK.C

  QBOOK needs the medium memory model (-mm): its code passed 64 KB when
  LOCK and SPLIT went in.  Data stays in one near 64 KB segment, which
  is the tighter limit and the reason the words LOCK /G uses are made
  from syllables rather than read from a stored word list.

  QBHASH.H must be in the same directory.  Then seal QBOOK, on the same
  DOS machine:

      QBSEAL QBOOK.EXE

  QBSEAL tests its own SHA-3 and SHA-384 against published answers
  before it writes anything, reads the seal back, and prints the
  SHA-384 of the sealed file: write that down.  An unsealed
  QBOOK.EXE refuses to handle keys.  (python3 qbseal.py QBOOK.EXE
  does the same job on a modern machine.)  Then run  QBOOK TEST
  and check that it says "All self-tests passed".  It also times
  Keccak and SHA-384, and says how long the self-check takes, so you
  know how fast it is on that machine.

  The same source also builds with gcc/clang for testing:
      gcc -x c -std=c89 -O2 -o qbook QBOOK.C
  The DOS keyboard and timer code is swapped for stubs in that case,
  and GEN reads its "keystrokes" from stdin.  Use qbook.py rather than
  that build if you need a real modern-machine client.

Quick start
-----------
1. Make the codebook (Alice is side A, Bob is side B):

       QBOOK GEN A:ALICEBOB 1000 /D

   First, with a formatted disk in A:, QBOOK spends about a minute
   timing the drive's rotation; don't touch anything while it does
   (see "Hardware entropy" below).  Then roll a die 100 times.  For
   each roll the screen shows a freshly shuffled key for each face
   (e.g. 1:D 2:K 3:J 4:A 5:L 6:S); press the key beside the number you
   rolled.  Without /D you type random keys instead, but see "TEMPEST"
   below before relying on that.  Add /V on a VGA machine.  This
   writes A:ALICEBOB.QBA and A:ALICEBOB.QBB.  The book has 1000 pages:
   Alice sends on pages 0-499 and Bob sends on pages 500-999.  That
   way both of you can send at once without ever using the same page.

2. Give ALICEBOB.QBB to Bob in person.  Both of you run
   QBOOK INFO <book> on your own copy and read the eight-group
   fingerprint to each other, by voice if you like.  It is recomputed
   from every key, so it only matches if the books are identical.
   Check that one copy says side A and the other side B.  Then wipe
   every other copy of the .QBB file, including the one on the disk
   you used to carry it:

       QBOOK WIPE B:ALICEBOB.QBB

3. To send a message, type it straight into QBOOK:

       QBOOK ENC A:ALICEBOB.QBA - OUT.TXT

   Ctrl-Z finishes, Esc abandons.  The text only ever exists in
   memory.  QBOOK reads the keys through the BIOS, so DOSKEY keeps no
   history of them, and echoes them straight to the screen, so output
   redirection cannot capture them.  When you finish, the screen and
   the BIOS keyboard buffer are cleared.  If someone might be
   recording the keyboard (radio, sound, a camera, a keylogger), add
   /S for the scrambled keyboard: see "TEMPEST" below.  Or encrypt an
   existing file:

       QBOOK ENC A:ALICEBOB.QBA MSG.TXT OUT.TXT

   Once OUT.TXT is written, QBOOK securely wipes MSG.TXT.  Add /K to
   keep it instead.  OUT.TXT looks like this:

       -----BEGIN QBOOK MESSAGE-----
       KEY2J 765ZS 73CQY R7YAV XGNLI FK342 6XPG7 DATJU PLAT6 MAAAA
       AG2FW W5VS2 7P62J CV2IE AL3S3 FNWBJ ENNSB FAUSO HLAAJ NNZUM
       ...
       -----END QBOOK MESSAGE-----

   Send it any way you like.

4. To receive (Bob, holding the .QBB):

       QBOOK DEC A:ALICEBOB.QBB IN.TXT

   The message is shown on screen only, a page at a time, and never
   written to disk.  When you press a key at the end, the screen is
   cleared.  Control characters are shown as dots, so a message cannot
   send ANSI.SYS escape sequences to your console.  Screen output goes
   straight to video memory, so DOS redirection (>) cannot capture
   it.  Messages over 16,000 bytes are too big to show this way and
   must go to a file.  If you need to keep the plaintext, give an
   output file (one that does not already exist) and wipe it
   afterwards:

       QBOOK DEC A:ALICEBOB.QBB IN.TXT MSG.TXT
       ...
       QBOOK WIPE MSG.TXT

   Text around the BEGIN/END lines is ignored, so a saved email or BBS
   capture works.  The decoder also ignores spacing and case, and
   reads 0 as O, 1 as I and 8 as B.  That means a message copied out
   by hand or read over the phone still decodes.  If even one letter
   is wrong, you get AUTHENTICATION FAILED, nothing is written and the
   page is not burned, so you can fix the typo and try again.

Commands
--------
  QBOOK GEN  name [pages] [/D] [/X]     pages 2-30000, default 1000;
                                         /X allows a book without the
                                         hardware entropy (marked in INFO)
  QBOOK ENC  book infile outfile [/K]    wipes infile afterwards unless /K;
                                         outfile must be a new file (or a
                                         device such as PRN, which keeps
                                         infile)
  QBOOK ENC  book - outfile              type the message in memory
                                         (/S: scrambled keyboard)
  QBOOK DEC  book infile                 show on screen only
  QBOOK DEC  book infile outfile         write plaintext to a new file
  QBOOK WIPE file [file...] [/Y]         wipe and delete; wildcards work;
                                         asks Y/N first unless /Y
  QBOOK WIPE /F drive                    overwrite all free space
  QBOOK INFO book                        pages left and fingerprint; on
                                         a locked file, its settings
  QBOOK LOCK   book [/G[:n]] [/W:f] [/C:n] [/K]
  QBOOK UNLOCK book                      passphrase protection
  QBOOK SPLIT  file share1 share2 [/X]
  QBOOK JOIN   share1 share2 file        two shares, useless apart
  QBOOK TEST [/V]                        /V adds a TEMPEST display test
  QBOOK SAMPLE file [A:|B:] [/R:n]       record raw hardware timings
                                         (n floppy revolutions, default
                                         400, 20-4000)
  QBOOK ASSESS file                      re-score a SAMPLE file with
                                         this version's rules
  QBOOK VERIFY [file]                    SHA-384 and SHA3-256 of a file
                                         (default: QBOOK.EXE itself),
                                         and its seal if it has one
  QBOOK CHECK                            seal, what started QBOOK, what
                                         else would run as QBOOK, and
                                         who owns the interrupt vectors

  QBSEAL file                            (separate program) seal a
                                         QBOOK.EXE you have built
  QBSEAL /C file                         check a seal and show hashes

  Display options, on the command line or as defaults in the QBOOK
  environment variable (for example SET QBOOK=/V /L /T:20):
  /V     TEMPEST display (VGA or MCGA only; see below)
  /L     show messages one line at a time
  /N     no echo while typing a message (only a character count)
  /S     scrambled keyboard while typing a message: every character
         has a new random key, shown on screen (implies /N)
  /T:n   blank the screen after n seconds without a key (default 30;
         /T:0 turns it off).  Any key brings the text back.

  In the message viewer: Space, Enter, PgDn or Down = more;
  B, PgUp or Up = back; Esc or Q = finish.

  ENC and DEC refuse to write over their own input or the codebook.
  They compare full DOS names (INT 21h/60h), so MSG.TXT and
  C:\WORK\.\MSG.TXT count as the same file.

  Codebook size is 128 + 33 x pages bytes: 1000 pages is 33 KB and
  30000 pages is 990 KB, which fits on one 1.2 MB or 1.44 MB disk.

Wiping
------
QBOOK WIPE, and ENC when it removes the plaintext, does this to each
file:

  1. Overwrites it three times (00 bytes, FF bytes, then random), all
     the way to the end of its last cluster.  That covers the slack
     space after end-of-file as well as the file itself.
  2. After each pass, forces the data onto the disk: INT 21h/68h
     commits the file handle, and INT 21h/0Dh flushes every DOS
     buffer.
  3. Renames the file to QBWIPEnn.$$$ in the same directory.  This
     overwrites the original name in its directory entry.
  4. Cuts the file to zero length, which frees its clusters and
     clears the size and start cluster in the directory entry.
  5. Deletes it.  UNDELETE will find only an empty QBWIPEnn.$$$.

Getting a codebook to the other party (version 1.8)
---------------------------------------------------
Handing the disk over in person is still the best thing you can do.
Everything below is for when you cannot.

QBOOK LOCK book      encrypts both halves under a passphrase, giving
                     book.LKA and book.LKB, and wipes the originals
                     (/K keeps them).  QBOOK UNLOCK book undoes it and
                     gives back the identical bytes.
  /G        QBOOK makes the passphrase: five made-up but pronounceable
            five-letter words, 16 bits each, so 80 bits.  /G:n for n
            words (4-16).  /W:file draws them from a word list of your
            own instead, one word per line, 256 words or more; QBOOK
            reports how many bits that list gives.
  /C:n      seconds to spend deriving the key on this machine
            (default 30).  Both ends do the same work, so a book
            locked on a 486 takes longer to unlock on a 286, and
            UNLOCK needs as much free memory as LOCK had.

  Measured, on real machines: a 286SX is about 25 times slower at this
  than a 486DX2/66.  So /C:30 on the 486 means roughly 12 minutes on
  the 286.  LOCK times the machine it runs on, prints what it chose and
  says what a 286 would take, so you can decide before you commit.  If
  the other end is the older machine, set /C:n by what it can stand,
  not by what yours can.

  Both LOCK and UNLOCK show a bar with a percentage and an estimate of
  the time left, for each of the two stages.  On a 286 this runs for
  minutes with nothing else to see, and there is otherwise no way to
  tell a slow machine from a hung one.  Ctrl-C stops it cleanly.  When
  output is redirected the bar is left out and only the stage names
  are printed.

  Be clear about what a passphrase can and cannot do.  Whoever
  intercepts the locked file attacks it on their own machine, where
  the count of wrong attempts never moves.  A modern PC runs Keccak
  some 100,000 times faster than a 286, so with about 30 seconds of
  key derivation here, an attacker gets in the order of 10,000 guesses
  a second:

      8-digit PIN                  10^8 guesses     hours
      8 characters you thought of  about 2^30       about a day
      5 words from /G              2^80             out of reach

  The key derivation is worth about 2^13; the passphrase has to supply
  the rest.  That is why /G exists.  The derivation runs PBKDF2-HMAC-
  SHA-384 (a standard, and the leg to trust) and then ROMix, the core
  of scrypt with Keccak as its mixing function, which needs 128 KB per
  guess and so takes away much of a GPU's advantage.  The settings are
  recorded in the file; the attacker knows them anyway.

  The count of wrong passphrases is kept in the locked file itself, so
  rebooting does not clear it, and a correct passphrase resets it to
  zero.  Nothing is ever destroyed by wrong guesses.  Treat the count
  as a sign that someone has been at the disk, not as protection: a
  copy can be attacked elsewhere without it ever moving.  Because the
  count is written before the passphrase is tried, UNLOCK refuses to
  work on write-protected media; copy the file somewhere writable.

QBOOK SPLIT file a b    makes two shares whose XOR is the file.  Either
                        one alone says nothing about it beyond its
                        length.  QBOOK JOIN a b file puts them back.

  Send one share by email and the other on a floppy by post, and both
  routes have to be compromised.  Where LOCK leans on a passphrase
  somebody can grind at, this leans on nothing: there is no secret to
  guess.  If you have a second route that can carry a passphrase, you
  have a second route, so consider sending half the book down it
  instead.  The pad comes from the same measured hardware entropy GEN
  insists on (/X waives it, as in GEN) and is expanded with SHAKE256,
  so the split is secure at 256 bits rather than perfect.  Each share
  carries a SHA3-256 of its own contents, so JOIN can say which one was
  corrupted in transit.

  SPLIT works on any file, a locked one included, so you can lock a
  book and then split the locked file for both protections at once.
  JOIN says which kind of file came out.

  Neither command replaces checking fingerprints with INFO once the
  other party has their copy.

QBOOK WIPE /F A: fills all free space on the drive with random-looking
data, then deletes the fill file.  That catches copies that per-file
wiping cannot reach: editor backups and temporary files, older saves
of a file that now lives in different clusters, and anything deleted
before you had QBOOK.  It checks afterwards that the drive really was
full, and says INCOMPLETE if it stopped early for any other reason
(Ctrl-C, a write error, or the 2 GB file size limit).  Ctrl-C stops
it cleanly.  Even on a 286, a floppy takes seconds; a large hard disk
takes a while.

What wiping cannot do:
  - It cannot reach copies it does not know about: an editor's .BAK
    file, a print spooler's file, a copy on another disk.  Run
    WIPE /F on that drive afterwards.
  - Free-space wiping does not touch the names of files deleted
    earlier (their directory entries stay until DOS reuses them), or
    the slack space of other files.
  - A write-behind disk cache may merge the three passes into one
    write.  Flushing after every pass makes that unlikely, and even
    if it happens the random pass still reaches the disk.  A single
    overwrite is enough on any drive from the last thirty years; the
    three passes are a safety margin.
  - On CF cards, SD cards, SSDs and USB sticks, wear levelling means
    the old data can survive any overwrite.  Keep plaintext off flash
    media, or better still, use ENC - and DEC with no output file so
    it never reaches a disk at all.
  - Network drives and drive-substitution tricks (SUBST, JOIN,
    ASSIGN) may not pass the flush requests through to the disk.
  - On DoubleSpace, DriveSpace or Stacker drives, an overwrite can
    be written to new physical sectors and leave the old compressed
    data behind.  WIPE /F fills with random-looking data rather than
    zeros (zeros would compress to almost nothing), so it does reach
    the drive's real free space.  Still, keep plaintext off
    compressed drives.
  - Before opening a read-only file, QBOOK clears its read-only
    attribute.

Security review (version 1.2)
-----------------------------
Version 1.1 was read through as an attacker would.  Each problem
below was fixed in 1.2.  Where possible, the fix was proved by running
the attack against 1.1 and then against 1.2.

 1. Key material left in memory after exit.  The C library's file
    buffer for the codebook held the block of keys around the page in
    use, and it was freed without being cleared.  The Keccak working
    state was not cleared either; Keccak can be run backwards, so
    after GEN that state was enough to rebuild the whole book.
    Proof: a memory dump of 1.1 taken at exit held 39 of the book's
    40 page keys and the plaintext.  After GEN it held all 40 keys.
    1.2 held none of the keys and none of the plaintext.
    Fix: the Keccak state is cleared after every permutation.  The
    stdio buffers for the codebook and plaintext belong to QBOOK and
    are cleared on close.  The BIOS keyboard buffer is cleared after
    GEN and after typed input.
 2. Typed and on-screen plaintext went through stdout.  Running
    QBOOK ENC book - out > LOG.TXT would have saved your typed
    message to disk.  Fix: echo and screen output go straight to
    video memory with putch().  The screen is also cleared after you
    type a message.
 3. DEC read the message file twice: once to check it, once to
    decrypt it.  Anything able to change the file between the two
    reads could alter the plaintext.  A network drive, a multitasker
    or a TSR could do it.
    Proof: on 1.1, a 20 KB message with "PAY 100" was changed to
    "PAY 900" between the two reads.  1.1 reported "Authentic" and
    wrote PAY 900.  1.2 caught the change and wiped the output.
    Fix: messages up to 16,000 bytes are held in memory, so the file
    is read only once.  For bigger messages the second read is
    checked again, and the output is wiped if it differs.
 4. Pages were burned after the plaintext was released.  If the
    burn failed (a write-protected disk, say), 1.1 printed a warning
    but still said "now burned".  The same message could then be
    replayed, and the key stayed in the book.  Proof: with the burn
    forced to fail, 1.1 decrypted the message, then accepted it a
    second time.  Fix: 1.2 burns the page first and refuses to
    decrypt if it cannot.  A critical-error handler also turns DOS's
    Abort/Retry/Fail prompt into a plain error.  Pressing Abort there
    would have killed QBOOK before it could clean up.
 5. Ctrl-C / Ctrl-Break could end the program partway through an
    operation, leaving the screen and memory uncleared.  Fix: break
    sets a flag instead, and QBOOK finishes cleanly.
 6. Stack buffer overflow.  wipe_file copied a path into a 96-byte
    buffer without checking its length.  ENC reaches this when it
    wipes its input.  Proof: 1.1 crashed with a 126-character path
    (the Linux build detected the stack smash; DOS would corrupt
    memory silently).  Fix: the length is checked, and the buffer
    holds any DOS path.
 7. Keystroke entropy was credited for keys already waiting in the
    keyboard buffer.  A paste, a keyboard stuffer or fast type-ahead
    has no timing information, but each key still counted.  Fix:
    credit is given only for keys that arrive while QBOOK is waiting
    for them.  Proof: a burst of 300 keys now earns 0%; the same keys
    typed at human speed complete normally.
 8. DEC would overwrite an existing output file.  That frees the old
    file's clusters without wiping them, leaving old plaintext
    behind.  Fix: DEC now refuses an existing file.  It also warns
    when decrypted text contains ESC characters, which ANSI.SYS could
    act on if you TYPE the file.
 9. Zero-filling free space does nothing on DoubleSpace or Stacker
    drives, because zeros compress away.  Proof: 1.1's 1 MB fill
    compresses to 991 bytes; 1.2's does not compress at all.  Fix:
    WIPE /F writes incompressible data.
10. Device names such as NUL, CON or PRN were accepted as ENC input
    and as wipe targets.  Fix: QBOOK checks for devices (IOCTL) and
    refuses them; use - to type a message.
11. INFO needed write access to the book, so it failed on a
    write-protected disk.  Fix: INFO opens the book read-only.
12. When GEN failed (disk full, say), it deleted the partial
    codebook files without wiping them, so their keys could be
    undeleted.  Fix: they are wiped.
13. A stray keypress in the type-ahead buffer could answer the
    "wipe these files?" prompt.  Fix: QBOOK clears the type-ahead
    before asking.

Not fixed, because a program cannot fix them:
  - DOS keeps its own disk buffers (BUFFERS=) in memory, and they
    can hold recently read codebook sectors until reused.  Power off
    to clear them.
  - Restoring a codebook from backup brings burned pages back.
  - Anyone holding your codebook can read and forge messages.
  - Not checked under emu2: the critical-error handler (emu2 never
    raises DOS critical errors), and a true Ctrl-Break from the
    keyboard interrupt.  Ctrl-C at the pager was tested: it is read
    as an ordinary key and QBOOK carries on normally.

TEMPEST (emission security)
---------------------------
Monitors, video cables and keyboards give off radio signals that can
be picked up from outside the room and turned back into what is on
screen or what is being typed.  QBOOK (since 1.3, with /S in 1.7)
does what software can do about that.  It cannot make your hardware
quiet.

What QBOOK does:

  1. Shows less, for less time.  The viewer shows a page, or with /L
     a single line.  After /T:n seconds without a key (default 30)
     the screen blanks until you press a key.  Eavesdroppers average
     many screen refreshes to lift text out of the noise, so less
     time on screen gives them less to work with.  This works on
     every display adapter.
  2. /N typing.  While you type a message, only a character count is
     shown, so the screen gives nothing away.
  3. /V TEMPEST display (VGA or MCGA).  QBOOK switches to 320x200
     graphics with 40 columns of its own text rendering:
       - Each glyph is low-pass filtered horizontally with an 11-tap
         filter, flat up to 0.3 cycles/pixel and at least 26 dB down
         above 0.4.  Most of the radiated energy comes from sharp
         horizontal edges, and filtering removes them (Kuhn and
         Anderson, "Soft Tempest", 1998).  The filter's overshoots
         are kept rather than clipped, across 32 grey levels,
         because clipping puts the sharp edges back.
       - Every pixel takes one of 8 palette entries whose low DAC
         bits differ at random.  The choice is made afresh on every
         redraw, which jams the bit patterns that leak from
         flat-panel links (Kuhn, 2004).
       - Grey text on a dark grey background keeps the signal swing
         moderate.
     QBOOK TEST /V draws the same text both ways.  Use it with a
     receiver (an SDR running TempestSDR, for example) held near
     your own monitor.  That is the only real test.
  4. Shuffled dice entry.  Every roll uses a new random key map, so a
     recording of the keyboard alone does not reveal the rolls; an
     attacker needs the screen at the same moment.  Use /V so the
     screen is protected as well.
  5. Keystroke-timing GEN warns that it is weak against this kind of
     attacker.
  6. /S scrambled keyboard (version 1.7), for typed messages
     (QBOOK ENC book - outfile /S).  The screen shows a fixed grid
     of everything you can type, each with the key to press for it,
     and the keys are dealt out again at random after every
     character:

         A [6]   B [P]   C [H]   D [O]   E [S]
         F [Z]   G [W]   H [1]   I [N]   J [E]   ...

     To type E here you press S; next time E will be on some other
     key.  The deal is a uniform shuffle over the 36 letter and digit
     keys, so the key you press is random and independent of the
     character.  A recording of the keyboard alone - its radio
     emissions, its sound, a camera on your hands, a keylogger in the
     cable - shows how many keys you pressed and when, and nothing
     else.  Nothing typed is shown, only the grid and a count, so the
     screen alone shows nothing either.  An attacker needs both, in
     step, for every key.
       - Page 1 has A-Z, . , ? ' - and !; page 2 has the digits and
         the other symbols.  Space, new line (RET), delete (DEL) and
         the page change (123 / ABC) are in the grid too, so the
         keyboard does not show where words, lines, corrections or
         digits fall.  Only Ctrl-Z (finish) and Esc (abandon) are
         fixed keys.  Text is upper case only, because Shift would
         show.
       - Keys are matched by the character they produce, so the
         labels match your keycaps on any keyboard layout.  The
         number pad's digits work too.  Shift makes no difference.
       - Each deal comes from a SHAKE256 state seeded from the
         book's own random generator, and takes in the timing of the
         key just pressed and the clocks.  Keys pressed while the
         grid is being redrawn are thrown away, so you never press a
         key from the old grid.
       - When you finish, QBOOK says how many characters it took.
         V shows the message (like DEC, with the same idle blanking)
         so you can check it before Enter encrypts it; Esc abandons.
       - Use it with /V where you can: the grid is the screen half
         of the secret, and /V is what makes that hard to read.
         Without /V it still works on any display, and still defeats
         a keyboard-only attacker.
     It costs time: allow 3-5 seconds a character, so 200 characters
     is 10-15 minutes.  What it cannot hide: the message length (one
     key per character), and keystroke timing, which now mostly
     reflects how long you took to find the character in the grid.
     It only protects messages typed straight into QBOOK; a file
     written in an editor has already been through the keyboard.

Measured (DOSBox, from the exact pixels drawn, QBOOK TEST /V):
  - Ordinary rendering uses 2 grey levels; filtered uses 30 of 32.
  - Energy in the top 30% of the horizontal spectrum: 14.4 dB lower
    than the hard-edged text, and 20.7 dB lower above 0.40
    cycles/pixel.  Counting the random low bits too, the drop is
    13.5-16 dB.  This is expected: the random bits add broadband
    noise that carries no information.
  - Redrawing the same page re-randomised the low bits on 87.5% of
    pixels, exactly the 7 in 8 expected.
  - Dice key maps: 92-93 distinct in 100 rolls, which matches a
    uniform shuffle over the 720 orders.
  - A full 40x25 page draws in under 2 s at 286-class speed.  So
    does encryption: about 1.1 KB/s at DOSBox's 3000 cycles.
  These figures describe the picture QBOOK draws, not radio signals.
  Kuhn and Anderson measured 10-20 dB of RF protection from font
  filtering, which they reckon is about one TEMPEST zone.  Your
  monitor, cable and room will differ.

What software cannot fix:
  - The keyboard.  A PS/2 keyboard has been read from 20 m through
    walls (Vuagnoux and Pasini, 2009), and an AT keyboard uses the
    same serial protocol.  Anything you type can leak: messages, and
    key timing.  Keystroke-timing GEN is therefore weak against a
    TEMPEST attacker.  Shuffled dice entry and /S only help if the
    screen is protected too, and they do not hide timing.  Since 1.4,
    GEN also requires 256 bits of hardware entropy that never pass
    through the keyboard or the screen; see "Hardware entropy" below.
  - CGA, EGA, MDA and Hercules cards send sharp on/off digital
    signals.  There is no greyscale, so they cannot use filtered
    fonts, and /V refuses to run on them.  Their edges are about the
    worst case for emissions.  Use point 1 and keep sessions short.
  - The random low bits are output by the VGA's analogue DAC.  How
    much of that randomness survives inside an LCD monitor depends on
    that monitor's own converter.
  - The real protection is physical:
      - distance
      - shielding, or a shielded room
      - short video and keyboard cables with ferrite chokes
      - battery power, so the mains wiring does not carry the signal
      - other screens nearby showing different content
    Software gives you roughly one extra zone on top of that.

Hardware entropy (versions 1.4 and 1.5)
---------------------------------------
Until 1.3, all the randomness in a codebook came in through the
keyboard.  Anyone who recorded the keyboard and the screen during
GEN could rebuild the book.  So GEN now has two independent legs,
and the book is safe if either one holds:

  1. Hardware timing (first).  This must reach 256 bits on its own,
     or GEN refuses.
  2. Dice (/D) or keystroke timing, as before.

The hardware leg uses:

  floppy  QBOOK reads track 0, sector 1 of the disk in A: (or B:)
          over and over.  Each read waits exactly one revolution, so
          each gap is a revolution time, measured to 0.84 us.  The
          motor's speed wanders irregularly: friction, the disk
          rubbing inside its jacket, the speed-control loop.  Every
          target PC has a floppy drive, and GEN writes the book there
          anyway.  Reads only; the disk is never written during this.
  disk    If a hard disk is fitted, 300 reads, each on a new track:
          alternating ends and working inwards (0, last, 1, last-1,
          ...), so the drive's cache can never answer.  Spindle speed
          varies with air turbulence (Davis, Ihaka and Fenstermacher,
          CRYPTO '94, who extracted at least 100 bits a minute).
  clock   The PIT (14.318 MHz crystal), read at every tick of the RTC
          (its own 32.768 kHz crystal).  Mixed in but never credited:
          most of its apparent randomness is the predictable beat
          between the two crystals.

For timing, QBOOK switches PIT channel 0 to mode 2, which gives a
plain 1.19 MHz count-down at the usual 18.2 Hz rate, and puts mode 3
back afterwards.

How credit is decided, per source (changed in 1.5):
  - A small predictor is fitted: each interval is predicted from the
    four before it, plus a constant, by least squares.  It is fitted
    on the first half of the run, and only the second half's
    prediction errors earn credit, so the model never grades what it
    was trained on.  Anything a linear predictor can see (a steady
    speed, a slow drift, an alternating pattern, a beat between two
    crystals) is removed before anything is counted.
  - A min-entropy bound for each error, in whole timer ticks, from
    the most common value (NIST SP 800-90B section 6.3.1, using the
    99% upper bound).
  - Health checks.  Credit is zero if any of these fail:
      - a median interval that is not physically plausible: 150-220
        ms for a floppy revolution, 3-250 ms for a disk access
      - 21 identical errors in a row
      - errors with a spread (standard deviation) under 4 ticks
      - errors with a lag-1 autocorrelation outside -0.35..+0.35
  - Caps: 2 bits per floppy revolution; 1 bit per disk access, and
    never more than 100 bits a minute.  Only half the revolutions
    are credited, so 256 bits takes about 51 seconds at 300 rpm.

Why it changed (version 1.4 got this wrong on real hardware).  1.4
scored the change between successive intervals and rejected anything
with strong lag-1 autocorrelation.  The first real sample, from a 486
with a 3.5" drive, failed that test: autocorr -0.69, no credit.  The
cause is benign.  The motor is phase-locked, so a revolution that runs
long is followed by one that runs short; each interval is the
difference between two independent jitters in arrival time, which
always correlates at about -0.5 or below.  The predictor absorbs that
and leaves the jitter itself.  Re-scored with 1.5 (QBOOK ASSESS on the
same file):

    floppy  301.37 rpm, interval sd 29.8 ticks, autocorr -0.68
            AR(4) errors: sd 20.0 ticks (16.8 us), autocorr -0.04,
            3.59 bits each measured, 2 credited -> 400 bits
            (predictors of order 1, 2 and 8 find 3.6-3.7 bits too:
            a bigger model does not find more structure)
    disk    median 0.61 ms: answered from the drive's cache (1.4 read
            only the first and last cylinders), so no credit.  1.5
            reads a new track every time.
    clock   errors sd 1.4 ticks: too regular, never credited anyway.

Measured on real machines with 1.5 (SAMPLE, 400 revolutions and 400
disk accesses each; credit as QBOOK ASSESS gives it):

  Machine           486                    286
  Floppy            3.5" 1.44 MB           5.25" 1.2 MB
    speed           301.36 rpm (199.1 ms)  360.70 rpm (166.3 ms)
    raw autocorr    -0.67                  -0.38
    jitter left     20.4 ticks (17 us)     45.3 ticks (38 us)
    errors autocorr -0.01                  -0.09
    measured        3.59 bits/revolution   4.03 bits/revolution
    credited        400 bits               400 bits
  Hard disk         (not identified)       20 MB, 614 cylinders
    per access      25.9 ms median         75.0 ms median
    jitter left     4,960 ticks (4.2 ms)   8,548 ticks (7.2 ms)
    errors autocorr +0.25                  +0.12
    measured        5.81 bits/access       5.15 bits/access
    credited        17 bits (10.3 s run)   50 bits (30.0 s run)
  Clock             1.38 bits, sd 1.3      3.15 bits, sd 7.7
                    (never credited)       (never credited)

The 486 floppy was sampled three times (once with 1.4, twice with
1.5): 3.59, 3.87 and 3.59 bits per revolution.  On every run and both
drives, predictors of order 1, 2, 4 and 8 agree to within about half
a bit, so a bigger model finds no more structure.  The 2-bit cap is
about half of what either drive measured.

Notes on the table:
  - The 5.25" drive jitters about twice as much as the 3.5" and is
    less tightly phase-locked.  At 360 rpm it is also the faster
    source.
  - Both hard disks are held to the 100 bits a minute ceiling.  Most
    of their variation is rotational latency (how far the platter
    turns before the sector arrives), which is not the mechanism
    Davis et al. measured, so the ceiling stays.  In GEN the 286's
    disk should add about 37 bits, the 486's about 13.
  - The 486 disk's +0.25 is closest to the 0.35 limit.  It comes from
    seeks shortening as the reads walk inwards; a disk that crossed
    the limit would simply earn nothing.
  - Each disk run had one sub-millisecond access (the 486's first
    read, of a sector earlier 1.4 runs had read hundreds of times).
    Single outliers; they do not change the result.
  - The 286's clock looks better than the 486's on the
    most-common-value bound (3.15 bits), but the Markov guesser
    predicted 26.7% of its errors exactly where that bound implies
    about 11%.  It is far more predictable than it looks, which is
    why the clock is never credited.

The checks against fakes still hold.  A synthetic two-crystal "beat"
(fully deterministic) leaves errors of 0.9 ticks and is rejected.
A DOSBox-style emulated floppy (35 ms or 0.08 ms "revolutions") fails
the physical check.  Synthetic genuine noise of 25 us is credited.
None of this is proof; that is what the measurements below are for.

Emulators: DOSBox and emu2 cannot pass, so GEN refuses.  /X makes a
book anyway, from dice or keys alone.  Every book records how it was
made, in both copies, and INFO shows it:
    Entropy : hardware 256 bits (floppy 256, hard disk 0), dice 258 bits
A book made with /X is marked "MADE WITH /X".  Books from before 1.4
show "not recorded".

What this does and does not defend against: the hardware timing never
appears on the screen or the keyboard, so recording those two is no
longer enough to rebuild a book.  It is not beyond every attacker,
though.  A drive's ribbon cable carries its read signal and radiates
too, and crystals radiate.  An adversary who also recorded the drive
cable, aligned to within a microsecond of the PC's own timer, could
in principle recover much of the floppy timing.  That is a far harder
attack than reading a keyboard.  Short, shielded drive cables and
generating books somewhere you trust still matter.

Disk changes (fixed in 1.7).  GEN and SAMPLE read the floppy through
the BIOS (INT 13h), not through DOS.  On an AT-class drive, opening
the door sets a "disk changed" line that stays set until the next
seek, and DOS relies on it: if the line is clear, DOS assumes the
disk is the one it last saw and trusts its cached FAT and directory.
Up to 1.6, QBOOK's own reads could clear the line before DOS saw it.
If you had just put a new disk in, the next thing DOS wrote to it -
GEN's codebook, say - could go down using the old disk's FAT, which
damages the new disk's FAT.  1.7 flushes DOS's buffers and has DOS
look at the drive first, so any pending change is taken up by DOS
in the normal way.  If the BIOS still reports a change during the
timing, the disk really was swapped part way through: GEN and SAMPLE
then stop and write nothing, and tell you to open and close the
drive door, which sets the line again so DOS notices.  If you used
SAMPLE or GEN with 1.6 or earlier on a disk you had just inserted,
run CHKDSK on that disk.

Measuring your machines (please do this before trusting the caps):

    QBOOK SAMPLE A:\386.SMP A:          about 2 minutes
    QBOOK SAMPLE A:\386LONG.SMP A: /R:3000    about 10 minutes

Leave a formatted disk in the drive and don't touch the keyboard.
SAMPLE records 16 s of clock readings, 400 hard-disk accesses if a
disk is fitted, and the floppy revolutions.  It then prints QBOOK's
own verdict on each and writes the raw timings.  These numbers are
never used for a book, so the file is not secret.

5.25" drives: use the same commands, with a formatted disk of the
drive's own density in it (360 KB disk in a 360 KB drive, 1.2 MB in
a 1.2 MB drive).  A 1.2 MB drive normally spins at 360 rpm, which is
166.7 ms a revolution.  That is inside the 150-220 ms band, so it is
assessed like a 3.5" drive.  For B:, give B: instead of A:.

    QBOOK ASSESS 386.SMP

re-scores a SAMPLE file with this version's rules, without touching
any hardware.  It runs under DOS or the gcc build, so older samples
can be re-checked whenever the rules change.

    python3 qbsample.py 386.SMP [--export DIR]

The analyser gives exactly the same verdict as QBOOK ASSESS (it is
the same arithmetic), then adds checks a 286 cannot afford:
  - the same test with predictors of order 1, 2, 4 and 8; if a bigger
    predictor finds much more structure, the source is more
    predictable than QBOOK assumes
  - autocorrelation of the raw intervals
  - compressibility of the errors
  - an order-2 Markov guesser on the errors
--export writes 8-bit error files for NIST's SP 800-90B tool
(ea_non_iid), which really wants about a million samples, so a few
thousand gives an indication only.

Tamper resistance (version 1.6)
-------------------------------
Version 1.6 came from reading the code as someone who wants to alter
a message, a codebook or the program itself.  The weak points found,
and what changed:

1. Every message now carries two independent tags.

   Before: one tag, SHA3-256 under a key from SHAKE256.  That is a
   sound MAC.  HMAC exists to fix length extension in SHA-2, and SHA-3
   does not have that flaw, so HMAC on top of SHA-3 would add
   nothing.  What 1.5 lacked was diversity: everything in QBOOK rested
   on Keccak.

   Now a second tag is added: HMAC-SHA-384 (FIPS 198-1 on FIPS 180-4).
   It is keyed from the page key through SHA-2 alone,
       khm  = HMAC-SHA-384(page key, "QBOOK-HKDF" | header)
       tag2 = HMAC-SHA-384(khm, "QBOOK-HMAC" | header | ciphertext)
   so nothing in it depends on Keccak.  Both tags must match, and DEC
   compares all 80 bytes without stopping at the first difference.  A
   forger now needs a break in SHA-3 and a separate break in SHA-2,
   two unrelated designs.  It costs 48 bytes per message (about 16
   more five-letter groups) and the SHA-384 time shown by TEST.

   What the second tag does not hedge: the keystream is still SHAKE256,
   and the keys came out of a SHAKE pool.  If Keccak failed badly
   enough to expose plaintext, the HMAC would still stop forgery, but
   it could not restore secrecy.

   Messages made by 1.5 (format Q1) are refused with an explanation.
   Decrypt them with 1.5.

2. The book fingerprint now covers every key.

   Before: the fingerprint was a hash of the book ID and a random
   value, stored in the header.  Comparing it proved both copies came
   from the same GEN, but not that they held the same keys.  Someone
   who intercepted the .QBB on its way to Bob could copy its header
   onto a book of their own keys.  The fingerprints would still match,
   and they could then read everything Bob sends and forge anything to
   him.

   Now the fingerprint is SHA3-256 over the header fields both copies
   share and a hash (a "leaf") of every page key.  INFO recomputes it
   from the whole book each time and shows 128 bits as eight groups.
   When a page is burned its slot keeps that one-way leaf instead of
   zeros, so the fingerprint stays checkable for the life of the book.
   The key itself is still destroyed.

   INFO refuses a book whose recomputed fingerprint no longer matches
   the value stored at GEN; that catches damage and careless
   tampering.  A careful attacker would rewrite the stored value too,
   which is why you compare with the other party, not just with the
   book.

   Books made before 1.6 show "Fingerprint: NONE".  They cannot be
   checked; make new ones.  This also closes a trap: a tampered 1.6
   book with its 1.6 marker cleared would otherwise display the
   genuine stored fingerprint.

   The limit: anyone who has read your book can forge messages to you
   with the genuine keys, and no fingerprint can show that.  Keep the
   disk with you.

3. QBOOK.EXE checks itself (the seal).

   QBSEAL appends 88 bytes after the program image, holding its
   SHA3-256 and its SHA-384; DOS never loads them.  GEN, ENC, DEC, WIPE
   and INFO re-hash the program first and refuse to go on if the image
   no longer matches, or if there is no seal.  In testing that caught
   a single flipped bit in the code, data inserted in front of the
   seal as a virus would, and a stripped seal.

   What it cannot do: no program can prove itself honest.  Someone who
   replaces QBOOK.EXE can take the check out, or simply reseal their
   version (a seal is not a signature).  A stealth virus that hides
   its changes from programs reading the file defeats it too.  It is a
   tripwire for damage and viruses, not a defence against a determined
   attacker.  Item 4 is that defence.

4. VERIFY: compare against a hash you got another way.

   QBOOK VERIFY [file] prints the SHA-384 and SHA3-256 of the whole
   file, the same values sha384sum or "certutil -hashfile <file>
   SHA384" give on a modern PC.  It also checks the seal.  QBSEAL /C
   shows the same, so a copy can be checked without running it.
     - Write down the SHA-384 of the QBOOK.EXE you trust, on paper.
     - Check other copies from a machine and boot disk you trust: run
       QBOOK VERIFY B:QBOOK.EXE from your own trusted copy, or
       sha384sum on a modern PC reading the floppy.
     - Read the SHA-384 to the other party when you hand over the
       book.  You should both be running the same bytes.
   VERIFY hashes any file, so check QBSEAL.EXE, qbook.py and qbseal.py
   the same way.  The SHA-384 of this release is under "Files" above,
   but that copy travels with the program, so get it by another route
   too.

5. Each book records which QBOOK.EXE made it.

   GEN stores the first 16 bytes of the program's sealed SHA3-256 in
   the header, where the fingerprint covers it.  INFO shows it, and
   ENC and DEC print a note if the program running now is different.
   Both copies carry it, so Bob's ENC tells him if his program is not
   the one Alice generated the book with.  That is expected after an
   upgrade; otherwise find out why.

6. How QBOOK was started (CHECK).

   When you type QBOOK, DOS looks in the current directory and then
   each PATH directory, and in each one runs QBOOK.COM before
   QBOOK.EXE before QBOOK.BAT.  So a planted QBOOK.COM next to
   QBOOK.EXE, or a QBOOK.BAT in whatever directory you are in, runs
   instead.  It could pass everything on to the real program and keep
   a copy.  GEN, ENC and DEC warn if anything would run in QBOOK's
   place, and if the program that started QBOOK is not a command shell
   (a wrapper).  They also note any resident program sitting on the
   keyboard interrupts; KEYB, which a UK layout needs, will appear
   there legitimately.

   QBOOK CHECK shows the full picture: seal and identity, the chain of
   programs that started it, anything that would run as QBOOK, and
   who owns the timer, keyboard, video, disk and DOS interrupt
   vectors.  Owners are named from DOS's memory chain (DOS 4+ names
   every block; under DOS 3 the name comes from the environment).  A
   keylogger has to hook INT 09 or INT 16, so check every name there
   is one you expect.

   Not yet tested on real DOS: DOSBox keeps its DOS in ROM, so there
   every vector shows "BIOS ROM" and the shell has no name.  Please
   run QBOOK CHECK on your machines.  The limit: a resident program
   loaded before QBOOK can lie to CHECK as well.  When it matters,
   boot from a write-protected floppy with nothing resident.

7. Screen output from qbook.py.

   An authentic message could still contain terminal escape
   sequences, which on a modern terminal can rewrite the screen or
   the window title.  qbook.py now shows control characters as dots.
   QBOOK.EXE already did this on screen, and it warns about ESC
   characters in decrypted files.

Checked, and left as they were:
  - Every part of a message (header, page, length, nonce, ciphertext,
    either tag) is covered by both tags.  Tested by altering each part
    in turn: both QBOOK.EXE and qbook.py refused every time.
  - A failed check never burns the page, so forged junk cannot use up
    a book; the genuine message still decrypts afterwards.
  - A forged length field cannot make DEC allocate memory: messages
    over 16,000 bytes are streamed, and the read stops at the tags.
  - Reflection, replay and wrong-book checks are unchanged since 1.2.
  - The side byte (A or B) is not covered by the fingerprint, because
    it differs between the two copies.  Anyone able to write to your
    book can already read it, but the INFO comparison should still
    show one A and one B.

Why it is post-quantum
----------------------
A quantum computer breaks RSA, Diffie-Hellman and elliptic curves with
Shor's algorithm.  QBOOK contains none of those: the key is exchanged
by handing over a disk, which is the codebook.  The only quantum attack
that applies to symmetric cryptography is Grover's algorithm, which at
best halves the effective key length.  So the 256-bit page keys keep
about 128 bits of security against a quantum attacker, which is the
target NIST sets for its post-quantum standards.

Encryption and key derivation are built on Keccak, the SHA-3
permutation (FIPS 202), the same hash family that NIST's post-quantum
standards ML-KEM, ML-DSA and SLH-DSA are built on.  Authentication
uses both Keccak and SHA-384, so forging a message needs breaks in
both.  Grover's algorithm gives a quantum attacker no shortcut to
forging a 256-bit or 384-bit tag.

To be precise about the term: "post-quantum cryptography" usually
means quantum-resistant public-key algorithms such as ML-KEM.  QBOOK
does not use them.  Because the key travels on a disk, it does not
need them, and that removes the newest, least-tested part of the
problem altogether.

Cryptographic detail
--------------------
  Page key      K, 32 bytes from the codebook, used once.
  Header (32)   "Q2" | bookID[0..7] | page (LE16) | nonce (16) | length (LE32)
  Keys          kenc|kmac = SHAKE256("QBOOK-KDF" | K | header, 64 bytes)
                khm = HMAC-SHA-384(K, "QBOOK-HKDF" | header)
  Keystream     SHAKE256("QBOOK-ENC" | kenc)
  Ciphertext    plaintext XOR keystream
  Tag 1 (32)    SHA3-256("QBOOK-MAC" | kmac | header | ciphertext)
  Tag 2 (48)    HMAC-SHA-384(khm, "QBOOK-HMAC" | header | ciphertext)
  Message       base32( header | ciphertext | tag 1 | tag 2 )

  The order is encrypt-then-MAC.  DEC checks both tags over the whole
  message before it writes a single byte of plaintext.  A message up
  to 16,000 bytes is held in memory, so what is decrypted is exactly
  what was checked.  A larger one is read twice, and both tags are
  checked again on the second read.  SHA3 cannot be length-extended,
  so a keyed prefix makes a sound MAC.  SHA-2 can, which is why tag 2
  is a proper HMAC.  QBOOK TEST runs the FIPS 180-4 SHA-384 vectors
  and RFC 4231 HMAC-SHA-384 cases 1, 2 and 6 (6 uses a key longer
  than the block).

  The page key is enough on its own.  The nonce is there as a
  safeguard: if a book is ever restored from backup and a page gets
  reused, the two messages still get different keystreams.

  Codebook generation absorbs the following into a SHAKE256 pool: the
  8253/8254 PIT counter at 1.19 MHz, latched at every keypress; a
  folded PIT reading from the wait loop; the spin count; BIOS ticks;
  DOS time; and the key codes.  It counts 2 bits per keystroke, and
  auto-repeat earns nothing, so 128 keystrokes are taken as 256 bits.
  With /D, 100 dice rolls give 258 bits that do not depend on
  measuring timing at all.  Each roll is entered through a shuffled
  key map (see TEMPEST above).  GEN rejects the rolls if it sees a run
  of 8 or more identical results, or a face that never appears or
  turns up more than 40 times.  That catches a held-down key.  It
  cannot catch someone typing made-up numbers, so roll real dice.  The
  pool is then squeezed into the book ID, a separate RNG seed for each
  side, and the page keys.

  Codebook file layout: 128-byte header (magic, side, page count,
  book ID, fingerprint, RNG state, entropy record, 1.6 marker, ID of
  the QBOOK.EXE that made it), then one status byte per page, then 32
  bytes per page: the key, or its leaf once the page is burned.
    leaf(p) = SHA3-256("QBOOK-LEAF" | bookID | p | key(p))
    fp      = SHA3-256("QBOOK-FP2" | magic | pages | bookID |
                       header bytes 96-127 | leaf(0) ... leaf(n-1))

Rules QBOOK enforces
--------------------
  - Each page is used once.  ENC burns the page before it writes any
    ciphertext, so a crash cannot cause a page to be reused.
  - DEC refuses a page that is already burned (replay).
  - DEC refuses a message on one of your own sending pages.  That
    stops an attacker bouncing your own message back to you.
  - DEC refuses messages made with a different codebook.
  - DEC refuses a message unless both tags verify.
  - GEN will not overwrite an existing codebook.
  - INFO refuses a book whose fingerprint no longer matches.
  - GEN, ENC, DEC, WIPE and INFO refuse to run from a QBOOK.EXE whose
    seal is missing or broken.

Storing codebooks (version 1.7.2)
---------------------------------
  - Keep each side's book in one place only: a floppy you carry, or a
    private directory on a machine only you use.  One live copy per
    side, always.
  - Never let anything copy a live book behind your back: no backup
    program, sync folder, cloud drive, file history or disk snapshot.
    An old copy brings burned pages back, and with them the keys.
  - If a book is lost or damaged, do not go back to an older copy.
    Make a new book and hand it over in person.
  - A locked copy (.LKA/.LKB) is a copy.  Once the other party has
    unlocked theirs and both fingerprints match, wipe the locked file
    and the shares; otherwise an old locked copy brings burned pages
    back, exactly as an unlocked one would.
  - Transfers: if copying the .QBB to the other party's disk fails
    part way, wipe the partial copy and copy again from your own
    disk.  Check the fingerprints with INFO afterwards, as always.
  - Run one QBOOK at a time per book.  QBOOK opens a book for itself
    alone (DOS sharing modes, enforced when SHARE is loaded, as under
    Windows or on a network drive; file locks in qbook.py), and says
    so if another program has it open.  On plain DOS without SHARE
    nothing can enforce this, so it is up to you.  On Windows,
    qbook.py's INFO takes the same exclusive lock as ENC and DEC
    (Windows offers it no shared lock).  The lock does not wait: a
    second qbook.py on the same book, INFO included, refuses with
    "in use by another program" until the first has finished.
  - If QBOOK is stopped abnormally (power cut, reset, Ctrl-Alt-Del)
    during DEC, an incomplete plaintext file may be left under the
    output name you gave.  QBOOK WIPE it.  The same can happen with
    an incomplete ciphertext file during ENC; delete it and send
    again.
  - Wiping removes a file and overwrites what DOS says are its
    sectors.  That is not verified physical erasure: on flash media
    (CF, SD, USB sticks, SSDs), compressed drives and network drives,
    old data can survive.  See "Honest limitations".
  - qbook.py makes books and outputs readable by their owner only on
    Linux and macOS.  On Windows that setting has no effect: keep
    books in a folder whose access controls you have checked.

Interrupted updates.  Using a page writes three things in turn: the
page's status byte (now "used"), its key slot (now the one-way hash),
and the header (the random generator's new state).  DOS cannot make
the three one atomic step, so the order is chosen to fail safe.  If
the power goes after the status byte but before the key slot, the
page is already marked used, so it can never be used again; but its
key is still on the disk, and INFO's fingerprint check fails because
the slot does not hold what a used page should.  That is the signal:
QBOOK INFO says the book is altered or damaged, and you should stop
using it and make a new one.  The window is the second or so it takes
to write one floppy sector.  An interruption before the status byte
changes nothing; one after the key slot leaves only an older random
generator state, which is harmless because fresh timer readings are
mixed in every time.

So the fingerprint is the same before and after a complete update: a
used page counts by its one-way hash either way.  A match therefore
cannot show that nothing changed; it shows the book is consistent.
If ENC or DEC cannot finish an update, it stops and tells you to run
INFO before using the book again:
  - Fingerprint matches: the book is consistent and safe to use.  The
    page may or may not now be marked used.  After ENC that does not
    matter, as the next ENC takes the next free page.  After DEC, if
    the message is now refused as a replay, ask for it to be sent
    again.
  - Fingerprint does not match: the update stopped half way.  Do not
    use the book again; make a new one.
  - INFO cannot finish (it says it cannot read or check the book, or
    exits with code 3): treat the book as unusable and make a new
    one.  You may try INFO once more on another drive or after
    cleaning the drive heads, but do not use the book for ENC or DEC
    until INFO completes and the fingerprint matches, and never fall
    back to an older copy.

Honest limitations
------------------
  Burned pages.  When a page is used, its key is overwritten with a
  one-way hash of itself (zeros in books made before 1.6), so someone
  who later takes your book cannot read old traffic.
  That only holds if no other copy of the book exists, so destroy the
  transfer disk and any backups.  On a floppy or a real hard disk DOS
  rewrites the file in place, and QBOOK forces each burn out to the
  disk, so the overwrite does reach it.
  On a CF card, SD card, SSD or USB stick, wear levelling means the
  old sectors may survive.

  No passphrase.  The codebook is protected only by keeping the disk
  safe.  Anyone who copies your book can read future messages to you
  and can forge messages as the other party.  Keep it on a floppy you
  carry with you, not on the shared hard disk.

  TEMPEST: see the section above.  In short, the keyboard leaks and
  no software can stop that.  /S makes what leaks meaningless on its
  own, at a large cost in typing time.

  Entropy under emulation.  DOSBox, PCem, 86Box, v86 and similar
  emulators may give a coarse or predictable PIT reading.  Generate
  books on real hardware, or use /D with real dice.

  Metadata.  The book ID prefix, the page number and the message
  length are sent in clear.  Someone watching can tell which book is
  in use, roughly how many messages have been sent, and how long they
  are.  If length matters, pad your messages.

  Capacity.  Each book carries pages/2 messages in each direction.
  When it runs out, make a new one and hand it over in person.

  DOS has no memory protection, so a TSR could watch you type, and
  could lie to QBOOK CHECK too.  Use a clean boot disk when it
  matters.  QBOOK clears its own key and plaintext buffers once it has
  finished with them, but it cannot clear copies that DOS or another
  program made.

  This code has not been through an independent audit.  The shipped
  QBOOK.EXE was compiled with Turbo C 2.01 and run under the emu2 DOS
  emulator.  For 1.6: SHA-384 and HMAC-SHA-384 were checked against
  Python's hashlib and hmac for every message length from 0 to 600
  bytes and every seventh key length from 0 to 300.  Messages went
  between QBOOK.EXE, the gcc build and qbook.py in every direction,
  including 30,000- and 40,000-byte ones (the two-read path).  Books
  were made by both and checked by both.  Tampered programs were
  refused under DOS.  QBSEAL.EXE sealed the shipped QBOOK.EXE under
  DOS; its seal is byte-identical to qbseal.py's, and both QBSEAL /C
  and QBOOK caught a single flipped bit.  CHECK, the shadowing
  warnings and the "made by a different QBOOK.EXE" note were tried in
  DOSBox and emu2, not yet on real DOS.  It passes the FIPS 202 SHA-3
  known-answer tests (QBOOK TEST), and it was checked against the
  independent Python version in both directions.  That includes
  message sizes of 0, 135-137 (the sponge-rate edge), 511-513 (the
  buffer edge) and 70,000 bytes (past 64 KB), plus tampering, replay,
  reflection, wrong-book, truncation and hand-transcription tests.

  Hardware entropy was tested on Linux stand-ins (real sleep jitter,
  a perfectly regular "drive", synthetic noise and beat files) and
  on real SAMPLE files from a 486 and a 286 (see "Hardware entropy"
  for the figures).  QBOOK ASSESS in the DOS build, the gcc build,
  and qbsample.py give identical figures on both real files and the
  synthetic ones.  SAMPLE itself ran on both real machines, so the
  timer, RTC and BIOS disk code work on real 286 and 486 hardware,
  and the 1.5 disk walk reached the platters on both (audibly).  In
  DOSBox, GEN refused as it should; on the gcc build, /X worked and
  INFO showed the record.  GEN with 1.6 made a book on the real 486
  (hardware leg and 100 dice rolls), and messages went from the 486
  to the 286 and back on real hardware.  Still wanted: a 360 KB 5.25"
  drive (300 rpm) and a 386.

  For 1.7: /S was driven under emu2 by a script that read the grid off
  the emulated screen and pressed whatever key it showed.  A message
  using both pages, new lines, punctuation and a deletion went
  through ENC /S and decrypted exactly in qbook.py.  360 presses of
  the same letter used all 36 keys with a chi-squared of 29.0 on 35
  degrees of freedom (anything from about 20 to 53 is normal), and
  the same key came up twice running 8 times against 10 expected.
  Keys outside the 36 were ignored, a shifted letter was accepted,
  and Esc while typing or at the final prompt left no output file
  and no page used.  In DOSBox at 3000 cycles (286-class), the text
  and /V grids drew correctly, a key's redraw finished within about
  half a second, and idle blanking came back with a fresh grid.
  The disk-change handling ran in DOSBox, where SAMPLE and GEN on a
  floppy image behaved as before.  An emulated drive never reports
  a disk change, so the refusal path has not been seen to trigger;
  the logic was checked by reading it.

  For 1.7.1 (fixes from an outside review of 1.6):
    - GEN creates both codebook files exclusively (DOS function 5Bh;
      O_EXCL in the gcc build and qbook.py), so a file that appears
      between the first check and the write is never overwritten,
      and a failed GEN removes only a file it created itself.
      qbook.py also makes its books readable by the owner only.
    - qbook.py ENC now refuses, like QBOOK.EXE, when the output or
      input is the codebook, or the output is the input.  Before, it
      could write the ciphertext over the book it had just burned.
    - The fingerprint write in GEN checks its seeks.
    - When DEC cannot finish writing its output, it now says whether
      the partial plaintext was really wiped, instead of always
      claiming so.  If there is no room to wipe out to the end of the
      last cluster, WIPE now falls back to overwriting the file's own
      length rather than giving up.
    - WIPE /F no longer deletes an existing QBFILL.$$$ that it did
      not make; it stops and asks you to check it.  It also warns if
      it cannot delete its own filler file afterwards, which would
      leave the drive full.
  Tested: exclusive creation refused an existing name under emu2 and
  on Linux, with the existing file left untouched; DEC into a full
  disk under emu2 and on Linux reported the wipe truthfully; WIPE /F
  filled and cleared a small RAM disk under emu2 and left a planted
  QBFILL.$$$ alone; ENC, DEC and GEN round trips between QBOOK.EXE,
  the gcc build and qbook.py still pass.

  For 1.7.2 (a second review, of the 1.7.1 source):
    - Every write to a codebook is checked as it happens, including
      each seek, the DOS commit (with a fallback for DOS before 3.3,
      which has no commit call) and closing the file.  ENC and DEC
      close the book straight after using a page and refuse to go on
      if any of that failed, telling you to set the book aside.
    - Books are opened for one program at a time (sharing modes on
      DOS, file locks in the gcc build and qbook.py).  A book still
      carrying an all-zero fingerprint (interrupted GEN), an odd page
      count, or a page status other than "unused" or "used" is
      refused, and INFO fails with exit code 3 if it cannot read the
      whole book, rather than printing figures it could not check.
    - ENC: the input's size is checked properly and must not change
      while it is read; the output must be a new file (or a device,
      in which case the input is kept); nothing is written after a
      read error, and the incomplete output is deleted.  The input is
      wiped only after the output has been committed and closed.
    - DEC writes only to a new file, created exclusively, and checks
      its second reading of a large message from the start.
    - WIPE checks every seek and size, falls back to the file's own
      length only when the failure was past the end of the file, and
      puts a read-only attribute back if it has to give up.  WIPE /F
      reports INCOMPLETE unless the drive really ended up full.
    - Deleted characters in typed messages are cleared at once, and
      the whole 16,000-byte buffer is cleared on every exit.  GEN
      clears all its working state on every exit, and reports any
      partial file it could not wipe.
    - qbook.py: books are validated in full and locked; outputs are
      reserved (new, owner-only) before a page is used; failures go
      to stderr with distinct exit codes (see its header); cleanup
      never hides the original error.
  Tested: round trips between QBOOK.EXE (emu2 and DOSBox), the gcc
  build and qbook.py; refusals for an existing output, a locked
  book, a damaged status byte, an interrupted GEN and an odd page
  count; ENC to a device kept its input; WIPE of a read-only file;
  DEC into a full disk; WIPE /F of a real FAT floppy image in DOSBox
  (complete) and of a RAM disk on Linux (complete); and, in
  qbook.py, injected failures of the book update and of the output
  write, each giving the right exit code and leaving no output.  Not
  tested: an actual power cut part way through a page update.

  For 1.7.3 (the same review, on 1.7.2):
    - The recovery advice after a failed update was wrong.  It said
      a matching fingerprint meant nothing had changed, but a
      complete update leaves the fingerprint as it was (the reviewer
      saw exactly that in DOSBox).  ENC, DEC, qbook.py and this file
      now say what a match and a mismatch really mean (see
      "Interrupted updates").
    - qbook.py on Windows: INFO now locks the book too, so it cannot
      read one part way through another program's update.
    - The README now says that an abnormal stop during DEC or ENC can
      leave an incomplete output file under the name you gave.
  Tested: a gcc test build (-DQBOOK_TEST) has a switch,
  QBOOK_TEST_BURN, that makes an update fail either after the status
  byte or after a complete write.  The first gave a fingerprint
  mismatch in INFO (exit code 2); the second a match, with the page
  counted as used, and DEC then refused the message as a replay, as
  the new advice says.  Windows locking in qbook.py was checked with a
  simulated msvcrt on Linux, not on Windows.

  For 1.7.4 (the review's last corrections, on 1.7.3):
    - qbook.py DEC now scrubs a partial plaintext file even when
      closing it also fails, and reports the write error first.  The
      reviewer had seen two bytes left behind.
    - qbook.py ENC and DEC: if closing the codebook fails after a
      page is used, they remove the reserved output and exit with
      code 3 (uncertain update), not 1.
    - qbook.py: if a new output file is created but cannot then be
      opened as a Python file, the descriptor is closed and the empty
      file removed.
    - QBOOK ENC keeps the input file, rather than wiping it, if
      closing it reports an error.
    - The update-test switch is only in gcc builds made with
      -DQBOOK_TEST, never in QBOOK.EXE or a normal gcc build.
    - The README now says what to do if INFO itself cannot finish,
      that qbook.py's Windows lock refuses rather than waits, and
      that the supplied programs need a 286.
  Tested by injecting each failure into qbook.py: the write-then-
  close error left no file and exited 4; a codebook close error
  after use left no output and exited 3, for ENC and for DEC; an
  fdopen failure left no file and no open descriptor.  The reviewer
  reports the Windows locking working on real Windows.

  For 1.7.5 (qbook.py only; QBOOK.EXE unchanged from 1.7.4): when the
  codebook update and then closing the book both fail, the update
  error is now the one reported, with exit code 3, instead of being
  masked by the close error (exit code 1).  If an empty reserved
  output file cannot be removed during that cleanup, qbook.py now says
  so.  Both were found by the reviewer's double-fault tests and
  checked here by injecting the same faults into ENC and DEC.

  For 1.7.6: TEST gained two known-answer tests, for absorbing and
  for squeezing the sponge in several calls across its 136-byte rate
  boundary.  QBOOK uses both paths for every message (the keystream
  comes out 512 bytes at a time and the MAC takes the ciphertext in
  the same pieces), and nothing in the old self-test covered the
  squeeze path beyond the first block.  This is where hand-written
  Keccak code goes wrong: CVE-2022-37454, in the SHA-3 reference
  code, was a bug in exactly that bookkeeping.
  For 1.8: LOCK, UNLOCK, SPLIT and JOIN.  QBOOK's code passed 64 KB,
  so it is now built in the medium memory model; every earlier command
  was re-run afterwards (self-tests, GEN, ENC, DEC with /S, WIPE,
  WIPE /F, INFO, CHECK, VERIFY, SAMPLE) and the program seal still
  verifies.
  Tested: lock and unlock gave back byte-identical books under emu2
  and on Linux, and in all four cross directions (QBOOK.EXE locks and
  qbook.py unlocks, and the reverse) with the same passphrase; a wrong
  passphrase wrote nothing, raised the recorded count and exited
  non-zero; a correct one cleared the count; INFO reported a locked
  file's settings without the passphrase; a write-protected container
  was refused by both programs; split and join round-tripped a plain
  book and a locked one, in both cross directions; a share with one
  bit changed was named as the damaged one; mismatched and duplicate
  shares were refused; and a generated passphrase was accepted back.
  Found by that cross-testing: qbook.py was using the message
  keystream label instead of the lock one.  Both tags verified anyway,
  because they cover the ciphertext, and the file then decrypted to
  rubbish.  Also found: qbook.py looked only for upper-case .QBA and
  .LKA names, so books written under DOS and copied to Linux, which
  arrive in lower case, were reported missing.  Both fixed.
  Not tested: real Windows.

  For 1.8.1: LOCK and UNLOCK now show progress.  Real machines gave the
  first figures: 45 s on a 486DX2/66 and 18.5 minutes to unlock the
  same file on a 286SX.  The 486 figure should have been 30, and
  finding out why turned up a bug: the calibration timed a fixed 128
  mixes, which on a 486 can finish inside one 55 ms clock tick, so it
  divided by a clamped tick count and overstated the machine by half.
  It now starts on a tick edge and measures until six ticks have
  passed, and prints what it predicts for this machine and for a 286.
  Also fixed: the bar's own time estimate divided elapsed ticks by the
  percentage before multiplying, so it read "about 0 s left" for most
  of a stage; and the PBKDF2 bar restarted half way, because 64 bytes
  of output is two blocks of 48 and the count was per block.
  qbook.py now shows the same progress for the mixing stage: a file
  locked on a fast machine can ask for a thousand passes, which is
  minutes of pure Python.
  Tested: bars, estimates and Ctrl-C under emu2 and on Linux, with
  byte-identical lock/unlock round trips afterwards.

  For 1.8.2: ENC with a typed message (ENC book - outfile) failed with
  "Cannot create outfile" after the message had been typed, while the
  same command with an input file worked.  The cause was the near heap.
  QBOOK keeps all its data in one 64 KB segment; the static data and
  the stack take about 55 KB of it, leaving roughly 16 KB of heap, and
  the buffer for a typed message is 16000 bytes.  After that malloc
  there were 16 bytes left.  DOS gave out the file handle quite happily
  and then the C library could not build a stream on top of it, so the
  open failed at the last step.  ENC and DEC now create their output
  file before the big allocation, while the heap is still free, and
  give it a buffer from static memory.  Two things fall out of that:
  ENC says that a name is unusable before you type the message rather
  than after, and DEC creates an empty output earlier, which every
  refusal removes again (no plaintext is written until the tags verify
  and the page is burned).
  DEC was within 74 bytes of the same failure for a message near its
  16000-byte limit, and happened to scrape through.
  Tested: typed messages of 11 and 2024 characters, with /S and
  without, to a file and to NUL; an existing output name refused
  before typing; Esc while typing leaving no file; DEC at 100, 14000,
  15950, 16000, 16001 and 30000 bytes, all byte-identical; screen-only
  DEC; and replay, authentication-failure and damaged-message refusals
  all leaving no file behind and not burning the page.

  For 1.8.3: the 1.8.2 fix traded one failure for another.  Opening the
  output first takes a few hundred bytes of the near heap for the file
  stream, which left slightly under 16000 for the typed-message buffer,
  so ENC then stopped with "Not enough memory" instead.  The two cannot
  both live in a 16 KB heap whichever order they are done in, so the
  message buffer has been moved out of the 64 KB data segment into far
  memory, where there is room for it on any machine that can run QBOOK
  at all.  DEC's message buffer moved with it, which also restores its
  faster single-pass path for messages near 16000 bytes.
  That made the display code handle far pointers: count_lines,
  line_start, line_end, view_text, editor_rows and the /S review screen
  now take them, and view_text copies each row into a near buffer
  because the low-level screen writer still wants one.  Turbo C's
  "suspicious pointer conversion" warnings were worth heeding here, and
  the build is back to none.
  Tested: typed messages plain, with /N and with /S; 12, 898, 3000 and
  16000 bytes (the last through redirected input), all byte-identical,
  with 16001 refused and no file left; a 30-line typed message through
  the scrolling editor; the full-screen and /L viewers paging through
  30 lines; DEC to a file at 15990, 16000 and 16001 bytes; ENC from a
  file; LOCK and UNLOCK byte-identical; and the self-tests and program
  seal.

  Tested: changing one character of the squeeze boundary check, so
  that it reads the capacity instead of permuting, leaves every
  earlier self-test passing (SHAKE256('', 32) fits in one block) and
  is caught only by the new test.  Separately, QBOOK's sponge was
  compiled with a true 16-bit int and compared with Python's hashlib
  over: single-shot SHA3-256 at every length to 2048; multi-call
  absorb at those lengths with random splits; absorb split at every
  offset of every length from 130 to 290; 80 KB of SHAKE256 squeezed
  in random pieces; and squeeze split at every offset of 410 bytes.
  All 36,000-odd cases matched.  Messages of 0 to 40000 bytes,
  including every rate and chunk boundary, went both ways between
  QBOOK.EXE and qbook.py.

  The wiping was checked in two ways.  A system-call trace of the
  Linux build shows the exact sequence: three full-cluster passes,
  each flushed to disk, then rename, truncate and delete.  Under emu2
  the DOS build was tested with wildcards, the confirmation prompt,
  typed entry with backspace and Esc, the screen pager, and filling
  free space until the disk was full.  Two things were not checked
  directly.  First, the raw sectors of a real FAT disk: emu2 runs on
  the Linux filesystem, so that needs real hardware or DOSBox and a
  disk editor.  Second, the read-only path: the test sandbox runs as
  root, so the read-only bit never got in the way.


Licence
-------
Copyright (C) 2026 qbook67.

QBOOK is free software: you may redistribute it and modify it under the
terms of the GNU General Public License as published by the Free
Software Foundation, either version 3 of that licence (COPYING.TXT) or,
at your option, any later version.  It is distributed in the hope that
it will be useful, but WITH NO WARRANTY WHATSOEVER, and in particular
with no warranty that it is fit to protect anything you care about.
See COPYING.TXT for the details.

Additional terms apply under section 7 of that licence, set out in full
in LICENSE.TXT:

  - the origin of this software must not be misrepresented;
  - a modified version must be marked as different from the original,
    and must not be called QBOOK;
  - the author attribution and the security notices in this file must
    be preserved.

Those terms exist for one reason.  QBOOK.EXE seals its own image and
publishes its SHA-384, so that you can tell whether the copy you are
running is the copy that was published.  A modified build still calling
itself QBOOK would make that check meaningless: someone comparing
hashes would find a mismatch and have no way to tell an improvement
from an attack.  Fork it, fix it and publish it by all means - give it
a name of its own when you do.
