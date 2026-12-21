#!/usr/bin/env python3
"""qbsample.py - analyse a QBOOK SAMPLE file (raw hardware timings).

  python3 qbsample.py MACHINE.SMP [--export DIR]

For each source (clock, hard disk, floppy) it repeats exactly the
assessment QBOOK 1.5 makes on the PC (QBOOK ASSESS gives the same
figures), then adds diagnostics a 286 cannot afford.

QBOOK's method: fit a linear predictor (each interval from the previous
four, plus a constant) by least squares on the first half of the run, and
credit only the second half's prediction errors.  Credit is the
most-common-value min-entropy bound (SP 800-90B 6.3.1) of those errors in
whole timer ticks, capped per sample, and given only if the median
interval is physically plausible, the errors spread at least 4 ticks, no
21 identical errors repeat, and their lag-1 autocorrelation is within
+/-0.35.

The extra diagnostics: the same test with predictors of order 1, 2, 4 and
8 (if a bigger predictor finds much more structure, the source is more
predictable than QBOOK assumes), autocorrelation, compressibility, and an
order-2 Markov guesser on the errors.

--export writes each error stream as 8-bit symbols for NIST's
SP 800-90B tool (github.com/usnistgov/SP800-90B_EntropyAssessment):
    ea_non_iid -v floppy.bin 8
That tool wants about a million samples, so treat its results on a few
hundred samples as indicative only.

Copyright (C) 2026 qbook67
SPDX-License-Identifier: GPL-3.0-or-later

Free software under the GNU General Public License, version 3 or later,
with additional terms under section 7 of that licence: the origin of this
software must not be misrepresented, a modified version must be marked as
different and must not be called QBOOK, and the author attribution and
security notices in README.TXT must be preserved.  See LICENSE and
LICENSE-ADDITIONAL.txt.  There is NO WARRANTY.
"""
import bz2, math, os, sys
from collections import Counter

UNITS = 1193182.0
CAPS = {"floppy": (2.0, 0.0), "disk": (1.0, 100.0), "clock": (0.0, 0.0)}
ARP, MINSD, MAXAC = 4, 4.0, 0.35
BANDS = {"floppy": (150000, 220000), "disk": (3000, 250000), "clock": (0, 1e12)}  # median interval, us


def load(path):
    src, cur, meta = {}, None, {}
    for line in open(path, encoding="latin-1"):
        w = line.split()
        if not w:
            continue
        if w[0] in ("CLOCK", "DISK", "FLOPPY"):
            cur = w[0].lower()
            src[cur] = []
            continue
        if w[0] == "END":
            break
        if w[0].isdigit() and cur:
            src[cur].append(int(w[0]))
        elif not w[0].isdigit():
            meta[w[0]] = " ".join(w[1:])
    return meta, src


def mcv(res):
    m = len(res)
    p = Counter(res).most_common(1)[0][1] / m
    pu = min(1.0, p + 2.576 * math.sqrt(p * (1 - p) / (m - 1)))
    return max(0.0, -math.log2(pu))


def maxrun(res):
    best = run = 1
    for a, b in zip(res, res[1:]):
        run = run + 1 if a == b else 1
        best = max(best, run)
    return best


def autocorr(x, lag):
    n = len(x) - lag
    if n < 3:
        return 0.0
    mx = sum(x) / len(x)
    num = sum((x[i] - mx) * (x[i + lag] - mx) for i in range(n))
    den = sum((v - mx) ** 2 for v in x) or 1
    return num / den


def predictor_hits(res, order=2):
    """Fraction of residuals predicted exactly by the most frequent
    successor of the previous `order` residuals, learned as it goes (an
    online Markov predictor, in the spirit of SP 800-90B 6.3.9-6.3.10)."""
    table, hits, tries = {}, 0, 0
    for i in range(order, len(res)):
        ctx = tuple(res[i - order:i])
        if ctx in table:
            tries += 1
            if table[ctx].most_common(1)[0][0] == res[i]:
                hits += 1
        table.setdefault(ctx, Counter())[res[i]] += 1
    return hits, tries


def solve(A, b):
    """Gaussian elimination with partial pivoting, as QBOOK.C solve5()."""
    k = len(b)
    A = [row[:] for row in A]
    b = b[:]
    for i in range(k):
        p = max(range(i, k), key=lambda r: abs(A[r][i]))
        if abs(A[p][i]) < 1e-9:
            return None
        A[i], A[p] = A[p], A[i]
        b[i], b[p] = b[p], b[i]
        for r in range(i + 1, k):
            f = A[r][i] / A[i][i]
            for j in range(i, k):
                A[r][j] -= f * A[i][j]
            b[r] -= f * b[i]
    for i in range(k - 1, -1, -1):
        for j in range(i + 1, k):
            b[i] -= A[i][j] * b[j]
        b[i] /= A[i][i]
    return b


def predict_errors(iv, order):
    """Fit on the first half of the intervals, return the second half's
    prediction errors rounded to whole ticks (QBOOK.C hw_assess)."""
    half = len(iv) // 2
    c = sum(iv[:half]) / half
    k = order + 1
    A = [[0.0] * k for _ in range(k)]
    b = [0.0] * k
    for j in range(order, half):
        x = [iv[j - 1 - q] - c for q in range(order)] + [1.0]
        y = iv[j] - c
        for q in range(k):
            for r in range(k):
                A[q][r] += x[q] * x[r]
            b[q] += x[q] * y
    coef = solve(A, b) or [0.0] * k
    errs = []
    for j in range(half, len(iv)):
        e = iv[j] - c - coef[order]
        for q in range(order):
            e -= coef[q] * (iv[j - 1 - q] - c)
        errs.append(math.floor(e + 0.5))
    return errs


def stats(errs):
    m = len(errs)
    mean = sum(errs) / m
    den = sum((v - mean) ** 2 for v in errs)
    num = sum((errs[i] - mean) * (errs[i + 1] - mean) for i in range(m - 1))
    return math.sqrt(den / m), (num / den if den else 0.0)


def analyse(name, ts, wrap16=False):
    if wrap16:      # the clock: cumulative ticks from 16-bit readings, first 4000, as QBOOK
        ts = ts[:4000]
        acc, cum = 0, [0]
        for a, b in zip(ts, ts[1:]):
            acc += (b - a) & 0xFFFF
            cum.append(acc)
        ts = cum
    iv = [(b - a) & 0xFFFFFFFF for a, b in zip(ts, ts[1:])]
    if len(ts) < 30:
        print(f"\n== {name}: {len(ts)} samples - too few to analyse")
        return None
    errs = predict_errors(iv, ARP)
    m = len(errs)
    sd, ac1 = stats(errs)
    h = mcv(errs)
    run = maxrun(errs)
    cap, permin = CAPS[name]
    minutes = (ts[-1] - ts[0]) / UNITS / 60
    mean = sum(iv) / len(iv)
    isd = math.sqrt(sum((v - mean) ** 2 for v in iv) / len(iv))
    med_us = sorted(iv)[len(iv) // 2] / UNITS * 1e6
    lo, hi = BANDS[name]
    why = None
    if med_us < lo:
        why = "too fast for a mechanical disk (drive cache, or emulator)"
    elif med_us > hi:
        why = "too slow for a mechanical disk (emulator?)"
    elif run >= 21:
        why = "identical timings repeat (stuck, or an emulator)"
    elif sd < MINSD:
        why = "too regular: the timings are predictable"
    elif abs(ac1) > MAXAC:
        why = "timings follow a pattern (predictable)"
    credit = 0.0 if why else min(h, cap) * m
    if permin:
        credit = min(credit, permin * minutes)

    print(f"\n== {name}: {len(ts)} samples over {minutes*60:.1f} s")
    extra = f" ({60e6/(mean/UNITS*1e6):.2f} rpm)" if name == "floppy" else ""
    print(f"  interval     mean {mean/UNITS*1e6:10.1f} us{extra}, median {med_us:.1f} us, "
          f"sd {isd:.1f} ticks, lag1 {autocorr(iv,1):+.2f}")
    print(f"  QBOOK test   {m} errors after AR({ARP}): sd {sd:.1f} ticks ({sd/UNITS*1e6:.2f} us), "
          f"ac {ac1:+.2f}, run {run}, MCV {h:.2f} bits")
    if name != "clock":
        print(f"  QBOOK credit {credit:.0f} bits" + (f"  - no credit: {why}" if why else
              f"  ({min(h, cap):.2f} bits x {m}" + (f", ceiling {permin*minutes:.0f}" if permin else "") + ")"))
    else:
        print(f"  QBOOK credit never (clock is mixed in uncredited)" + (f"; {why}" if why else ""))
    sweep = []
    for order in (1, 2, 4, 8):
        e = predict_errors(iv, order)
        s_, a_ = stats(e)
        sweep.append(f"AR{order} sd {s_:.1f} ac {a_:+.2f} H {mcv(e):.2f}")
    print("  order sweep  " + "; ".join(sweep[:2]))
    print("               " + "; ".join(sweep[2:]))
    raw = b"".join((r & 0xFFFFFFFF).to_bytes(4, "little") for r in errs)
    comp = len(bz2.compress(raw)) / len(raw)
    print(f"  bz2          error stream compresses to {comp*100:.0f}% (lower = more structure)")
    hits, tries = predictor_hits(errs)
    if tries:
        print(f"  Markov       order-2 guessed {hits}/{tries} ({100*hits/tries:.1f}%) exactly; "
              f"MCV would expect about {100*2**-h:.1f}%")
    return errs


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    meta, src = load(sys.argv[1])
    print(f"{sys.argv[1]}: BIOS date {meta.get('BIOSDATE', '?')}")
    out = sys.argv[sys.argv.index("--export") + 1] if "--export" in sys.argv else None
    if out:
        os.makedirs(out, exist_ok=True)
    for name, wrap in (("clock", True), ("disk", False), ("floppy", False)):
        ts = src.get(name, [])
        if not ts:
            print(f"\n== {name}: none recorded")
            continue
        res = analyse(name, ts, wrap)
        if res and out:
            with open(os.path.join(out, name + ".bin"), "wb") as f:
                f.write(bytes(r & 0xFF for r in res))


if __name__ == "__main__":
    main()
