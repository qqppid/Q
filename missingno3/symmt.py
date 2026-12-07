"""Symbolic MT19937 over GF(2): each 32-bit word is 32 'forms'.
A form is a python int: bits 0..NV-1 = coeff of variable i, bit NV = constant term.
Variables = seed words 1..623 (word 0 is the known constant 0x80000000)."""

N = 624
M = 397
MAG = 0x9908b0df
UP = 0x80000000
LOW = 0x7fffffff

NV = 623 * 32          # 19936 variables
CONST = 1 << NV        # constant-term bit

def var(word, bit):
    # word in 1..623, bit in 0..31
    return 1 << ((word - 1) * 32 + bit)

def seed_word_forms(word):
    if word == 0:
        v = 0x80000000
        return [CONST if (v >> b) & 1 else 0 for b in range(32)]
    return [var(word, b) for b in range(32)]

def temper_forms(wf):
    # wf: list of 32 forms (a raw word). Apply MT tempering linearly.
    y = list(wf)
    # y ^= y >> 11
    y = [y[b] ^ (y[b + 11] if b + 11 < 32 else 0) for b in range(32)]
    # y ^= (y << 7) & 0x9d2c5680
    mask = 0x9d2c5680
    y = [y[b] ^ ((y[b - 7] if (b - 7) >= 0 and (mask >> b) & 1 else 0)) for b in range(32)]
    # y ^= (y << 15) & 0xefc60000
    mask = 0xefc60000
    y = [y[b] ^ ((y[b - 15] if (b - 15) >= 0 and (mask >> b) & 1 else 0)) for b in range(32)]
    # y ^= y >> 18
    y = [y[b] ^ (y[b + 18] if b + 18 < 32 else 0) for b in range(32)]
    return y


class SymMT:
    def __init__(self):
        self.mt = [seed_word_forms(i) for i in range(N)]
        self.block = -1   # not yet twisted; python seeds with index=624 -> first access twists

    def twist(self):
        mt = self.mt
        for i in range(N):
            ip1 = mt[(i + 1) % N]
            im = mt[(i + 397) % N]
            cur = mt[i]
            # y bits: bit31 = cur[31]; bit b(0..30) = ip1[b]
            # yshift = y>>1 : bit b(0..30) = y[b+1]; bit31 = 0
            new = [0] * 32
            for b in range(31):          # b = 0..30
                src = ip1[b + 1] if (b + 1) <= 30 else cur[31]
                new[b] = im[b] ^ src
            new[31] = im[31]
            low1 = ip1[0]                 # y & 1
            if low1:
                for b in range(32):
                    if (MAG >> b) & 1:
                        new[b] ^= low1
            mt[i] = new
        self.block += 1

    def forms_for_abs(self, abs_indices):
        """Return dict abs_index -> (raw_forms, tempered_forms) for the given indices.
        abs_indices: iterable of ints. We process blocks in order up to max needed."""
        want = sorted(set(abs_indices))
        res = {}
        if not want:
            return res
        maxblk = want[-1] // N
        wi = 0
        for blk in range(0, maxblk + 1):
            self.twist()
            base = blk * N
            # collect wanted in this block
            while wi < len(want) and want[wi] < base + N:
                a = want[wi]
                pos = a - base
                raw = self.mt[pos]
                res[a] = raw
                wi += 1
        return res
