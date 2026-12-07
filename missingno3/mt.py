"""Pure-python MT19937 matching CPython's random module (temper + twist)."""

N = 624
MATRIX_A = 0x9908b0df
UPPER = 0x80000000
LOWER = 0x7fffffff


def temper(y):
    y ^= (y >> 11)
    y ^= (y << 7) & 0x9d2c5680
    y ^= (y << 15) & 0xefc60000
    y ^= (y >> 18)
    return y & 0xffffffff


def untemper(y):
    # invert temper
    y ^= y >> 18
    y ^= (y << 15) & 0xefc60000
    # invert y ^= (y<<7)&0x9d2c5680
    for _ in range(5):  # enough iterations to settle
        y ^= (y << 7) & 0x9d2c5680
    # Actually do it bitwise properly below
    return y


def _untemper_shift_left(y, shift, mask):
    x = 0
    for i in range(32):
        if i < shift:
            bit = (y >> i) & 1
        else:
            bit = ((y >> i) & 1) ^ ((x >> (i - shift)) & 1 if (mask >> i) & 1 else 0)
        x |= (bit << i)
    return x & 0xffffffff


def _untemper_shift_right(y, shift):
    x = 0
    for i in range(31, -1, -1):
        if i >= 32 - shift:
            bit = (y >> i) & 1
        else:
            bit = ((y >> i) & 1) ^ ((x >> (i + shift)) & 1)
        x |= (bit << i)
    return x & 0xffffffff


def untemper(y):
    y = _untemper_shift_right(y, 18)
    y = _untemper_shift_left(y, 15, 0xefc60000)
    y = _untemper_shift_left(y, 7, 0x9d2c5680)
    y = _untemper_shift_right(y, 11)
    return y & 0xffffffff


class MT:
    def __init__(self, state624, index=0):
        assert len(state624) == 624
        self.mt = list(state624)
        self.index = index

    @classmethod
    def from_python_getstate(cls, st):
        # st is tuple of 625: 624 state + index
        return cls(list(st[:624]), st[624])

    def twist(self):
        mt = self.mt
        for i in range(N):
            y = (mt[i] & UPPER) | (mt[(i + 1) % N] & LOWER)
            mt[i] = mt[(i + 397) % N] ^ (y >> 1)
            if y & 1:
                mt[i] ^= MATRIX_A
        self.index = 0

    def next32(self):
        if self.index >= N:
            self.twist()
        y = self.mt[self.index]
        self.index += 1
        return temper(y)


class StreamMT:
    """MT viewed as an infinite forward output stream (post-twist outputs).
    Index 0 = first output after seeding (i.e. after first twist of the seeded state)."""
    def __init__(self, outputs):
        self.outputs = outputs  # list of 32-bit tempered outputs
        self.pos = 0

    def next32(self):
        v = self.outputs[self.pos]
        self.pos += 1
        return v
