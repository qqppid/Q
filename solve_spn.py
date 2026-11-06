#!/usr/bin/env python3
"""Key recovery for the 5-round 64-bit SPN challenge (cipher.py / prob.py / data).

Cipher:  ARK0, 4 x [S, P, ARK], S, ARK5   (8-bit S-box x8, bit-transpose P)
Given:   20000 random known-plaintext blocks (data), encrypted flag (enc_flag).

Weakness: the S-box is a lightly perturbed affine map.  Its best linear
approximations have |correlation| up to 124/128, so 4-round linear trails with
only 5-8 active S-boxes reach |corr| ~ 0.4-0.6 (piling-up lemma).  With
N = 20000, N*c^2 is in the thousands: overwhelming.

Attack (Matsui Algorithm 2, last round):
  * The final round has no permutation, so byte j of the layer-5 input is
    S^-1(ct[j] ^ K5[j]) - one 8-bit key guess per byte.
  * For each byte j, backward beam-search trails from an output mask b on that
    byte through S-layers 4..1 to a plaintext mask alpha.
  * Score every K5[j] guess by sum_trails c_expected * |empirical corr| over the
    ~24 best trails (|.| because the sign depends on unknown key bits; using
    several masks separates the right key from "near-linear" wrong keys).
  * The key schedule is invertible, so K5 -> master key.  Top-4 per byte are
    combined and checked against known pairs.

The data block format is pt(8) | ct(16): PKCS#7 pads each 8-byte pt with a full
0x08 block, so ct[8:16] = E(08*8) is the same for every record (extra check).

cipher.py is parsed (for the S-box), never executed.
usage: python3 solve_spn.py path/to/cipher.py path/to/data path/to/enc_flag
"""
import itertools
import re
import sys

import numpy as np

ROUNDS = 5


# ---------------------------------------------------------------- cipher model
def load_sbox(path):
    src = open(path).read()
    i = src.index("sbox = (")
    s = [int(x, 16) for x in re.findall(r"0x[0-9a-fA-F]{2}", src[i:src.index(")", i)])]
    if len(s) != 256 or sorted(s) != list(range(256)):
        raise ValueError("could not parse a bijective 8-bit S-box from cipher.py")
    return s


# BitArray index i == integer bit (63-i);  new[PBOX[i]] = old[i].
# PBOX is an 8x8 bit transpose, hence an involution.
PBOX = [8 * (i % 8) + i // 8 for i in range(64)]


def perm(v):
    r = 0
    for i in range(64):
        if v >> (63 - i) & 1:
            r |= 1 << (63 - PBOX[i])
    return r


class SPN:
    def __init__(self, sbox):
        self.S = sbox
        self.SI = [0] * 256
        for x, y in enumerate(sbox):
            self.SI[y] = x

    def sub(self, v, box):
        return int.from_bytes(bytes(box[x] for x in v.to_bytes(8, "big")), "big")

    @staticmethod
    def rol8(x):
        return ((x << 1) | (x >> 7)) & 0xFF

    def next_rk(self, prev):
        rk = [self.S[self.rol8(prev[7])] ^ prev[0]]
        for j in range(1, 8):
            rk.append(rk[j - 1] ^ prev[j])
        return bytes(rk)

    def prev_rk(self, rk):
        prev = [0] * 8
        for j in range(1, 8):
            prev[j] = rk[j] ^ rk[j - 1]
        prev[0] = rk[0] ^ self.S[self.rol8(prev[7])]
        return bytes(prev)

    def expand(self, key):
        rks = [key]
        for _ in range(ROUNDS):
            rks.append(self.next_rk(rks[-1]))
        return [int.from_bytes(k, "big") for k in rks]

    def master_from_last(self, k5):
        for _ in range(ROUNDS):
            k5 = self.prev_rk(k5)
        return k5

    def enc_block(self, v, rks):
        v ^= rks[0]
        for r in range(1, ROUNDS):
            v = perm(self.sub(v, self.S)) ^ rks[r]
        return self.sub(v, self.S) ^ rks[ROUNDS]

    def dec_block(self, v, rks):
        v = self.sub(v ^ rks[ROUNDS], self.SI)
        for r in range(ROUNDS - 1, 0, -1):
            v = self.sub(perm(v ^ rks[r]), self.SI)
        return v ^ rks[0]


# ------------------------------------------------------------- trail search
def parity(x):
    return x.bit_count() & 1


def build_candidates(S):
    """For every output mask b: input masks a sorted by |corr(a.x ^ b.S(x))|."""
    cand = {}
    for b in range(1, 256):
        row = []
        for a in range(1, 256):
            c = sum(1 - 2 * (parity(x & a) ^ parity(S[x] & b)) for x in range(256)) / 256
            row.append((abs(c), a, c))
        row.sort(reverse=True)
        cand[b] = row
    return cand


def mask_bytes(m):
    return [(m >> (56 - 8 * i)) & 0xFF for i in range(8)]


def search_trail(cand, j, b, beam=64, k=2):
    """Best trail from layer-5 input mask (byte j, mask b) back to a plaintext mask.
    Returns (|corr|, alpha, active_sboxes)."""
    states = [(1.0, b << (56 - 8 * j), 0)]
    for _layer in range(4, 0, -1):
        new = {}
        for c0, beta, na in states:
            gamma = perm(beta)  # P is an involution: mask through P^-1 == P
            act = [(i, ob) for i, ob in enumerate(mask_bytes(gamma)) if ob]
            kk = k if bin(gamma).count("1") <= 6 else 1
            for choice in itertools.product(*(cand[ob][:kk] for _, ob in act)):
                nb, c = 0, c0
                for (i, _), (_, a, ca) in zip(act, choice):
                    nb |= a << (56 - 8 * i)
                    c *= abs(ca)
                if nb not in new or new[nb][0] < c:
                    new[nb] = (c, nb, na + len(act))
        states = sorted(new.values(), reverse=True)[:beam]
    return states[0]


# ------------------------------------------------------------------- attack
PAR8 = np.array([parity(i) for i in range(256)], dtype=np.uint8)


def load_data(path):
    raw = open(path, "rb").read()
    if len(raw) % 24:
        raise ValueError("data is not a sequence of pt(8)|ct(16) records")
    rec = np.frombuffer(raw, dtype=np.uint8).reshape(-1, 24)
    pt, ct, pad_ct = rec[:, :8], rec[:, 8:16], rec[:, 16:24]
    if not (pad_ct == pad_ct[0]).all():
        raise ValueError("padding-block ciphertexts differ; unexpected data format")
    return pt, ct, bytes(pad_ct[0])


def rank_key_byte(cipher, cand, pt, ct, j, nmasks=24):
    trails = sorted(((search_trail(cand, j, b), b) for b in range(1, 256)),
                    key=lambda t: -t[0][0])[:nmasks]
    si = np.array(cipher.SI, dtype=np.uint8)
    guesses = np.arange(256, dtype=np.uint8)
    u = si[ct[:, j][None, :] ^ guesses[:, None]]  # 256 x N layer-5 inputs
    score = np.zeros(256)
    for (c_exp, alpha, _), b in trails:
        am = np.array(mask_bytes(alpha), dtype=np.uint8)
        ppar = np.bitwise_xor.reduce(PAR8[pt & am], axis=1)
        corr = 1 - 2 * (PAR8[u & b] ^ ppar[None, :]).mean(axis=1)
        score += c_exp * np.abs(corr)
    order = np.argsort(-score)
    return [int(x) for x in order], score


def recover_key(cipher, pt, ct, pad_ct, top=4):
    cand = build_candidates(cipher.S)
    per_byte = []
    for j in range(8):
        order, score = rank_key_byte(cipher, cand, pt, ct, j)
        per_byte.append(order[:top])
        print(f"K5[{j}] top: " + ", ".join(f"{k:02x}({score[k]:.3f})" for k in order[:top]))
    checks = [(int.from_bytes(bytes(pt[i]), "big"), int.from_bytes(bytes(ct[i]), "big"))
              for i in range(min(64, len(pt)))]
    checks.append((int.from_bytes(b"\x08" * 8, "big"), int.from_bytes(pad_ct, "big")))
    for combo in itertools.product(*per_byte):
        key = cipher.master_from_last(bytes(combo))
        rks = cipher.expand(key)
        if all(cipher.enc_block(p, rks) == c for p, c in checks):
            return key, bytes(combo)
    return None, None


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    cipher = SPN(load_sbox(sys.argv[1]))
    pt, ct, pad_ct = load_data(sys.argv[2])
    print(f"{len(pt)} known pairs")
    key, k5 = recover_key(cipher, pt, ct, pad_ct)
    if key is None:
        sys.exit("key not found among top candidates")
    rks = cipher.expand(key)
    bad = sum(cipher.enc_block(int.from_bytes(bytes(p), "big"), rks)
              != int.from_bytes(bytes(c), "big") for p, c in zip(pt, ct))
    print(f"K5 = {k5.hex()}")
    print(f"master key = {key.hex()}   (mismatches over all pairs: {bad})")

    enc = open(sys.argv[3], "rb").read()
    padded = b"".join(cipher.dec_block(int.from_bytes(enc[i:i + 8], "big"), rks).to_bytes(8, "big")
                      for i in range(0, len(enc), 8))
    n = padded[-1]
    if not (1 <= n <= 8 and padded.endswith(bytes([n]) * n)):
        sys.exit("bad padding after decryption")
    print("flag:", padded[:-n].decode(errors="replace"))


if __name__ == "__main__":
    main()
