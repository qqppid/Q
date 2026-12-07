"""init_by_array forward (verify) + inverse (recover 128-bit pyseed from MT seed state)."""
import json
from gen_stream import build

M32 = 0xffffffff

def init_genrand(s):
    mt = [0]*624
    mt[0] = s & M32
    for i in range(1, 624):
        mt[i] = (1812433253*(mt[i-1] ^ (mt[i-1] >> 30)) + i) & M32
    return mt

def init_by_array(key):
    mt = init_genrand(19650218)
    kl = len(key)
    i = 1; j = 0
    k = max(624, kl)
    for _ in range(k):
        mt[i] = ((mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30))*1664525)) + key[j] + j) & M32
        i += 1; j += 1
        if i >= 624:
            mt[0] = mt[623]; i = 1
        if j >= kl:
            j = 0
    for _ in range(623):
        mt[i] = ((mt[i] ^ ((mt[i-1] ^ (mt[i-1] >> 30))*1566083941)) - i) & M32
        i += 1
        if i >= 624:
            mt[0] = mt[623]; i = 1
    mt[0] = 0x80000000
    return mt

def key_from_int(n):
    n = abs(n)
    key = []
    if n == 0:
        return [0]
    while n:
        key.append(n & M32); n >>= 32
    return key

def g1(x):  # loop1 mixer
    return ((x ^ (x >> 30))*1664525) & M32

def g2(x):  # loop2 mixer
    return ((x ^ (x >> 30))*1566083941) & M32

def recover_key(F, keylen=4):
    """F: final MT state (624 words), F[0]==0x80000000. Return key list (length keylen)."""
    A = init_genrand(19650218)
    # Reconstruct C (end of loop2, before mt[0]=0x80000000): C[0]=F[623], C[i]=F[i]
    C = list(F)
    C[0] = F[623]
    # Reverse loop2 (which started at i=2, wrote mt[2..623] then mt[1]; wrap set mt[0]=mt[623]).
    B = [0]*624
    # B[1]: last loop2 write used mt[0]=mt[623]=C[623]
    B[1] = (((C[1] + 1) & M32) ^ g2(C[623]))
    for i in range(3, 624):
        B[i] = (((C[i] + i) & M32) ^ g2(C[i-1]))
    # B[2] used mt[1]=B[1]
    B[2] = (((C[2] + 2) & M32) ^ g2(B[1]))
    # B[0] = B[623] (loop1 wrap)
    B[0] = B[623]

    # Recover key from loop1 equations i=3..623: key[(i-1)%keylen] = (B[i]-(i-1)-(A[i]^g1(B[i-1]))) mod 2^32
    key = [None]*keylen
    votes = [dict() for _ in range(keylen)]
    for i in range(3, 624):
        kidx = (i-1) % keylen
        val = (B[i] - kidx - (A[i] ^ g1(B[i-1]))) & M32   # additive is key-counter j = (i-1)%keylen
        votes[kidx][val] = votes[kidx].get(val, 0) + 1
    for kidx in range(keylen):
        if not votes[kidx]:
            return None
        key[kidx] = max(votes[kidx].items(), key=lambda kv: kv[1])[0]
        # consistency: should be unanimous
        if len(votes[kidx]) != 1:
            return None
    # verify by rebuilding
    if init_by_array(key) == list(F):
        return key
    return None

if __name__ == "__main__":
    g = build()
    seed_state = g["seed_state"][:624]
    d = json.load(open("oracleA.json"))
    P = d["P"]

    # 1) forward: init_by_array(key_from_P) == seed_state ?
    key = key_from_int(P)
    print("P key words (LE):", [hex(x) for x in key], "len", len(key))
    fwd = init_by_array(key)
    print("forward init_by_array == seed_state ?", fwd == seed_state)

    # 2) inverse
    for L in (4, 3, 2, 1):
        rk = recover_key(seed_state, L)
        if rk is not None:
            Prec = 0
            for idx, w in enumerate(rk):
                Prec |= (w << (32*idx))
            print("recovered keylen", L, "P ==", hex(Prec), "matches oracle P?", Prec == P)
            break
    else:
        print("FAILED to recover key")
