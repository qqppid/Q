#!/usr/bin/env python3
# Standalone exploit for Dreamhack 'GHOST'. Needs only Python 3 stdlib.

# ===== cipher (bit-exact re-implementation of cipher.py/utils.py) =====
# Clean fast integer-based re-implementation of the GHOST cipher (GOST-like, 2 alternating subkeys).
MASK = (1 << 32) - 1

SBOX = (
    (0xC,0x4,0x6,0x2,0xA,0x5,0xB,0x9,0xE,0x8,0xD,0x7,0x0,0x3,0xF,0x1),
    (0x6,0x8,0x2,0x3,0x9,0xA,0x5,0xC,0x1,0xE,0x4,0x7,0xB,0xD,0x0,0xF),
    (0xB,0x3,0x5,0x8,0x2,0xF,0xA,0xD,0xE,0x1,0x7,0x4,0xC,0x9,0x6,0x0),
    (0xC,0x8,0x2,0x1,0xD,0x4,0xF,0x6,0x7,0x0,0xA,0x5,0x3,0xE,0x9,0xB),
    (0x7,0xF,0x5,0xA,0x8,0x1,0x6,0xD,0x0,0x9,0x3,0xE,0xB,0x4,0x2,0xC),
    (0x5,0xD,0xF,0x6,0x9,0x2,0xC,0xA,0xB,0x7,0x8,0x1,0x4,0x3,0xE,0x0),
    (0x8,0xE,0x2,0x5,0x6,0x9,0x1,0xC,0xF,0x4,0xB,0x0,0xD,0xA,0x3,0x7),
    (0x1,0x7,0xE,0xD,0x0,0x5,0x8,0x3,0x4,0xF,0xA,0x6,0x9,0xC,0xB,0x2),
)
# inverse sboxes
SBOX_INV = []
for sb in SBOX:
    inv = [0]*16
    for i,v in enumerate(sb):
        inv[v] = i
    SBOX_INV.append(tuple(inv))
SBOX_INV = tuple(SBOX_INV)

def sub(x):
    # x is 32-bit; nibble 0 = most significant uses SBOX[7], nibble 7 = ls uses SBOX[0]
    out = 0
    for i in range(8):            # i=0 -> most significant nibble
        shift = (7 - i) * 4       # bits position of this nibble
        nib = (x >> shift) & 0xF
        out |= SBOX[7 - i][nib] << shift
    return out

def sub_inv(x):
    out = 0
    for i in range(8):
        shift = (7 - i) * 4
        nib = (x >> shift) & 0xF
        out |= SBOX_INV[7 - i][nib] << shift
    return out

def rol11(x):
    return ((x << 11) | (x >> (32 - 11))) & MASK

def ror11(x):
    return ((x >> 11) | (x << (32 - 11))) & MASK

def f(x, k):
    return rol11(sub((x + k) & MASK))

def f_inv_recover_key(x, out):
    # given f(x,k)=out, recover k = sub_inv(ror11(out)) - x  (mod 2^32)
    return (sub_inv(ror11(out)) - x) & MASK

class GHOST:
    def __init__(self, key: bytes):
        assert len(key) == 8
        self.K0 = int.from_bytes(key[:4], 'big')
        self.K1 = int.from_bytes(key[4:], 'big')
        self.rk = [self.K0, self.K1]

    def _enc_block(self, L, R):
        for rnd in range(32):
            k = self.rk[rnd & 1]
            new_lo = (f(R, k) ^ L)
            if rnd == 31:
                L = new_lo   # no swap on last enc round
            else:
                L, R = R, new_lo
        return L, R

    def _dec_block(self, L, R):
        for rnd in range(31, -1, -1):
            k = self.rk[rnd & 1]
            new_lo = (f(R, k) ^ L)
            if rnd == 0:
                L = new_lo   # no swap on last dec round
            else:
                L, R = R, new_lo
        return L, R

    def encrypt(self, pt: bytes) -> bytes:
        assert len(pt) % 8 == 0
        out = b''
        for i in range(0, len(pt), 8):
            L = int.from_bytes(pt[i:i+4], 'big'); R = int.from_bytes(pt[i+4:i+8], 'big')
            L, R = self._enc_block(L, R)
            out += L.to_bytes(4,'big') + R.to_bytes(4,'big')
        return out

    def decrypt(self, ct: bytes) -> bytes:
        assert len(ct) % 8 == 0
        out = b''
        for i in range(0, len(ct), 8):
            L = int.from_bytes(ct[i:i+4], 'big'); R = int.from_bytes(ct[i+4:i+8], 'big')
            L, R = self._dec_block(L, R)
            out += L.to_bytes(4,'big') + R.to_bytes(4,'big')
        return out

rec = f_inv_recover_key

# ===== solver =====
"""
Solver for the Dreamhack 'GHOST' crypto challenge.

GHOST = GOST-like 32-round Feistel, but the key schedule uses only TWO 32-bit
subkeys K0,K1 alternating (even rounds K0, odd rounds K1).  The flag is encrypted
under K' = K XOR 0xdeadbeefcafebabe, so we must recover K first.

Core weakness (why BOTH an encrypt and a decrypt oracle are handed to us):
  * Encryption applies round keys  K0 K1 K0 K1 ... K1
  * Decryption applies round keys  K1 K0 K1 K0 ... K0   (the reverse schedule)
  i.e. decryption under (K0,K1) == encryption under the *swapped* key (K1,K0).
  The two schedules are ONE-ROUND SHIFTS of each other, so we can mount a
  ONE-round slide between the encrypt and the decrypt oracle.  A single Feistel
  round has a 'free coordinate' (out_left == in_right), which collapses the
  slid-pair search from a 64-bit birthday (2^32 data) to a 32-bit birthday
  (~2^16 data per subkey).

Recovering K0 (slide relation  P' = R_{K0}(P) ):
  Query  C  = ENC(P=(x, R0))        with right half fixed to R0
  Query  C' = DEC(P'=(R0, y))       with left  half fixed to R0   (free coord P'_L==P_R==R0)
  A slid pair satisfies:
      y      = x   ^ f(R0, K0)          -> K0
      C'_R   = C_L                      (free coord, used to hash-join)
      C'_L   = C_R ^ f(C_L, K0)         -> K0 (consistency check)
Recovering K1 is the mirror image (swap enc<->dec, K0<->K1).

f(x,k) = rol11( SBOX( (x+k) mod 2^32 ) );  all invertible, so one slid pair
reveals the subkey exactly.
"""
import os, sys, socket, time, argparse

DELTA = bytes.fromhex('deadbeefcafebabe')

# ----------------------------- key-recovery core -----------------------------
def recover_K0(enc_pairs, dec_pairs):
    # enc_pairs: (x, R0, CL, CR) from P=(x,R0);  dec_pairs: (R0, y, CpL, CpR) from DEC(R0,y)
    bycl = {}
    for (x, R0, CL, CR) in enc_pairs:
        bycl.setdefault(CL, []).append((x, R0, CL, CR))
    for (R0, y, CpL, CpR) in dec_pairs:
        for (x, R0e, CL, CR) in bycl.get(CpR, ()):      # free coord: C'_R == C_L
            if rec(R0e, x ^ y) == rec(CL, CpL ^ CR):    # K0 from (b) and (d) agree
                return rec(R0e, x ^ y)
    return None

def recover_K1(enc_pairs, dec_pairs):
    # enc_pairs: (S0, w, CL, CR) from P=(S0,w);  dec_pairs: (z, S0, CpL, CpR) from DEC(z,S0)
    bycr = {}
    for (S0, w, CL, CR) in enc_pairs:
        bycr.setdefault(CR, []).append((S0, w, CL, CR))
    for (z, S0, CpL, CpR) in dec_pairs:
        for (S0e, w, CL, CR) in bycr.get(CpL, ()):      # free coord: C_R == C'_L
            if rec(S0e, z ^ w) == rec(CpL, CL ^ CpR):   # K1 from both relations agree
                return rec(S0e, z ^ w)
    return None

# ------------------------------- block helpers -------------------------------
def blocks_to_hex(blocks):
    return b''.join(L.to_bytes(4,'big')+R.to_bytes(4,'big') for L,R in blocks).hex()

def hex_to_blocks(h):
    b=bytes.fromhex(h)
    return [(int.from_bytes(b[i:i+4],'big'), int.from_bytes(b[i+4:i+8],'big')) for i in range(0,len(b),8)]

def rnd32():
    return int.from_bytes(os.urandom(4),'big')

# -------------------------------- the attack ---------------------------------
def attack(enc_blocks, dec_blocks, m=1<<16, rounds=6, log=print):
    """Recover the 64-bit key in ONE connection.
    K0 slide: enc P=(x,F0), dec P'=(F0,y), slid when P'=R_{K0}(P).
    K1 slide: enc P=(F1,w), dec P'=(z,F1), slid when P =R_{K1}(P').
    Front-loads a base batch (m per pool) for BOTH subkeys, then grows only the
    missing one. A slid pair needs |enc|*|dec| >= 2^32, i.e. ~m=2^16 per pool."""
    t0 = time.time()
    F0, F1 = rnd32(), rnd32()
    ep0 = dp0 = ep1 = dp1 = None
    ep0, dp0, ep1, dp1 = [], [], [], []
    K0 = K1 = None
    for r in range(rounds):
        if K0 is None:
            a = [rnd32() for _ in range(m)]; b = [rnd32() for _ in range(m)]
            eC = enc_blocks([(x, F0) for x in a]); dC = dec_blocks([(F0, y) for y in b])
            ep0 += [(a[i], F0, eC[i][0], eC[i][1]) for i in range(m)]
            dp0 += [(F0, b[i], dC[i][0], dC[i][1]) for i in range(m)]
            K0 = recover_K0(ep0, dp0)
            log(f"[*] K0 {'= '+hex(K0) if K0 is not None else 'not yet'}  "
                f"(|pool|={len(ep0)}, {time.time()-t0:.0f}s)")
        if K1 is None:
            a = [rnd32() for _ in range(m)]; b = [rnd32() for _ in range(m)]
            eC = enc_blocks([(F1, w) for w in a]); dC = dec_blocks([(z, F1) for z in b])
            ep1 += [(F1, a[i], eC[i][0], eC[i][1]) for i in range(m)]
            dp1 += [(b[i], F1, dC[i][0], dC[i][1]) for i in range(m)]
            K1 = recover_K1(ep1, dp1)
            log(f"[*] K1 {'= '+hex(K1) if K1 is not None else 'not yet'}  "
                f"(|pool|={len(ep1)}, {time.time()-t0:.0f}s)")
        if K0 is not None and K1 is not None:
            break
    log(f"[*] key-recovery phase finished in {time.time()-t0:.1f}s")
    if K0 is None or K1 is None:
        return None
    return K0.to_bytes(4, 'big') + K1.to_bytes(4, 'big')

def decrypt_flag(key, enc_flag_hex):
    kp = bytes(a ^ b for a, b in zip(key, DELTA))     # K' = K XOR delta
    return GHOST(kp).decrypt(bytes.fromhex(enc_flag_hex))

# ----------------------------- network transport -----------------------------
class Remote:
    CHUNK = 4096   # blocks per server call (keeps each slow bit-list response short)
    def __init__(self, host, port):
        self.s = socket.create_connection((host, port), timeout=60)
        self.s.settimeout(1800)     # server is slow pure-python; allow long waits
        self.buf = b''
        self.t0 = time.time(); self.nblk = 0
    def recv_until(self, marker):
        marker = marker if isinstance(marker, bytes) else marker.encode()
        while marker not in self.buf:
            c = self.s.recv(65536)
            if not c: raise EOFError("connection closed")
            self.buf += c
        i = self.buf.index(marker) + len(marker)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out
    def send_line(self, data):
        if isinstance(data, str): data = data.encode()
        self.s.sendall(data + b'\n')
    def _menu(self, choice):
        self.recv_until('> ')          # the "4. exit\n> " prompt
        self.send_line(str(choice))
    def _one_enc(self, blocks):
        self._menu(1)
        self.recv_until('plaintext(hex)> ')
        self.send_line(blocks_to_hex(blocks))
        line = self.recv_until('\n')   # "ciphertext(hex)> <hex>\n"
        return hex_to_blocks(line.decode().strip().split('>')[-1].strip())
    def _one_dec(self, blocks):
        self._menu(2)
        self.recv_until('ciphertext(hex)> ')
        self.send_line(blocks_to_hex(blocks))
        line = self.recv_until('\n')   # "plaintext(hex)> <hex>\n"
        return hex_to_blocks(line.decode().strip().split('>')[-1].strip())
    def _chunked(self, blocks, fn):
        out = []
        for i in range(0, len(blocks), self.CHUNK):
            out += fn(blocks[i:i+self.CHUNK])
            self.nblk += len(blocks[i:i+self.CHUNK])
            sys.stdout.write(f"\r    .. {min(i+self.CHUNK,len(blocks))}/{len(blocks)} blocks "
                             f"(total {self.nblk}, {time.time()-self.t0:.0f}s)   "); sys.stdout.flush()
        if blocks: sys.stdout.write("\r" + " "*64 + "\r"); sys.stdout.flush()
        return out
    def enc_blocks(self, blocks):
        return self._chunked(blocks, self._one_enc)
    def dec_blocks(self, blocks):
        return self._chunked(blocks, self._one_dec)
    def get_flag_ct(self):
        self._menu(3)
        line = self.recv_until('\n')   # "encrypted_flag(hex)>  <hex>\n"
        return line.decode().strip().split('>')[-1].strip()

# ------------------------------- local testbed -------------------------------
class LocalServer:
    """In-process oracle mimicking prob.py exactly (for --local self-test)."""
    def __init__(self, flag=b'DH{sl1de_4nd_sw4p_the_gh0st_k3y!}'):
        flag = flag + b" " * ((-len(flag)) % 8)  # pad to multiple of 8 like the real flag file
        self.key = os.urandom(8); self.g = GHOST(self.key); self.flag = flag
    def enc_blocks(self, blocks):
        ct = self.g.encrypt(bytes.fromhex(blocks_to_hex(blocks))); return hex_to_blocks(ct.hex())
    def dec_blocks(self, blocks):
        pt = self.g.decrypt(bytes.fromhex(blocks_to_hex(blocks))); return hex_to_blocks(pt.hex())
    def get_flag_ct(self):
        kp = bytes(a ^ b for a, b in zip(self.key, DELTA))
        return GHOST(kp).encrypt(self.flag).hex()

def one_attempt(a):
    srv = LocalServer() if a.local else Remote(a.host, a.port)
    tgt = 'LOCAL in-process oracle' if a.local else f'{a.host}:{a.port}'
    print(f"[*] connected to {tgt}   m=2^{a.m.bit_length()-1}/pool, chunk={getattr(srv,'CHUNK','-')}")
    # grab the flag ciphertext FIRST, so a late disconnect can't cost us the key work
    ct = srv.get_flag_ct()
    print(f"[*] encrypted flag  = {ct}")
    key = attack(srv.enc_blocks, srv.dec_blocks, m=a.m, rounds=a.rounds)
    if key is None:
        print("[!] ran out of rounds without both subkeys — increase --m/--rounds"); return False
    print(f"[+] recovered key K = {key.hex()}")
    if a.local:
        print(f"[+] true key        = {srv.key.hex()}   -> {'MATCH' if key==srv.key else 'MISMATCH'}")
    flag = decrypt_flag(key, ct)
    try:    txt = flag.decode()
    except: txt = repr(flag)
    print(f"[+] FLAG: {txt}")
    return True

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--host', default='host3.dreamhack.games')
    ap.add_argument('--port', type=int, default=10123)
    ap.add_argument('--m', type=int, default=1<<16, help='data per pool (per subkey); needs ~2^16')
    ap.add_argument('--rounds', type=int, default=6, help='max grow-rounds per subkey in one connection')
    ap.add_argument('--chunk', type=int, default=4096, help='blocks per server request')
    ap.add_argument('--tries', type=int, default=20, help='reconnect attempts on disconnect')
    ap.add_argument('--local', action='store_true', help='run against in-process oracle')
    a = ap.parse_args()
    Remote.CHUNK = a.chunk
    refused = 0
    for t in range(1, a.tries + 1):
        try:
            if one_attempt(a):
                return
            print(f"[!] attempt {t} finished without flag; retrying on a fresh connection...")
        except (ConnectionRefusedError, socket.gaierror) as e:
            refused += 1
            print(f"[!] attempt {t}: cannot connect to {a.host}:{a.port} ({type(e).__name__}: {e}).")
            if refused >= 3:
                print("\n[!!] The target port is refusing connections / host not found.")
                print("     The Dreamhack challenge INSTANCE is almost certainly not running.")
                print("     Start it on the challenge page and pass the fresh host/port:")
                print("       python3 solve_ghost.py --host <HOST> --port <PORT>")
                sys.exit(2)
            time.sleep(2)
        except (EOFError, socket.timeout, ConnectionError, OSError) as e:
            print(f"\n[!] attempt {t}: mid-session disconnect ({type(e).__name__}: {e}); retrying fresh...")
            time.sleep(1)
        if a.local:
            break
    print("[!] all attempts exhausted without recovering the flag.")
    sys.exit(1)

if __name__ == '__main__':
    main()
