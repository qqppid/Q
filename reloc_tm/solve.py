#!/usr/bin/env python3
"""Dynamic oracle solver for the relocation-Turing-machine PNG checker.

`main` takes a 6963-byte PNG, cuts it into 995 chunks of 7 bytes, encodes each
chunk as 8 base-255 digits (+1, so no NUL) and runs embedded ELF #i with that
as argv[1].  All 995 must exit 0 for "Correct!".

The .text of every embedded ELF holds a decoy XTEA check (it decodes to a PNG
reading DH{FAKE_FLAG}).  The real check is the .rela.p table, which ld.so
processes at load time, and it only runs as intended once main's own
.rela.tivity relocations have patched each blob's DT_RELASZ.  So:

  1. Replay main's R_X86_64_PC32 (symbol 0) relocations on the file image:
     each writes the constant (addend - offset), independent of load base.
     That yields the patched blobs, which are then cut out of the binpack.
  2. Run each blob under ptrace (snap.c), stop at its entry point, i.e.
     after ld.so has run the table, and hash its large RW segment (the
     self-modifying table).  With ASLR off the hash depends only on argv.
  3. Oracle: every digit position independently moves the machine into a
     different final state exactly when it holds the right value.
       phase 1: argv = [v]*8 for v in 1..255  -> values that hit anywhere
       phase 2: each hit value at each position over a neutral filler
       fallback: full 255-value sweep for any position left undecided
     The recovered argv is then confirmed by a plain run exiting 0.
  4. Decode the digits, join the chunks, cut to 6963 bytes, check the PNG.

usage: python3 solve.py path/to/main WORKDIR [--jobs N] [--only i,j,...]
Results are appended to WORKDIR/results.jsonl, so an interrupted run resumes.
"""
import argparse
import collections
import json
import os
import struct
import subprocess
import sys
import zlib
from multiprocessing import Pool

HERE = os.path.dirname(os.path.abspath(__file__))
FILE_SIZE = 0x1B33          # size main insists on
CHUNK = 7
R_X86_64_PC32 = 2


# ---------------------------------------------------------------- ELF helpers
def phdrs(img):
    phoff, = struct.unpack_from("<Q", img, 0x20)
    n, = struct.unpack_from("<H", img, 0x38)
    out = []
    for k in range(n):
        out.append(struct.unpack_from("<IIQQQQQQ", img, phoff + 56 * k))
    return out  # (type, flags, offset, vaddr, paddr, filesz, memsz, align)


def v2o_factory(img):
    loads = [(va, off, fs) for t, _, off, va, _, fs, _, _ in phdrs(img) if t == 1]

    def v2o(v):
        for va, off, fs in loads:
            if va <= v < va + fs:
                return v - va + off
        raise ValueError(f"vaddr {v:#x} not file-backed")
    return v2o


def dynamic(img):
    for t, _, off, _, _, fs, _, _ in phdrs(img):
        if t == 2:  # PT_DYNAMIC
            d = {}
            for k in range(0, fs, 16):
                tag, val = struct.unpack_from("<qQ", img, off + k)
                if tag == 0:
                    break
                d.setdefault(tag, val)
            return d
    raise ValueError("no PT_DYNAMIC")


def symbols(img):
    shoff, = struct.unpack_from("<Q", img, 0x28)
    shnum, = struct.unpack_from("<H", img, 0x3C)
    sh = [struct.unpack_from("<IIQQQQIIQQ", img, shoff + 64 * k) for k in range(shnum)]
    syms = {}
    for _, typ, _, _, off, size, link, _, _, ent in sh:
        if typ != 2:  # SHT_SYMTAB
            continue
        stroff = sh[link][4]
        for k in range(0, size, ent):
            name, _, _, _, val, sz = struct.unpack_from("<IBBHQQ", img, off + k)
            end = img.index(b"\0", stroff + name)
            syms[img[stroff + name:end].decode()] = (val, sz)
    return syms


# ------------------------------------------------------- step 1: unpack blobs
def unpack(main_path, outdir):
    img = bytearray(open(main_path, "rb").read())
    v2o = v2o_factory(img)
    dyn = dynamic(img)
    rela, relasz, relaent = dyn[7], dyn[8], dyn[9]
    patched = 0
    for p in range(rela, rela + relasz, relaent):
        off, info, add = struct.unpack_from("<QQq", img, v2o(p))  # re-read: table self-patches
        if info & 0xFFFFFFFF == R_X86_64_PC32 and info >> 32 == 0:
            struct.pack_into("<I", img, v2o(off), (add - off) & 0xFFFFFFFF)
            patched += 1
    syms = symbols(img)
    count, = struct.unpack_from("<Q", img, v2o(syms["embedded_bin_count"][0]))
    table = v2o(syms["embedded_bins"][0])
    blob, = struct.unpack_from("<Q", img, v2o(syms["embedded_bins_blob"][0]))
    # embedded_bins_blob is filled by an R_X86_64_RELATIVE reloc; take its addend
    if blob == 0:
        blob = next(add for p in range(rela, rela + relasz, relaent)
                    for off, info, add in [struct.unpack_from("<QQq", img, v2o(p))]
                    if off == syms["embedded_bins_blob"][0] and info & 0xFFFFFFFF == 8)
    os.makedirs(outdir, exist_ok=True)
    for i in range(count):
        o, sz = struct.unpack_from("<QQ", img, table + 16 * i)
        path = os.path.join(outdir, f"bin_{i}")
        with open(path, "wb") as f:
            f.write(img[v2o(blob) + o:v2o(blob) + o + sz])
        os.chmod(path, 0o755)
    print(f"[+] applied {patched} PC32 patches, unpacked {count} blobs", file=sys.stderr)
    return count


# ----------------------------------------------------------- step 2: oracle
def enc(chunk):
    n, digits = int.from_bytes(chunk, "big"), []
    for _ in range(8):
        digits.append(n % 255 + 1)
        n //= 255
    return bytes(digits[::-1])


def dec(arg):
    n = 0
    for x in arg:
        n = n * 255 + (x - 1)
    return n.to_bytes(CHUNK, "big")


class Target:
    def __init__(self, snap, bindir, i):
        self.i, self.path = i, os.path.join(bindir, f"bin_{i}")
        img = open(self.path, "rb").read()
        self.entry, = struct.unpack_from("<Q", img, 0x18)
        rw = [(va, ms) for t, fl, _, va, _, _, ms, _ in phdrs(img) if t == 1 and fl & 2]
        self.state = [max(rw, key=lambda r: r[1])]  # the self-modifying table
        self.snap = snap

    def run(self, args):
        cmd = [self.snap, self.path, f"bin_{self.i}", f"{self.entry:x}"]
        cmd += [f"{a:x}:{n:x}" for a, n in self.state]
        out = subprocess.run(cmd, input="".join(a.hex() + "\n" for a in args),
                             capture_output=True, text=True, check=True).stdout.split("\n")
        res = [(int(c), h) for c, h in (ln.split() for ln in out if ln)]
        assert len(res) == len(args), "snap output truncated"
        return res


def solve_one(job):
    snap, bindir, i = job
    t = Target(snap, bindir, i)
    hs = [h for _, h in t.run([bytes([v] * 8) for v in range(1, 256)])]
    h0 = collections.Counter(hs).most_common(1)[0][0]
    filler = 1 + hs.index(h0)                       # value that matches nowhere
    cand = [1 + k for k, h in enumerate(hs) if h != h0]

    tests = [(p, v) for v in cand for p in range(8)]
    args = []
    for p, v in tests:
        a = bytearray([filler] * 8)
        a[p] = v
        args.append(bytes(a))
    hits = collections.defaultdict(list)
    for (p, v), (_, h) in zip(tests, t.run(args) if args else []):
        if h != h0:
            hits[p].append(v)
    digits = [hits[p][0] if len(hits[p]) == 1 else None for p in range(8)]
    runs = 255 + len(args)

    for p in range(8):                              # fallback: full sweep
        if digits[p] is not None:
            continue
        base = bytes(d or filler for d in digits)
        sweep = []
        for v in range(1, 256):
            a = bytearray(base)
            a[p] = v
            sweep.append(bytes(a))
        hh = [h for _, h in t.run(sweep)]
        runs += 255
        c = collections.Counter(hh)
        single = [1 + k for k, h in enumerate(hh) if c[h] == 1]
        digits[p] = single[0] if len(single) == 1 else None

    if None in digits:
        return {"i": i, "ok": False, "digits": digits, "runs": runs}
    arg = bytes(digits)
    status = t.run([arg])[0][0]
    return {"i": i, "ok": status == 0, "arg": arg.hex(), "chunk": dec(arg).hex(),
            "runs": runs + 1}


# ---------------------------------------------------------- step 3: assemble
def check_png(data):
    assert data[:8] == b"\x89PNG\r\n\x1a\n", "bad PNG signature"
    p, idat = 8, b""
    while p < len(data):
        n, = struct.unpack_from(">I", data, p)
        typ, body = data[p + 4:p + 8], data[p + 8:p + 8 + n]
        crc, = struct.unpack_from(">I", data, p + 8 + n)
        assert zlib.crc32(typ + body) == crc, f"CRC mismatch in {typ}"
        if typ == b"IHDR":
            w, h, depth, color = struct.unpack(">IIBB", body[:10])
            print(f"[+] IHDR {w}x{h} depth={depth} color={color}", file=sys.stderr)
        idat += body if typ == b"IDAT" else b""
        p += 12 + n
    print(f"[+] all CRCs ok, IDAT inflates to {len(zlib.decompress(idat))} bytes",
          file=sys.stderr)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("main")
    ap.add_argument("workdir")
    ap.add_argument("--jobs", type=int, default=os.cpu_count())
    ap.add_argument("--only", help="comma-separated chunk indices (testing)")
    a = ap.parse_args()

    os.makedirs(a.workdir, exist_ok=True)
    snap = os.path.join(a.workdir, "snap")
    subprocess.run(["gcc", "-O2", "-o", snap, os.path.join(HERE, "snap.c")], check=True)
    bindir = os.path.join(a.workdir, "bins")
    count = unpack(a.main, bindir)

    out = os.path.join(a.workdir, "results.jsonl")
    done = {}
    if os.path.exists(out):
        for ln in open(out):
            r = json.loads(ln)
            if r.get("ok"):
                done[r["i"]] = bytes.fromhex(r["chunk"])
    want = [int(x) for x in a.only.split(",")] if a.only else range(count)
    todo = [i for i in want if i not in done]
    print(f"[+] {len(done)} chunks cached, {len(todo)} to solve", file=sys.stderr)
    with Pool(a.jobs) as pool, open(out, "a") as f:
        for n, r in enumerate(pool.imap_unordered(solve_one, [(snap, bindir, i) for i in todo]), 1):
            f.write(json.dumps(r) + "\n")
            f.flush()
            if r["ok"]:
                done[r["i"]] = bytes.fromhex(r["chunk"])
            else:
                print(f"[-] chunk {r['i']} unresolved: {r}", file=sys.stderr)
            if n % 50 == 0:
                print(f"    {n}/{len(todo)}", file=sys.stderr)

    if a.only:
        for i in want:
            print(i, done.get(i, b"").hex())
        return
    missing = [i for i in range(count) if i not in done]
    if missing:
        sys.exit(f"[-] unresolved chunks: {missing}")
    data = b"".join(done[i] for i in range(count))[:FILE_SIZE]
    png = os.path.join(a.workdir, "flag.png")
    with open(png, "wb") as f:
        f.write(data)
    check_png(data)
    print(png)


if __name__ == "__main__":
    main()
