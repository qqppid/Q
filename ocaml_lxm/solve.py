#!/usr/bin/env python3
# usage: solve.py HOST PORT   |   solve.py local   (spawns pyserver for testing)
import sys, os, socket, subprocess, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from lxm import LXM, solve, MASK

def s64(v):  # unsigned 64 -> signed decimal string
    v &= MASK
    return str(v - (1 << 64) if v >> 63 else v)

class IO:
    def __init__(self, args):
        if args and args[0] == 'local':
            self.p = subprocess.Popen(['python3', os.path.join(os.path.dirname(os.path.abspath(__file__)),'pyserver.py')],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.r, self.w = self.p.stdout, self.p.stdin
        else:
            s = socket.create_connection((args[0], int(args[1])))
            self.r = self.w = s.makefile('rwb', buffering=0)
        self.buf = b''
    def _read(self):
        try: return self.r.read1(65536)
        except Exception: return self.r.read(1)
    def readline(self):
        while b'\n' not in self.buf:
            c = self._read()
            if not c:
                if self.buf: break
                raise EOFError
            self.buf += c
        i = self.buf.find(b'\n')
        if i < 0: line, self.buf = self.buf, b''
        else: line, self.buf = self.buf[:i], self.buf[i+1:]
        return line.decode(errors='ignore')
    def send(self, d): self.w.write(d); self.w.flush()

def main():
    io = IO(sys.argv[1:])
    outs = []
    # read 130 lines "idx value"
    while len(outs) < 130:
        line = io.readline().strip()
        if not line: continue
        m = re.match(r'^\s*(\d+)\s+(-?\d+)\s*$', line)
        if not m:
            # ignore any stray banner lines
            nums = re.findall(r'-?\d+', line)
            if len(nums) >= 2: outs.append(int(nums[-1]) & MASK)
            continue
        outs.append(int(m.group(2)) & MASK)
    a, s0, x0, x1 = solve(outs)
    g = LXM(a, s0, x0, x1)
    rep = [g.next() for _ in range(130)]
    assert rep == outs, "replay mismatch -- model wrong"
    preds = [g.next() for _ in range(50)]
    payload = ('\n'.join(s64(v) for v in preds) + '\n').encode()
    io.send(payload)
    # read the rest
    rest = b''
    try:
        while True:
            c = io._read()
            if not c: break
            rest += c
    except Exception: pass
    data = (io.buf + rest).decode(errors='ignore')
    sys.stderr.write('Nice count: %d\n' % data.count('Nice!'))
    print(data.strip())
    mm = re.search(r'(DH\{[^}]*\})', data)
    if mm: print('FLAG:', mm.group(1))

if __name__ == '__main__':
    main()
