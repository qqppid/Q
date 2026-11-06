#!/usr/bin/env python3
# usage: solve.py HOST PORT   |   solve.py local /path/to/deploydir
import sys, os, socket, subprocess, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import recover
from recover import DEG, FILLDEG

CH = {0:(100,1), 1:(350,35), 2:(750,75), 3:(1550,310), 4:(3150,630)}

class IO:
    def __init__(self, args):
        if args and args[0] == 'local':
            self.p = subprocess.Popen(['./main'], cwd=args[1],
                                      stdin=subprocess.PIPE, stdout=subprocess.PIPE)
            self.r, self.w = self.p.stdout, self.p.stdin
        else:
            s = socket.create_connection((args[0], int(args[1])))
            self.sock = s
            self.r = self.w = s.makefile('rwb', buffering=0)
        self.buf = b''
    def _read(self):
        try: return self.r.read1(65536)
        except Exception: return self.r.read(1)
    def until(self, t):
        while t not in self.buf:
            c = self._read()
            if not c: raise EOFError(self.buf)
            self.buf += c
        i = self.buf.index(t) + len(t)
        out, self.buf = self.buf[:i], self.buf[i:]
        return out
    def sendline(self, d): self.w.write(d + b'\n'); self.w.flush()

def main():
    io = IO(sys.argv[1:])
    for t in range(5):
        io.until(b'Guess type %d!\n' % t)
        D, K = CH[t]
        need = DEG.get(t)  # reported "total N required" uses glibc degree table; type0 ->0? check
        # read the K numbers until the "Guess?" prompt
        blob = io.until(b'Guess? ').decode(errors='ignore')
        m = re.search(r'\(total (\d+) required\)', io.until(b'required)\n').decode(errors='ignore'))
        total = int(m.group(1))
        nums = list(map(int, re.findall(r'\d+', blob.split('Guess type')[0])))
        # nums should contain exactly K outputs (strip any stray). take the K values preceding prompt
        nums = nums[-K:]
        assert len(nums) == K, (t, len(nums), K)
        if t == 0:
            rec = recover.recover_type0(D, nums)
        else:
            rec = recover.recover_typeN(t, D, nums)
        assert len(rec) == total, (t, len(rec), total)
        io.sendline(' '.join(str(v) for v in rec).encode())
        resp = io.until(b'\n').decode(errors='ignore')
        if 'Nice' not in resp:
            sys.stderr.write('stage %d failed: %r\n' % (t, resp)); sys.exit(1)
        sys.stderr.write('stage %d OK\n' % t)
    rest = b''
    try:
        while True:
            c = io._read()
            if not c: break
            rest += c
    except Exception:
        pass
    data = (io.buf + rest).decode(errors='ignore')
    print(data.strip())
    mm = re.search(r'(DH\{[^}]*\})', data)
    if mm: print('FLAG:', mm.group(1))

if __name__ == '__main__':
    main()
