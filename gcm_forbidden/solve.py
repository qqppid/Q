#!/usr/bin/env python3
# usage: solve.py HOST PORT  |  solve.py local
import sys, os, socket, subprocess, json, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack

ADMIN_PASSCODE = "This_is_super_safe_passcode_never_try_to_enter_q1w2w3r4"

class IO:
    def __init__(self, args):
        if args and args[0]=='local':
            self.p=subprocess.Popen(['python3','chal.py'],cwd=os.path.join(os.path.dirname(os.path.abspath(__file__)),'deploy'),
                                    stdin=subprocess.PIPE,stdout=subprocess.PIPE)
            self.r,self.w=self.p.stdout,self.p.stdin
        else:
            s=socket.create_connection((args[0],int(args[1])))
            self.r=self.w=s.makefile('rwb',buffering=0)
        self.buf=b''
    def _rd(self):
        try: return self.r.read1(65536)
        except Exception: return self.r.read(1)
    def until(self,t):
        t=t.encode() if isinstance(t,str) else t
        while t not in self.buf:
            c=self._rd()
            if not c: raise EOFError(self.buf)
            self.buf+=c
        i=self.buf.index(t)+len(t); out,self.buf=self.buf[:i],self.buf[i:]
        return out
    def send(self,d): self.w.write(d if isinstance(d,bytes) else d.encode()); self.w.flush()

def uname_payload(u): return json.dumps({"username":u}).encode('ascii')

def signup(io, username):
    io.until('> '); io.send('1\n')
    io.until('Username: '); io.send(username.encode('utf-8')+b'\n')
    line=io.until('\n').decode(errors='ignore')
    m=re.search(r'This is your token:\s*([0-9a-f]+)', line)
    if not m:
        # maybe multi-line; read more
        line+=io.until('\n').decode(errors='ignore')
        m=re.search(r'This is your token:\s*([0-9a-f]+)', line)
    assert m, repr(line)
    return bytes.fromhex(m.group(1))

def main():
    io=IO(sys.argv[1:])
    # 1) recover H from 2-block (32-byte payload) sign_up tags
    pairs=[]
    for k in range(7):
        u=''.join(chr(65+((k*31+j*7+3)%26)) for j in range(16))
        p=uname_payload(u); assert len(p)==32, len(p)
        tag=signup(io,u)
        pairs.append((p,tag))
    H_cands=attack.recover_H(pairs)
    assert H_cands, "no H"
    # 2) craft admin-length base payload via unicode escapes
    target=json.dumps({"username":"admin","passcode":ADMIN_PASSCODE}).encode('ascii')
    tlen=len(target)
    need=tlen-len(uname_payload(''))
    nu=0
    while not (6*nu<=need and need-6*nu>=0 and nu+(need-6*nu)<=16):
        nu+=1
        if nu>16: raise Exception("cannot size base")
    na=need-6*nu
    u=''.join(chr(0x100+(i*3)%0x2000) for i in range(nu))+''.join(chr(97+(i%26)) for i in range(na))
    assert len(u)<=16
    bp=uname_payload(u); assert len(bp)==tlen,(len(bp),tlen)
    base_tag=signup(io,u)
    # 3) forge for each H candidate; pick the one the server accepts at sign-in
    for H in H_cands:
        forged=attack.forge(H, bp, base_tag, target)
        io.until('> '); io.send('2\n')
        io.until('Username: '); io.send(b'admin\n')
        io.until('Passcode (Enter if none): '); io.send(ADMIN_PASSCODE.encode()+b'\n')
        io.until('Token: '); io.send(forged.hex().encode()+b'\n')
        resp=io.until('\n').decode(errors='ignore')
        if 'Welcome' in resp:
            sys.stderr.write(f'signed in as admin (H={H:032x})\n')
            io.until('> '); io.send('4\n')
            out=io.until('\n').decode(errors='ignore')
            print(out.strip())
            mm=re.search(r'(DH\{[^}]*\})', out)
            if mm: print('FLAG:', mm.group(1))
            return
        else:
            sys.stderr.write('candidate rejected, trying next\n')
    print('all candidates failed')

if __name__=='__main__': main()
