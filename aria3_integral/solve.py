#!/usr/bin/env python3
# usage: solve.py HOST PORT  |  solve.py local
import sys, os, socket, subprocess, re
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import attack

class IO:
    def __init__(self, args):
        if args and args[0]=='local':
            self.p=subprocess.Popen(['python3','pyserver.py'],cwd=os.path.dirname(os.path.abspath(__file__)),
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
    def send(self,d): self.w.write(d.encode() if isinstance(d,str) else d); self.w.flush()

class Oracle:
    def __init__(self,io): self.io=io
    def _menu(self): self.io.until('> ')
    def enc3(self, pt):
        self._menu(); self.io.send('1\n')
        self.io.until('plaintext(hex)> '); self.io.send(pt.hex()+'\n')
        line=self.io.until('\n').decode()
        return bytes.fromhex(re.search(r'ciphertext\(hex\)>\s*([0-9a-f]+)',line).group(1))
    def enc_r(self, ek3, r, pt):
        self._menu(); self.io.send('2\n')
        self.io.until('eks[3](hex)> '); self.io.send(ek3.hex()+'\n')
        self.io.until('round(1~16)> '); self.io.send(f'{r}\n')
        self.io.until('plaintext(hex)> '); self.io.send(pt.hex()+'\n')
        line=self.io.until('\n').decode()
        return bytes.fromhex(re.search(r'ciphertext\(hex\)>\s*([0-9a-f]+)',line).group(1))
    def flag_ct(self):
        self._menu(); self.io.send('3\n')
        line=self.io.until('\n').decode()
        return bytes.fromhex(re.search(r'encrypted_flag\(hex\)>\s*([0-9a-f]+)',line).group(1))

def main():
    io=IO(sys.argv[1:]); orc=Oracle(io)
    flag_ct=orc.flag_ct()
    sys.stderr.write(f'flag ct {len(flag_ct)} bytes\n')
    ek3=attack.recover_ek3(lambda p: orc.enc3(p))
    sys.stderr.write(f'ek3 = {ek3.hex()}\n')
    ek0,ek1,ek2=attack.peel_keys(lambda p: orc.enc_r(ek3,1,p),
                                 lambda p: orc.enc_r(ek3,2,p), ek3)
    sys.stderr.write(f'ek0={ek0.hex()} ek1={ek1.hex()} ek2={ek2.hex()}\n')
    pt=b''.join(attack.dec3(flag_ct[i:i+16],ek0,ek1,ek2,ek3) for i in range(0,len(flag_ct),16))
    print('FLAG:', pt)
    try: print(pt.decode())
    except: pass

if __name__=='__main__': main()
