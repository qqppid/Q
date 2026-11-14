import sys,time
from pycryptosat import Solver
from model import SB,K,enc
T=bytes.fromhex('26a00bb240b8b46fb3bb20a3bf6a4387')
class Enc:
    def __init__(s,threads=4):
        s.S=Solver(threads=threads); s.n=0
    def byte(s): r=list(range(s.n+1,s.n+9)); s.n+=8; return r
    def xor(s,outs_ins,const=0):
        # outs_ins: list of bytes (lists of 8 vars); enforce XOR of all = const
        for b in range(8):
            s.S.add_xor_clause([x[b] for x in outs_ins], bool((const>>b)&1))
    def X(s,*ins,const=0):
        o=s.byte(); s.xor([o]+list(ins),const); return o
    def sbox(s,i):
        o=s.byte()
        for x in range(256):
            neg=[(-i[b] if (x>>b)&1 else i[b]) for b in range(8)]
            y=SB[x]
            for b in range(8):
                s.S.add_clause(neg+[o[b] if (y>>b)&1 else -o[b]])
        return o
    def xt(s,a):
        # xtime bits: o0=a7, o1=a0^a7, o2=a1, o3=a2^a7, o4=a3^a7, o5=a4, o6=a5, o7=a6
        o=s.byte()
        m={0:[7],1:[0,7],2:[1],3:[2,7],4:[3,7],5:[4],6:[5],7:[6]}
        for b,src in m.items(): s.S.add_xor_clause([o[b]]+[a[j] for j in src],False)
        return o
    def subw(s,w): return [s.sbox(x) for x in w]
    def xw(s,*ws,const=(0,0,0,0)): return [s.X(*[w[i] for w in ws],const=const[i]) for i in range(4)]
    def ks(s,w,rc):
        w0,w1,w2,w3=w
        w4=s.xw(w0,s.subw(w3[1:]+w3[:1]),const=(rc,0,0,0))
        w5=s.xw(w1,w4); t=s.xw(w2,w5); w6=s.xw(t,s.subw(w4)); w7=s.xw(w3,t,s.subw(w6))
        return [w4,w5,w6,w7]
    def mc_add(s,a,k):
        x=[s.xt(v) for v in a]
        return [s.X(x[i],x[(i+1)%4],a[(i+1)%4],a[(i+2)%4],a[(i+3)%4],k[i]) for i in range(4)]
def build(threads=4):
    e=Enc(threads)
    P=[e.byte() for _ in range(16)]
    w=[P[4*i:4*i+4] for i in range(4)]
    S=[e.xw(w[i],const=tuple(K[4*i:4*i+4])) for i in range(4)]
    rk=w; rc=1
    for r in range(2):
        rk=e.ks(rk,rc); rc*=2
        S=[e.mc_add(e.subw(S[i]),rk[i]) for i in range(4)]
    rk=e.ks(rk,rc)
    S=[e.xw(e.subw(S[i]),rk[i]) for i in range(4)]
    return e,P,[b for col in S for b in col]
def val(sol,byte): return sum((1<<b) for b in range(8) if sol[byte[b]])
if __name__=='__main__':
    import argparse
    ap=argparse.ArgumentParser()
    ap.add_argument('--bits',type=int,default=0)   # number of input bits fixed for this job
    ap.add_argument('--index',type=int,default=0)  # which of the 2**bits slices this job searches
    ap.add_argument('--threads',type=int,default=4)
    a=ap.parse_args()
    # self-test: fix a known input and compare with the reference model
    e,P,C=build(1)
    tp=bytes.fromhex('00112233445566778899aabbccddeeff')
    ok,sol=e.S.solve([(P[i][b] if (tp[i]>>b)&1 else -P[i][b]) for i in range(16) for b in range(8)])
    assert ok and bytes(val(sol,c) for c in C)==enc(tp), 'self-test failed'
    e,P,C=build(a.threads)
    for i in range(16):
        for b in range(8): e.S.add_clause([C[i][b] if (T[i]>>b)&1 else -C[i][b]])
    flat=[P[i][b] for i in range(16) for b in range(8)]
    for k in range(a.bits):
        e.S.add_clause([flat[k] if (a.index>>k)&1 else -flat[k]])
    t=time.time(); ok,sol=e.S.solve()
    print('slice',a.index,'of',1<<a.bits,'result',ok,'seconds',int(time.time()-t),flush=True)
    if ok:
        p=bytes(val(sol,x) for x in P)
        assert enc(p)==T
        print('FOUND',p.hex()); print('FLAG DH{%s}'%p.hex())
        open('result.txt','w').write('DH{%s}\n'%p.hex())
