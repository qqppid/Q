import struct
SB=[0]*256
def _init():
    p=q=1
    while True:
        p=p^((p<<1)&0xff)^(0x1b if p&0x80 else 0)
        q^=q<<1; q^=q<<2; q^=q<<4; q&=0xff
        if q&0x80: q^=0x09
        x=q^((q<<1|q>>7)&0xff)^((q<<2|q>>6)&0xff)^((q<<3|q>>5)&0xff)^((q<<4|q>>4)&0xff)
        SB[p]=x^0x63
        if p==1: break
    SB[0]=0x63
_init()
ISB=[0]*256
for i,v in enumerate(SB): ISB[v]=i
xt=lambda a:((a<<1)^(0x1b if a&0x80 else 0))&0xff
def subw(w): return bytes(SB[x] for x in w)
def xw(*ws):
    r=bytearray(4)
    for w in ws:
        for i in range(4): r[i]^=w[i]
    return bytes(r)
def ks(w,rc):
    w0,w1,w2,w3=w
    w4=xw(w0,subw(w3[1:]+w3[:1]),bytes([rc,0,0,0]))
    w5=xw(w1,w4); t=xw(w2,w5); w6=xw(t,subw(w4)); w7=xw(w3,t,subw(w6))
    return [w4,w5,w6,w7]
def mc(col):
    a=col; return bytes(xt(a[i])^xt(a[(i+1)%4])^a[(i+1)%4]^a[(i+2)%4]^a[(i+3)%4] for i in range(4))
K=bytes.fromhex('85d8b5a40f0f566420d20981229a99c9')
def enc(P,nfinal=1):
    w=[P[4*i:4*i+4] for i in range(4)]
    S=[xw(w[i],K[4*i:4*i+4]) for i in range(4)]
    rk=w; rc=1
    for r in range(2):
        rk=ks(rk,rc); rc*=2
        S=[xw(mc(subw(S[i])),rk[i]) for i in range(4)]
    rk=ks(rk,rc)
    S=[xw(subw(S[i]),rk[i]) for i in range(4)]
    return b''.join(S)
