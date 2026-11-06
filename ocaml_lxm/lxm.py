MASK=(1<<64)-1
M=0xd1342543de82ef95
C=0xdaba0b6eb09322e3
Cinv=pow(C,-1,1<<64)
Minv=pow(M,-1,1<<64)

def rotl(x,k): return ((x<<k)|(x>>(64-k)))&MASK

class LXM:
    def __init__(self,a,s,x0,x1):
        self.a=a&MASK; self.s=s&MASK; self.x=[x0&MASK,x1&MASK]
    def next(self):
        z=(self.s+self.x[0])&MASK
        z=((z^(z>>32))*C)&MASK
        z=((z^(z>>32))*C)&MASK
        z=(z^(z>>32))
        self.s=(self.s*M+self.a)&MASK
        q0,q1=self.x
        q1^=q0
        q0=rotl(q0,24)
        q0=q0^q1^((q1<<16)&MASK)
        q1=rotl(q1,37)
        self.x=[q0&MASK,q1&MASK]
        return z&MASK

def unmix(out):
    out&=MASK
    zB=out^(out>>32)
    t=(zB*Cinv)&MASK
    zA=t^(t>>32)
    u=(zA*Cinv)&MASK
    w=u^(u>>32)
    return w   # w = s + x0 (mod 2^64)

def xoro_step(x0,x1):
    q0,q1=x0,x1
    q1^=q0
    q0=rotl(q0,24)
    q0=q0^q1^((q1<<16)&MASK)
    q1=rotl(q1,37)
    return q0&MASK,q1&MASK

def solve(outs):
    """outs: list of >=130 unsigned 64-bit LXM outputs in order.
       returns initial state (a,s0,x0,x1) reproducing them."""
    n=len(outs)
    W=[unmix(o) for o in outs]
    # --- recover xoroshiro init via GF(2) on bit0 of x0_i ---
    # x0_i[0] = W[i][0] ^ s_i[0]; s_i[0] = s0[0] ^ (i&1)  (since M,a odd)
    # unknowns: 128 x_init bits (x0_0 bits 0..63, x1_0 bits 0..63) + s0b0
    # Build basis response: bit0 of x0 at step i for each unit x_init vector.
    NV=129  # 128 xinit + 1 (s0[0])
    # response[i] as bitmask over NV variables (var k = xinit bit k for k<128, var128 = s0b0)
    # precompute x0_i[0] contribution of each xinit basis bit
    rows=[]
    # simulate each basis vector through steps
    # We need bit0 of x0 at steps 0..n-1 for each of 128 basis vectors.
    contrib=[[0]*n for _ in range(128)]
    for k in range(128):
        if k<64: st=(1<<k,0)
        else: st=(0,1<<(k-64))
        x0,x1=st
        for i in range(n):
            contrib[k][i]=x0&1
            x0,x1=xoro_step(x0,x1)
    # equation per i: XOR_k (contrib[k][i]*xk) ^ s0b0 ^ (i&1) = W[i]&1
    eqs=[]
    for i in range(n):
        mask=0
        for k in range(128):
            if contrib[k][i]: mask|=(1<<k)
        mask|=(1<<128)  # s0b0 coefficient always 1
        rhs=(W[i]&1)^(i&1)
        eqs.append((mask,rhs))
    sol=_gf2_solve(eqs,NV)
    assert sol is not None,"gf2 unsolvable"
    x0_0=sol&((1<<64)-1)
    x1_0=(sol>>64)&((1<<64)-1)
    # --- now compute full x0_i, then s_i = W[i]-x0_i, recover a ---
    x0,x1=x0_0,x1_0
    xs=[]
    for i in range(n):
        xs.append(x0)
        x0,x1=xoro_step(x0,x1)
    S=[(W[i]-xs[i])&MASK for i in range(n)]
    # s_{i+1} = s_i*M + a  => a = s_{i+1}-s_i*M
    a=(S[1]-(S[0]*M))&MASK
    # verify
    for i in range(1,n):
        if (S[i-1]*M+a)&MASK != S[i]:
            raise AssertionError("LCG inconsistent at %d"%i)
    s0=S[0]
    return a,s0,x0_0,x1_0

def _gf2_solve(eqs,nvars):
    piv={}
    for mask,rhs in eqs:
        m,r=mask,rhs
        for b,(pm,pr) in piv.items():
            if (m>>b)&1: m^=pm; r^=pr
        if m==0:
            if r: return None
            continue
        pb=(m&-m).bit_length()-1
        for b in list(piv):
            pm,pr=piv[b]
            if (pm>>pb)&1: piv[b]=(pm^m,pr^r)
        piv[pb]=(m,r)
    sol=0
    for b,(pm,pr) in piv.items():
        if pr: sol|=(1<<b)
    return sol
