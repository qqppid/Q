# Pure-logic state recovery for glibc random()/setstate challenge.
M32=(1<<32)-1; M31=(1<<31)-1
DEG={0:0,1:7,2:15,3:31,4:63}
SEP={0:0,1:3,2:1,3:3,4:1}
FILLDEG={0:1,1:7,2:15,3:31,4:63}

def _inv_mod(a,m):
    return pow(a,-1,m)

def recover_type0(D, outputs):
    # TYPE_0 LCG: s = (s*1103515245+12345)&0x7fffffff ; output == s
    # observed outputs[0] is the (D+1)-th produced value -> absolute step D+1 (1-indexed)
    # array[0] = state before any step. invert (D+1) times from outputs[0].
    A=1103515245; C=12345; MOD=1<<31
    invA=_inv_mod(A,MOD)
    s=outputs[0]
    for _ in range(D+1):
        s=((s-C)*invA)%MOD
    return [s & 0x7fffffff]

def _solve_gf2(eqs, nvars):
    # eqs: list of (mask:int over nvars, rhs:0/1). Gaussian elimination.
    rows=[(m,r) for (m,r) in eqs]
    pivots={}  # bit -> (mask,rhs)
    for mask,rhs in rows:
        m,r=mask,rhs
        for b,(pm,pr) in pivots.items():
            if (m>>b)&1: m^=pm; r^=pr
        if m==0:
            if r!=0: return None,None  # inconsistent
            continue
        pb=(m & -m).bit_length()-1
        for b in list(pivots):
            pm,pr=pivots[b]
            if (pm>>pb)&1: pivots[b]=(pm^m, pr^r)
        pivots[pb]=(m,r)
    # particular solution
    part=0
    for b,(pm,pr) in pivots.items():
        if pr: part|=(1<<b)
    free=[b for b in range(nvars) if b not in pivots]
    # nullspace basis
    basis=[]
    for fb in free:
        vec=1<<fb
        for b,(pm,pr) in pivots.items():
            if (pm>>fb)&1: vec|=(1<<b)
        basis.append(vec)
    return part, basis

def recover_typeN(type, D, outputs):
    deg=DEG[type]; sep=SEP[type]
    K=len(outputs)
    O=outputs
    # B[t] as GF(2) linear form over unknowns u0..u_{deg-1} (= B[0..deg-1]); store as int mask
    Bform=[1<<t for t in range(deg)]
    for t in range(deg,K):
        Bform.append(Bform[t-deg]^Bform[t-sep])
    eqs=[]
    zero_constraints=[]  # (t) with delta==0
    for t in range(deg,K):
        delta=(O[t]-O[t-deg]-O[t-sep])%(1<<31)
        assert delta in (0,1), f"delta={delta} -> wrong model"
        f1=Bform[t-deg]; f2=Bform[t-sep]
        if delta==1:
            eqs.append((f1,1)); eqs.append((f2,1))
        else:
            zero_constraints.append((f1,f2))
    part,basis=_solve_gf2(eqs,deg)
    assert part is not None, "inconsistent GF(2) system"
    # enumerate nullspace to satisfy zero_constraints (not both 1)
    sol=None
    for combo in range(1<<len(basis)):
        u=part
        c=combo
        for bi in basis:
            if c&1: u^=bi
            c>>=1
        ok=True
        for f1,f2 in zero_constraints:
            b1=bin(u&f1).count('1')&1
            b2=bin(u&f2).count('1')&1
            if b1 and b2: ok=False; break
        if ok: sol=u; break
    assert sol is not None, "no consistent LSB assignment"
    B=[ (1 if (bin(sol&Bform[t]).count('1')&1) else 0) for t in range(K)]
    FULL=[ (O[t]<<1)|B[t] for t in range(K)]
    # build buffer state after last produced step (absolute e=D+K-1)
    e=D+K-1
    st=[0]*deg
    for s in range(e-deg+1, e+1):
        t=s-D
        st[(sep+s)%deg]=FULL[t]
    fptr=(sep+e+1)%deg; rptr=(e+1)%deg
    # inverse-step (e+1) times to reach initial array
    for _ in range(e+1):
        pf=(fptr-1)%deg; pr=(rptr-1)%deg
        st[pf]=(st[pf]-st[pr])&M32
        fptr,rptr=pf,pr
    assert (fptr,rptr)==(sep,0), (fptr,rptr,sep)
    return st[:deg]
