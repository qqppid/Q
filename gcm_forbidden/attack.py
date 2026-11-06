# AES-GCM nonce-reuse (forbidden) attack: recover H from same-length (msg,tag) pairs,
# then forge a tag for a target message of a length we also have a base pair for.
import sys, os; sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gcmfield import gmul, roots, p_gcd, p_monic, p_add, p_eval, MASK

def _blocks(msg):
    out=[]
    for i in range(0,len(msg),16):
        b=msg[i:i+16]; b=b+b'\x00'*(16-len(b))
        out.append(int.from_bytes(b,'big'))
    return out

def _diff_poly(m_ref, t_ref, m, t):
    """polynomial f(x) with root H from two same-length pairs. coeff index=degree.
       tag = S ^ sum_i C_i x^{nb-i+1(1-indexed)+1} ^ L x ; difference removes S,L.
       For blocks P_1..P_nb: exponent of P_i is (nb - i + 2). plus Δtag at x^0."""
    br=_blocks(m_ref); bb=_blocks(m)
    assert len(br)==len(bb)
    nb=len(br)
    deg=nb+1
    f=[0]*(deg+1)
    for i in range(nb):           # i=0..nb-1 -> block P_{i+1}, exponent nb-(i+1)+2 = nb-i+1
        e=nb-i+1
        f[e]^=(br[i]^bb[i])
    f[0]^=int.from_bytes(t_ref,'big')^int.from_bytes(t,'big')
    # trim
    while len(f)>1 and f[-1]==0: f.pop()
    return f

def recover_H(pairs):
    """pairs: list of (msg_bytes, tag_bytes), ALL SAME BYTE LENGTH. Returns set of H candidates."""
    (m0,t0)=pairs[0]
    polys=[_diff_poly(m0,t0,m,t) for (m,t) in pairs[1:]]
    polys=[p for p in polys if not (len(p)==1 and p[0]==0)]
    g=polys[0]
    for p in polys[1:]:
        g=p_gcd(g,p)
        if len(g)==2: break
    g=p_monic(g)
    if len(g)==2:
        return [g[0]]   # x + c -> root c
    # otherwise find all roots and filter
    cand=roots(g)
    # validate each candidate against all polys
    good=[]
    for h in cand:
        if all(p_eval(p,h)==0 for p in polys):
            good.append(h)
    return good

def forge(H, base_msg, base_tag, target_msg):
    """base_msg and target_msg MUST have identical byte length."""
    assert len(base_msg)==len(target_msg)
    br=_blocks(base_msg); bt=_blocks(target_msg)
    nb=len(br)
    acc=int.from_bytes(base_tag,'big')
    for i in range(nb):
        e=nb-i+1
        # H^e
        he=_gpow(H,e)
        acc^=gmul(br[i]^bt[i], he)
    return acc.to_bytes(16,'big')

def _gpow(x,e):
    r=1<<127; b=x
    while e:
        if e&1: r=gmul(r,b)
        b=gmul(b,b); e>>=1
    return r
