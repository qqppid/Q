# GF(2^128) arithmetic in GCM (NIST SP800-38D) convention, plus polynomial ops.
R = 0xe1 << 120
MASK = (1<<128)-1

def gmul(x, y):
    z = 0; v = x
    for i in range(128):
        if (y >> (127 - i)) & 1:
            z ^= v
        if v & 1:
            v = (v >> 1) ^ R
        else:
            v >>= 1
    return z & MASK

def gpow(x, e):
    r = 1<<127  # multiplicative identity? NO: identity in this rep is the element "1"
    # In GCM field, the identity element as a 128-bit int: the polynomial 1 -> bit for x^0.
    # Representation: bit 127 (MSB) is x^0 coefficient. So "1" = 1<<127.
    r = 1<<127
    b = x
    while e:
        if e & 1: r = gmul(r, b)
        b = gmul(b, b); e >>= 1
    return r

def ginv(x):
    return gpow(x, (1<<128)-2)

# ---- polynomials over GF(2^128): list of coeffs, index = degree, each a 128-bit int ----
def p_trim(p):
    while len(p) > 1 and p[-1] == 0: p.pop()
    return p
def p_add(a, b):
    n = max(len(a), len(b)); r=[0]*n
    for i in range(len(a)): r[i]^=a[i]
    for i in range(len(b)): r[i]^=b[i]
    return p_trim(r)
def p_scale(a, c):
    return [gmul(x,c) for x in a]
def p_mul(a, b):
    r=[0]*(len(a)+len(b)-1)
    for i,ai in enumerate(a):
        if ai==0: continue
        for j,bj in enumerate(b):
            if bj: r[i+j]^=gmul(ai,bj)
    return p_trim(r)
def p_divmod(a, b):
    a=a[:]; b=p_trim(b[:])
    db=len(b)-1; lead_inv=ginv(b[-1])
    q=[0]*(max(len(a)-db,0) if len(a)>=len(b) else 1)
    while len(a)-1 >= db and p_trim(a[:])!=[0]:
        da=len(a)-1
        if a[-1]==0: a.pop(); continue
        c=gmul(a[-1], lead_inv); shift=da-db
        if shift>=len(q): q+= [0]*(shift-len(q)+1)
        q[shift]^=c
        for i,bi in enumerate(b):
            a[shift+i]^=gmul(bi,c)
        a=p_trim(a)
        if len(a)-1==da and a[-1]!=0: break
    return p_trim(q), p_trim(a)
def p_mod(a,b):
    return p_divmod(a,b)[1]
def p_gcd(a,b):
    a=p_trim(a[:]); b=p_trim(b[:])
    while not (len(b)==1 and b[0]==0):
        a,b=b,p_mod(a,b)
    return a
def p_monic(a):
    a=p_trim(a[:]); inv=ginv(a[-1]); return [gmul(x,inv) for x in a]

def p_eval(a, x):
    r=0
    for c in reversed(a):
        r=gmul(r,x)^c
    return r

def x_pow_2_128_mod(f):
    # compute x^(2^128) mod f  by repeated squaring of x
    f=p_monic(f)
    cur=[0,1<<127]  # polynomial "x" = coeff[1]=1(field identity 1<<127), coeff[0]=0
    # square 128 times: cur = cur^2 mod f
    for _ in range(128):
        cur=p_mod(p_mul(cur,cur), f)
    return cur

def roots(f):
    # find all roots in GF(2^128) of poly f via Rabin: g=gcd(f, x^(2^128)-x)
    f=p_monic(f)
    xp=x_pow_2_128_mod(f)
    # x^(2^128) - x  == xp - x
    xp=p_add(xp[:], [0,1<<127])
    g=p_gcd(f, xp)
    g=p_monic(g)
    # now g is product of (x - root) distinct linear factors; split by trial since degree small
    res=[]
    def rec(poly):
        poly=p_monic(poly)
        if len(poly)==1: return
        if len(poly)==2:  # x + c  => root = c (since x - root, over GF2 minus=xor) root=poly[0]
            res.append(poly[0]); return
        # equal-degree splitting attempt with random linear trace maps -- but degrees tiny;
        # brute: try factoring by testing gcd with (x + a)? we don't know a. Use trace.
        # Simpler: since all roots distinct and few, use Cantor-Zassenhaus with random poly.
        import secrets
        while True:
            r=[secrets.randbits(128), 1<<127]  # random monic linear x + rand
            # compute r^((2^128-1)/1)... use trace: T(x)=x+x^2+...+x^(2^127)
            t=[0, 1<<127]  # start x
            acc=[0]  # 0
            cur=t[:]
            for _ in range(128):
                acc=p_add(acc, cur)
                cur=p_mod(p_mul(cur,cur), poly)
            # acc = trace polynomial mod poly ; but we need trace of (a*x+b)? use linear map on random
            # Use trace of (s * x) for random s
            import secrets as _s
            s=_s.randbits(128)|1
            tr=[0]
            cur=[0, s]  # s*x
            for _ in range(128):
                tr=p_add(tr,cur)
                cur=p_mod(p_mul(cur,cur),poly)
            g1=p_gcd(poly, tr)
            g1=p_monic(g1)
            if 1<len(g1)<len(poly):
                rec(g1); rec(p_divmod(poly,g1)[0]); return
    rec(g)
    return res
