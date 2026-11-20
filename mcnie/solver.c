/* McNie message-recovery solver (scalar-trick support attack).
   argv[1]=pk hex (119 bytes), argv[2]=ct hex (143 bytes). prints pt hex (71 bytes, uppercase). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define M 19
#define BLK 10
#define N 40
#define K 20
#define L 30
#define NK 20
#define POLY 0x80027u
#define MASK ((1u<<M)-1u)
#define NB (M + BLK*M)   /* 209 unknown bits: mu | w0..w9 */
#define WORDS 4          /* 256-bit bitset */
#define SDIM (M-13)      /* rp=13 -> 6 forms */
#define NROWS (N*SDIM)   /* 240 */

typedef unsigned int gf;

static gf gf_mul(gf a, gf b){
    gf r=0; const gf hb=1u<<(M-1);
    while(b){ if(b&1u) r^=a; b>>=1; if(a&hb) a=((a<<1)^POLY)&MASK; else a=(a<<1)&MASK; }
    return r;
}
static gf gf_pow(gf a,unsigned e){ gf r=1; while(e){ if(e&1) r=gf_mul(r,a); a=gf_mul(a,a); e>>=1;} return r; }
static gf gf_inv(gf a){ return gf_pow(a,(1u<<M)-2u); }

static inline int par(gf x){ return __builtin_popcount(x)&1; }

/* ---- bin2gf faithful to gf.c ---- */
static void bin2gf(const unsigned char*d,long xlen,gf*x){
    long i,j; short res;
    for(i=0;i<xlen;i++)x[i]=0;
    x[0]=d[0]; res=M-8; i=0; j=1;
    while(i<xlen){
        if(res>8){ x[i]|=((gf)d[j])<<(M-res); res-=8; }
        else{ gf a=(gf)d[j]; gf flag=(1u<<res)-1u; x[i]|=(a&flag)<<(M-res); i++; if(i>=xlen)break; x[i]=a>>res; res=M-(8-res);}
        j++;
    }
    for(i=0;i<xlen;i++)x[i]&=MASK;
}
/* gf2bin -> nbytes bytes */
static void gf2bin_bytes(const gf*x,long xlen,unsigned char*out,long nbytes){
    long dlen=(M*xlen-1)/64+1; uint64_t*dd=calloc(dlen,8);
    int res=64; long j=0,i;
    for(i=0;i<xlen;i++){ uint64_t y=x[i]&MASK;
        if(res>=M){ dd[j]|=y<<(64-res); res-=M; if(res==0){res=64;j++;} }
        else{ uint64_t flag=(1ull<<res)-1ull; dd[j]|=(y&flag)<<(64-res); j++; dd[j]=y>>res; res+=64-M; } }
    unsigned char*raw=malloc(dlen*8);
    for(i=0;i<dlen;i++) for(int b=0;b<8;b++) raw[i*8+b]=(dd[i]>>(8*b))&0xff;
    memcpy(out,raw,nbytes); free(raw); free(dd);
}

static int hexval(char c){ if(c>='0'&&c<='9')return c-'0'; if(c>='A'&&c<='F')return c-'A'+10; if(c>='a'&&c<='f')return c-'a'+10; return -1;}
static long parse_hex(const char*s,unsigned char*out){ long n=0; for(const char*p=s;p[0]&&p[1];p+=2){ out[n++]=(hexval(p[0])<<4)|hexval(p[1]); } return n; }

/* bitset helpers over WORDS*64 bits */
static inline void bs_set(uint64_t*r,int b){ r[b>>6]|=1ull<<(b&63); }
static inline int bs_get(const uint64_t*r,int b){ return (r[b>>6]>>(b&63))&1; }
static inline void bs_xor(uint64_t*a,const uint64_t*b){ for(int i=0;i<WORDS;i++)a[i]^=b[i]; }
static inline int bs_zero(const uint64_t*r){ for(int i=0;i<WORDS;i++) if(r[i])return 0; return 1; }

/* global model */
static gf E0v[N];
static gf G[BLK][N];
static gf mc_[N][M];      /* gf_mul(E0v[i],1<<b) */
static gf mg_[N][BLK][M]; /* gf_mul(G[a][i],1<<b) */
static gf c1v[N], c2v[NK];
static gf Fm[L][NK];

static int bin_rank(const gf*x,int n){
    gf b[64]; int rk=0;
    for(int i=0;i<n;i++){ gf cur=x[i]; for(int j=0;j<rk;j++){ gf t=cur^b[j]; if(t<cur)cur=t;} if(cur){ b[rk++]=cur; } }
    return rk;
}

/* xorshift128+ PRNG */
static uint64_t s0,s1;
static uint64_t xrand(void){ uint64_t x=s0,y=s1; s0=y; x^=x<<23; s1=x^y^(x>>17)^(y>>26); return s1+y; }

int main(int argc,char**argv){
    if(argc<3){ fprintf(stderr,"usage: solver pk ct\n"); return 2; }
    unsigned char pkb[256], ctb[256];
    parse_hex(argv[1],pkb); parse_hex(argv[2],ctb);
    gf pkgf[BLK*5], ctgf[N+NK];
    bin2gf(pkb,BLK*5,pkgf);
    bin2gf(ctb,N+NK,ctgf);
    for(int i=0;i<N;i++) c1v[i]=ctgf[i];
    for(int j=0;j<NK;j++) c2v[j]=ctgf[N+j];
    /* reconstruct A (30x10) */
    gf A[L][BLK];
    for(int blk=0;blk<3;blk++){
        for(int t=0;t<BLK;t++) A[blk*BLK][t]=pkgf[blk*BLK+t];
        for(int i=1;i<BLK;i++){ A[blk*BLK+i][0]=A[blk*BLK+i-1][BLK-1]; for(int t=1;t<BLK;t++) A[blk*BLK+i][t]=A[blk*BLK+i-1][t-1]; }
    }
    /* reconstruct F (30x20) */
    for(int i=0;i<L;i++) for(int j=0;j<NK;j++) Fm[i][j]=0;
    for(int i=0;i<NK;i++) Fm[i][i]=1;
    for(int j=0;j<NK;j++) Fm[NK][j]=pkgf[BLK*3+j];
    for(int i=NK+1;i<L;i++){
        Fm[i][0]=Fm[i-1][BLK-1]; Fm[i][BLK]=Fm[i-1][NK-1];
        for(int j=1;j<BLK;j++){ Fm[i][j]=Fm[i-1][j-1]; Fm[i][BLK+j]=Fm[i-1][BLK+j-1]; }
    }
    /* build u-param E0,G then convert to v-param E0v */
    gf E0[N];
    for(int a=0;a<BLK;a++) for(int i=0;i<N;i++) G[a][i]=0;
    for(int j=0;j<NK;j++){ E0[j]=c1v[j]^c2v[j]; for(int a=0;a<BLK;a++) G[a][j]=Fm[K+a][j]; }
    for(int a=0;a<BLK;a++){ int j=K+a; E0[j]=c1v[j]; for(int a2=0;a2<BLK;a2++) G[a2][j]=(a2==a)?1:0; }
    for(int t=0;t<BLK;t++){ int j=L+t; gf acc=c1v[j];
        for(int i2=0;i2<NK;i2++) acc^=gf_mul(c2v[i2],A[i2][t]);
        E0[j]=acc;
        for(int a=0;a<BLK;a++){ gf g=A[K+a][t]; for(int i2=0;i2<NK;i2++) g^=gf_mul(Fm[K+a][i2],A[i2][t]); G[a][j]=g; }
    }
    for(int i=0;i<N;i++){ gf s=E0[i]; for(int a=0;a<BLK;a++) s^=gf_mul(c1v[K+a],G[a][i]); E0v[i]=s; }
    /* precompute mult-by-(1<<b) chunks */
    for(int i=0;i<N;i++) for(int b=0;b<M;b++) mc_[i][b]=gf_mul(E0v[i],1u<<b);
    for(int i=0;i<N;i++) for(int a=0;a<BLK;a++) for(int b=0;b<M;b++) mg_[i][a][b]=gf_mul(G[a][i],1u<<b);

    /* seed PRNG */
    FILE*ur=fopen("/dev/urandom","rb"); if(ur){ if(fread(&s0,8,1,ur)!=1)s0=0x243f6a8885a308d3ull; if(fread(&s1,8,1,ur)!=1)s1=0x13198a2e03707344ull; fclose(ur);} else {s0=88172645463325252ull;s1=0x9e3779b97f4a7c15ull;}
    if(!s0&&!s1)s0=1;

    static uint64_t rows[NROWS][WORDS];
    gf vsol[BLK];
    for(long trial=0;trial<200000;trial++){
        /* random SDIM independent covectors */
        gf forms[SDIM]; int nf=0; gf basis[SDIM]; int nb=0;
        while(nf<SDIM){ gf h=(gf)(xrand()&MASK); if(!h)continue;
            gf cur=h; for(int j=0;j<nb;j++){ gf t=cur^basis[j]; if(t<cur)cur=t;} if(!cur)continue;
            basis[nb++]=cur; forms[nf++]=h; }
        /* build rows */
        int ri=0;
        for(int i=0;i<N;i++) for(int s=0;s<SDIM;s++){
            gf psi=forms[s];
            uint64_t*row=rows[ri++]; row[0]=row[1]=row[2]=row[3]=0;
            gf mu=0; for(int b=0;b<M;b++) if(par(psi&mc_[i][b])) mu|=1u<<b;
            for(int b=0;b<M;b++) if((mu>>b)&1) bs_set(row,b);
            for(int a=0;a<BLK;a++){ gf w=0; for(int b=0;b<M;b++) if(par(psi&mg_[i][a][b])) w|=1u<<b;
                int off=M+a*M; for(int b=0;b<M;b++) if((w>>b)&1) bs_set(row,off+b); }
        }
        /* gaussian elim -> RREF; track pivot columns */
        int pivcol[NB]; int npiv=0;
        uint64_t red[NB][WORDS]; /* reduced rows */
        for(int r=0;r<NROWS;r++){
            uint64_t cur[WORDS]; memcpy(cur,rows[r],sizeof(cur));
            for(int p=0;p<npiv;p++){ if(bs_get(cur,pivcol[p])) bs_xor(cur,red[p]); }
            if(bs_zero(cur)) continue;
            int pc=-1; for(int b=0;b<NB;b++) if(bs_get(cur,b)){pc=b;break;}
            if(pc<0) continue;
            for(int p=0;p<npiv;p++){ if(bs_get(red[p],pc)) bs_xor(red[p],cur); }
            memcpy(red[npiv],cur,sizeof(cur)); pivcol[npiv]=pc; npiv++;
        }
        int nsdim=NB-npiv;
        if(nsdim<1 || nsdim>16) continue;
        /* build nullspace basis */
        char ispiv[NB]; for(int b=0;b<NB;b++) ispiv[b]=0;
        for(int p=0;p<npiv;p++) ispiv[pivcol[p]]=1;
        int freec[NB]; int nfree=0;
        for(int b=0;b<NB;b++) if(!ispiv[b]) freec[nfree++]=b;
        /* nfree==nsdim */
        uint64_t nsb[16][WORDS];
        for(int f=0; f<nsdim; f++){
            uint64_t*h=nsb[f]; h[0]=h[1]=h[2]=h[3]=0; bs_set(h,freec[f]);
            for(int p=0;p<npiv;p++){ if(bs_get(red[p],freec[f])) bs_set(h,pivcol[p]); }
        }
        /* try all nonzero combos */
        int found=0;
        for(unsigned mask=1; mask<(1u<<nsdim); mask++){
            uint64_t vec[WORDS]={0,0,0,0};
            for(int f=0;f<nsdim;f++) if((mask>>f)&1) bs_xor(vec,nsb[f]);
            gf mu=0; for(int b=0;b<M;b++) if(bs_get(vec,b)) mu|=1u<<b;
            if(!mu) continue;
            gf mui=gf_inv(mu);
            gf v[BLK];
            for(int a=0;a<BLK;a++){ gf w=0; int off=M+a*M; for(int b=0;b<M;b++) if(bs_get(vec,off+b)) w|=1u<<b; v[a]=gf_mul(w,mui); }
            gf e[N]; for(int i=0;i<N;i++){ gf s=E0v[i]; for(int a=0;a<BLK;a++) if(v[a]) s^=gf_mul(v[a],G[a][i]); e[i]=s; }
            if(bin_rank(e,N)<=4){ memcpy(vsol,v,sizeof(v)); found=1; break; }
        }
        if(found){
            /* recover m: u_a=c1[20+a]^v_a ; m[j]=c2[j]^sum_a gf_mul(u_a,F[20+a][j]) ; m[20+a]=u_a */
            gf u[BLK]; for(int a=0;a<BLK;a++) u[a]=c1v[K+a]^vsol[a];
            gf m[L];
            for(int j=0;j<NK;j++){ gf acc=c2v[j]; for(int a=0;a<BLK;a++) acc^=gf_mul(u[a],Fm[K+a][j]); m[j]=acc; }
            for(int a=0;a<BLK;a++) m[K+a]=u[a];
            unsigned char pt[71]; gf2bin_bytes(m,L,pt,71);
            for(int i=0;i<71;i++) printf("%02X",pt[i]);
            printf("\n");
            fprintf(stderr,"solved trial=%ld nsdim=%d\n",trial+1,nsdim);
            return 0;
        }
    }
    fprintf(stderr,"FAILED\n");
    return 1;
}
