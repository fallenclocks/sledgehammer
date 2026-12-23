# flow.py: reads what `saveflow trace` wrote and turns bytes into tokens with a source. No names, no format knowledge.
import bisect,struct,collections
VIA=1<<62; SETB=1<<63; MANY=(1<<64)-1
class Snap:
    def __init__(s,p):
        s.f=open(p,'rb'); s.R=[]
        for l in open(p+'.txt'):
            f=l.split()
            if f[0]=='R': s.R.append((int(f[1],16),int(f[2],16),int(f[3],16),int(f[4]),f[5] if len(f)>5 else ''))
        s.R.sort(); s.S=[r[0] for r in s.R]
        # address ranges of the libraries: from a library's first page to its last named one
        s.L=[]
        for r in s.R:
            if r[4].lower().endswith('.dll'):
                s.f.seek(r[2]); h=s.f.read(4096)
                if h[:2]==b'MZ':
                    e=struct.unpack_from('<I',h,0x3c)[0]
                    if e<4000-84: s.L.append((r[0],r[0]+struct.unpack_from('<I',h,e+24+56)[0]))
        s.L.sort(); s.LS=[x[0] for x in s.L]
    def lib(s,a):
        i=bisect.bisect_right(s.LS,a)-1; return i>=0 and a<s.L[i][1]
    def region(s,a):
        i=bisect.bisect_right(s.S,a)-1
        return s.R[i] if i>=0 and a<s.R[i][0]+s.R[i][1] else None
    def read(s,a,n):
        r=s.region(a)
        if not r: return None
        s.f.seek(r[2]+a-r[0]); return s.f.read(n)
    def u64(s,a):
        b=s.read(a,8); return struct.unpack('<Q',b)[0] if b and len(b)==8 else None
    def writable(s,a): r=s.region(a); return bool(r and r[3]&1)
    def is_ptr(s,a):
        v=s.u64(a&~7); return v is not None and v>0x70000000 and s.region(v) is not None
class Trace:
    def __init__(t,p,snap):
        t.files=[]; t.streams=[]; t.sets={}; t.acc={}; t.br=[]; t.snap=snap; L=open(p).read().split('\n'); i=0
        while i<len(L):
            l=L[i]
            if l.startswith('FILE ') or l.startswith('STREAM '):
                d=dict(head=l,bytes=bytes.fromhex(L[i+1]),labels=[int(x,16) for x in L[i+2].split()],steps=[int(x) for x in L[i+3].split()])
                if l[0]=='F': d['path']=l.split(' ',3)[3]; d['stack']=[int(x,16) for x in l.split(' ')[2].split(',') if x]; t.files.append(d)
                else: f=l.split(' '); d['site']=int(f[1],16); d['cells']=int(f[2]); t.streams.append(d)
                i+=4; continue
            if l.startswith('SET '): f=l.split(); t.sets[int(f[1],16)]=[int(x,16) for x in f[2:]]
            elif l.startswith('A '): f=l.split(); t.acc[int(f[1],16)]=(int(f[2]),int(f[3]),int(f[4],16),int(f[5],16),int(f[6],16),int(f[7]))
            elif l.startswith('B '): f=l.split(); t.br.append((int(f[1]),int(f[2],16),[int(x,16) for x in f[3:]]))
            i+=1
        t.AK=sorted(t.acc)
    def src(t,l):
        if l==0: return []
        if l==MANY: return None
        return t.sets[l] if l&SETB else [l]
    def cell(t,a):
        """start and size of the field that byte a belongs to, from how the code read it"""
        best=None
        for s in range(8):
            c=t.acc.get(a-s)
            if c and c[0]>s and c[0]<=8 and (a-s)%min(c[0],8)==0: 
                if best is None or c[0]>best[1]: best=(a-s,c[0])
        return best or (a,1)
    def block(t,a):
        i=bisect.bisect_right(t.AK,a)-1
        while i>=0 and a-t.AK[i]<4096:
            c=t.acc[t.AK[i]]
            if t.AK[i]+c[0]>a: return t.AK[i]
            i-=1
        return a
    def path(t,a,depth=0):
        """how the code got to a: static address, or [pointer cell]+offset, back to a static address"""
        base=t.snap.base; end=t.snap.end
        if base<=a<end: return 'exe+%x'%(a-base)
        k=a if a in t.acc else t.block(a); c=t.acc.get(k)
        if depth>12 or not c or not c[3]: return '?%x'%a
        v=t.snap.u64(c[3]); return '[%s]%+x'%(t.path(c[3],depth+1),a-v)

def tokens(t,d,strict=5):
    """splits a byte string into tokens by source. Returns list of dict(at,n,kind,src=[ranked (addr,size,how)])"""
    sn=t.snap; B=d['bytes']; W={}; C={}
    def w(a):
        # writable memory that is not a library's own data
        if a not in W: r=sn.region(a); W[a]=bool(r and r[3]&1 and not r[4].endswith('.dll') and not sn.lib(a))
        return W[a]
    def cell(a):
        if a not in C: C[a]=t.cell(a)
        return C[a]
    per=[]; cover=collections.Counter()
    memo={}
    for l in d['labels']:
        if l not in memo:
            s=t.src(l)
            memo[l]=None if s is None else ({a for a in s if not a&VIA and w(a)},{a&~VIA for a in s if a&VIA and w(a&~VIA)})
        per.append(memo[l])
        if memo[l]:
            for c in {cell(a) for a in memo[l][0]|memo[l][1]}: cover[c]+=1
    # plumbing: a cell that takes part in many bytes which otherwise have nothing in common
    others=collections.defaultdict(set)
    for l,p in memo.items():
        if not p: continue
        cs={cell(a) for a in p[0]|p[1]}
        if len(cs)<2: continue
        m=sorted(cs,key=lambda c:(cover[c],c))[:2]
        for c in cs: others[c].add(m[0] if m[0]!=c else m[1])
    plumb={c for c,o in others.items() if len(o)>=strict and cover[c]>=strict}
    prim=[]
    for p in per:
        if p is None: prim.append(None); continue
        v={a for a in p[0] if cell(a) not in plumb}; x={a for a in p[1] if cell(a) not in plumb}
        v0=v
        # one byte picked out of a table by a value: the value is the source
        if x and all(cell(a)[1]==1 for a in v): v,x,how=x,v,'index'
        else: how='value'
        if not v and x: v,x,how=x,v,'index'
        prim.append((v,x,how))
    out=[]; i=0; n=len(B)
    def cells(i): return {cell(a) for a in prim[i][0]}
    while i<n:
        if prim[i] is None:
            j=i
            while j<n and prim[j] is None: j+=1
            out.append(dict(at=i,n=j-i,kind='mixed',src=[])); i=j; continue
        c=cells(i)
        if not c:
            j=i
            while j<n and prim[j] is not None and not cells(j): j+=1
            out.append(dict(at=i,n=j-i,kind='const',src=[])); i=j; continue
        j=i+1; common=set(c); allc=collections.Counter(c); v=prim[i][0]; how=prim[i][2]
        if len(v)==1 and how=='value' and next(iter(c))[1]==1:   # bytes copied one to one: follow the addresses
            a=next(iter(v)); step=0
            while j<n and prim[j] is not None and len(prim[j][0])==1 and prim[j][2]=='value':
                b=next(iter(prim[j][0])); q=b-a
                if q not in(1,-1) or (step and q!=step): break
                step=q; a=b; j+=1
            lo=min(next(iter(v)),a); out.append(dict(at=i,n=j-i,kind='bytes',src=[(lo,j-i,'copy')],rev=step<0)); i=j; continue
        while j<n and prim[j] is not None:
            k=cells(j)
            if not (k&common): break
            common&=k; allc.update(k); j+=1
        rank=sorted(allc.items(),key=lambda x:(-x[1],cover[x[0]],x[0][0]))
        src=[(a[0],a[1],how) for a,_ in rank]
        src+=[(a[0],a[1],'other') for a in {cell(q) for q in prim[i][1]} if (a[0],a[1],how) not in src]
        t0=dict(at=i,n=j-i,kind='num',src=src); i=j
        # one constant byte inside a value, such as a decimal point, does not end it
        if len(out)>1 and out[-1]['kind']=='const' and out[-1]['n']==1 and out[-2]['kind']=='num' and out[-2]['src'][0][:2]==src[0][:2]:
            out.pop(); q=out.pop(); t0['at']=q['at']; t0['n']+=1+q['n']; t0['src']=q['src']
        out.append(t0)
    return out

def deciders(t,d,toks,span=20000):
    """for each constant token: the cells tested by branches between the reading of the value before it and the reading of the value after it,
    and hardly anywhere else. A yes/no value that a branch turned into a byte leaves its trace here and nowhere else."""
    sn=t.snap; st=[b[0] for b in t.br]; times=collections.Counter()
    for b in t.br:
        for c in {t.cell(a) for a in b[2] if not a&VIA}: times[c]+=1
    read=lambda k: t.acc.get(k['src'][0][0],(0,)*6)[5] if k['src'] else 0
    for i,k in enumerate(toks):
        if k['kind']!='const': continue
        lo=read(toks[i-1]) if i else 0; hi=read(toks[i+1]) if i+1<len(toks) else 0
        if not(0<lo<hi<lo+span): continue
        c=collections.Counter()
        for b in t.br[bisect.bisect_right(st,lo):bisect.bisect_right(st,hi)]:
            for x in {t.cell(a) for a in b[2] if not a&VIA and sn.writable(a) and not sn.lib(a)}: c[x]+=1
        own={toks[i-1]['src'][0][:2],toks[i+1]['src'][0][:2]}
        k['decided']=[x for x,n in c.most_common() if n>=0.8*times[x] and x not in own]

def deciders_exact(t,d,toks):
    """the same with exact write times (buffer runs): per constant byte, the cells tested between the write before it and its own write. Returns {byte position: [cells]}"""
    sn=t.snap; st=[b[0] for b in t.br]; times=collections.Counter(); S=d['steps']; out={}
    for b in t.br:
        for c in {t.cell(a) for a in b[2] if not a&VIA}: times[c]+=1
    for k in toks:
        if k['kind']!='const': continue
        for i in range(k['at'],k['at']+k['n']):
            if not i or S[i-1]>=S[i]: continue
            c=collections.Counter()
            for b in t.br[bisect.bisect_right(st,S[i-1]):bisect.bisect_right(st,S[i])]:
                for x in {t.cell(a) for a in b[2] if not a&VIA and sn.writable(a) and not sn.lib(a)}: c[x]+=1
            g=[x for x,n in c.most_common() if n>=0.8*times[x]]
            if g: out[i]=g
    return out
