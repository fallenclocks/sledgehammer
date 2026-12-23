# Names for nameless classes from the strings that only their own code uses. Scored against the hidden class names.
# usage: words.py <name> [show]
import sys,json,re,collections,random,math; sys.path.insert(0,__import__('os').path.dirname(__import__('os').path.abspath(__file__)))
from peimg import Img
n=sys.argv[1]; O=''
im=Img(O+f'tmp/{n}.bin'); inf=json.load(open(O+f'raw/{n}.out.json')); k=json.load(open(O+f'raw/{n}.key.json'))
F={};
for l in open(O+f'tmp/{n}.str'): r,d,c=json.loads(l); F[r]=(d,c)
callers=collections.defaultdict(set)
for r,(d,c) in F.items():
    for x in c: callers[x].add(r)
def text(r):
    s=im.sec(r)
    if not s: return None
    b=im.m[r:r+300]; e=b.find(b'\0')
    if e>=3 and all(32<=c<127 or c in(9,10) for c in b[:e]): return b[:e].decode()
    m=re.match(rb'(?:[\x20-\x7e]\0){3,150}\0\0',b)
    if m: return m[0][:-2].decode('utf-16le')
tables={int(t):s for t,s in inf['tables'].items()}
own=collections.defaultdict(set)
for t,s in tables.items():
    for f in s: own[f].add(t)
ev={}
for l in open(O+f'tmp/{n}.ev'):
    d=json.loads(l)
    if 'f' in d: ev[d['f']]=d
ct,dt=set(inf['ctors']),set(inf['dtors'])
made=collections.defaultdict(set)
for f in ct|dt:
    L=[e[3] for e in ev[f]['ev'] if e[0]=='S' and isinstance(e[2],list) and e[2]==['a0',0] and e[3] in tables] if f in ev else []
    if L: made[L[-1] if f in ct else L[0]].add(f)
doc={}
for t,s in tables.items():
    A={f for f in s if len(own[f])==1}|made[t]
    for _ in range(2):
        A|={c for f in list(A) for c in F.get(f,((),()))[1] if c in F and callers[c]<=A}
    S=set()
    for f in A:
        for d in F.get(f,((),()))[0]:
            x=text(d)
            if x: S.add(x)
    doc[t]=S
def toks(x): return [w.lower() for w in re.findall(r'[A-Z]?[a-z]{2,}|[A-Z]{3,}(?![a-z])',x) if len(w)>=3]
df=collections.Counter(w for S in doc.values() for w in {w for x in S for w in toks(x)}); N=sum(bool(S) for S in doc.values())
def rank(S):
    tf=collections.Counter()
    for x in S:
        for w in set(toks(x)): tf[w]+=1
    return [w for w,_ in sorted(tf.items(),key=lambda x:(-(1+math.log(x[1]))*math.log((N+1)/df[x[0]]),x[0]))]
def cname(t):
    e=k['tables'].get(str(t)); c=e and (e.get('cls') or (e.get('sym') or [[None]])[0][0])
    if not c: return None
    c=re.sub(r'^\.\?A[VU]','',c).split('@')[0] if c.startswith('.?A') else c.split('::')[-1]
    return None if c.startswith('?$') or '<' in c or 'lambda' in c else c
names={t:cname(t) for t in tables}; names={t:c for t,c in names.items() if c}
nt=collections.Counter(w for c in names.values() for w in set(toks(c)))
key={t:{w for w in toks(c) if nt[w]<=max(2,0.05*len(names))} for t,c in names.items()}; key={t:w for t,w in key.items() if w}
have=[t for t in key if doc[t]]
R={t:rank(doc[t]) for t in have}
match=lambda a,B: any(a==b or (len(b)>=4 and a.startswith(b)) or (len(a)>=4 and b.startswith(a)) for b in B)
def hits(m,top): return sum(any(match(w,key[m[t]]) for w in R[t][:top]) for t in have)
idm={t:t for t in have}; random.seed(5); ctl=[]
for _ in range(20):
    p=have[:]; random.shuffle(p); ctl.append(dict(zip(have,p)))
print(f"{n}: {len(key)} classes with a telling name, {len(have)} have strings of their own; name word is the top word {hits(idm,1)}, in the top 3 {hits(idm,3)}, in the top 10 {hits(idm,10)}; by chance {sum(hits(c,1) for c in ctl)/20:.1f}/{sum(hits(c,3) for c in ctl)/20:.1f}/{sum(hits(c,10) for c in ctl)/20:.1f}")
json.dump({str(t):R[t][:10] for t in have},open(O+f'raw/{n}.words.json','w'))
if len(sys.argv)>2:
    for t in have[:int(sys.argv[2])]: print('  ',names[t],R[t][:6])
