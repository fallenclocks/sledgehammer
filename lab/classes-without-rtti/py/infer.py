# The method: from symbolic events of a program WITHOUT names to tables, constructors, destructors, sizes and parents.
# usage: infer.py <hidden exe> <events> <out.json>
import json,sys,os,collections,re
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from peimg import Img
CD=collections.defaultdict; CT=collections.Counter
def infer(exe,evf,opts={}):
    im=Img(exe); B=im.base; F={}
    for l in open(evf):
        d=json.loads(l)
        if 'starts' in d: leas=set(d['leas'])
        else: F[d['f']]=d
    ro=lambda r: (im.sec(r) or (0,0,0,1<<31))[3]&0x80000000==0
    code=lambda r: im.u64(r)-B if im.is_code(im.u64(r)-B) else None
    # 1. tables: read-only addresses that begin with a function pointer and are written into an object
    P=CD(CT)
    for f,d in F.items():
        for e in d['ev']:
            if e[0]=='S' and ro(e[3]): P[e[3]][str(e[2][0])[0] if e[2] else 'u']+=1
    static=set()
    for r in im.relocs():
        v=im.u64(r)-B
        if 0<v<im.size and v%8==0 and not im.is_code(v) and ro(v) and code(v) is not None and not ro(r): static.add(v)
    bounds=set(P)|leas|static
    tables={}
    for t in sorted(set(P)|static):
        s=[]; r=t
        while (r==t or r not in bounds) and code(r) is not None and len(s)<2000: s.append(code(r)); r+=8
        tables[t]=s
    # follow plain jump stubs
    def real(f,n=0):
        b=im.m[f:f+5]
        if n<4 and len(b)==5 and b[0]==0xE9:
            import struct
            g=f+5+struct.unpack('<i',b[1:])[0]
            if im.is_code(g): return real(g,n+1)
        return f
    # 2. deleting destructors: a table entry that tests the low bit of its second argument, and frees its first
    owner=CD(set)
    for t,s in tables.items():
        for i,f in enumerate(s): owner[f].add((t,i)); owner[real(f)].add((t,i))
    deld={}; freev=CT()
    for f,d in F.items():
        if not d['t1'] or f not in owner: continue
        c=[e for e in d['ev'] if e[0]=='C' and isinstance(e[3],list) and e[3][0]=='a0']
        deld[f]=c
        for e in c:
            if isinstance(e[4],list) and e[4][0]=='n' and 8<=e[4][1]<1<<24: freev[e[2]]+=1
    frees={g for g,n in freev.items() if n>=3 and n>=0.02*sum(freev.values())}
    size=CD(CT)
    for f,c in deld.items():
        for e in c:
            if e[2] in frees and isinstance(e[4],list) and e[4][0]=='n':
                for t,i in owner[f]:
                    size[t][e[4][1]]+=1
    # 3. destructors and constructors
    stores0={f for f,d in F.items() if any(e[0]=='S' and isinstance(e[2],list) and e[2][0]=='a0' and e[3] in tables for e in d['ev'])}
    dt=set(deld); todo=list(deld)
    while todo:
        f=todo.pop()
        for e in F.get(f,{'ev':[]})['ev']:
            if e[0]=='C' and isinstance(e[3],list) and e[3][0]=='a0' and isinstance(e[2],int):
                g=real(e[2])
                if g in stores0 and g not in dt and F[g]['ret']!=[['a0',0]]: dt.add(g); todo.append(g)
    ct=set()
    for f in stores0:
        if f in dt: continue
        if F[f]['ret']==[['a0',0]]: ct.add(f)
        elif F[f]['ret']: dt.add(f)
    if not ct and stores0:
        # GCC and Clang for GNU: a constructor returns nothing. The order of calling the base's function and writing the own table tells
        dt=set(deld); up=CD(set)
        for f in stores0:
            own=[(e[1],e[2][1]) for e in F[f]['ev'] if e[0]=='S' and isinstance(e[2],list) and e[2][0]=='a0']
            seq=[('S',e[2][1]) if e[0]=='S' and isinstance(e[2],list) and e[2][0]=='a0' and e[3] in tables else ('C',e[3][1],real(e[2])) if e[0]=='C' and isinstance(e[2],int) and isinstance(e[3],list) and e[3][0]=='a0' and real(e[2]) in stores0 and real(e[2])!=f else None for e in F[f]['ev']]
            seq=[x for x in seq if x]
            z=[x for x in seq if x[1]==0]
            if len({x[0] for x in z})<2: continue
            (ct if z[0][0]=='C' else dt).add(f)
            for x in z:
                if x[0]=='C': up[x[2]].add('c' if z[0][0]=='C' else 'd')
        for _ in range(8):
            for g,k in list(up.items()):
                if g in ct or g in dt or len(k)!=1: continue
                (ct if k=={'c'} else dt).add(g)
    # a function that runs a known constructor on the object and then writes a table over it is a constructor too,
    # even when it does not hand the object back (placement construction)
    strong=set()
    todo=list(deld)
    while todo:
        f=todo.pop()
        for e in F.get(f,{'ev':[]})['ev']:
            if e[0]=='C' and isinstance(e[3],list) and e[3][0]=='a0' and isinstance(e[2],int):
                g=real(e[2])
                if g in dt and g not in strong: strong.add(g); todo.append(g)
    moved=True
    while moved:
        moved=False
        for f in list(dt-strong-set(deld)):
            made=set()
            for e in F[f]['ev']:
                if e[0]=='C' and isinstance(e[2],int) and isinstance(e[3],list) and e[3][0]=='a0' and real(e[2]) in ct: made.add(e[3][1])
                elif e[0]=='S' and isinstance(e[2],list) and e[2][0]=='a0' and e[2][1] in made and e[3] in tables:
                    dt.discard(f); ct.add(f); moved=True; break
    # 4. what each constructor leaves behind and each destructor starts with, at each offset
    memo={}
    def seqs(f,depth=0):
        """root -> offset -> list of (table, how) in order"""
        if f in memo: return memo[f]
        memo[f]={}; out=CD(lambda: CD(list))
        for e in F[f]['ev']:
            if e[0]=='S' and e[3] in tables and isinstance(e[2],list): out[e[2][0]][e[2][1]].append((e[3],'s',e[1]))
            elif e[0]=='C' and isinstance(e[3],list) and isinstance(e[2],int) and depth<12:
                g=real(e[2])
                if g in ct or (g in dt and g not in deld):
                    for o,L in seqs(g,depth+1).get('a0',{}).items():
                        if o<0: continue
                        out[e[3][0]][e[3][1]+o].append((L[-1][0],'c',e[1]) if g in ct else (L[0][0],'d',e[1]))
        memo[f]=out; return out
    share=CT(f for t in tables for f in set(tables[t]))
    pure={f for f,n in share.items() if sum(1 for t in tables if tables[t].count(f)>2)>=3} if len(tables)<20000 else set()
    def alike(a,b):
        n=0
        for x,y in zip(tables[a],tables[b]):
            if x==y and x not in pure: n+=1
        return n
    W=CD(CT); why=CD(CT); sec=CD(CT); alloc=CT(); newsize=CD(CT)
    for f in F:
        k='c' if f in ct else 'd' if f in dt else '?'
        S=seqs(f)
        for root,offs in S.items():
            for o,L in offs.items():
                for (x,hx,_),(y,hy,_) in zip(L,L[1:]):
                    if x==y: continue
                    if hx=='c' and hy=='s': d='c'
                    elif hx=='s' and hy=='d': d='d'
                    elif root=='a0' and k!='?': d=k
                    elif root[0]=='r': d='c'
                    elif 'c' in (hx,hy) and 'd' not in (hx,hy) and hy!='c': d='c'
                    elif 'd' in (hx,hy) and 'c' not in (hx,hy) and hx!='d': d='d'
                    else: continue
                    p,c=(x,y) if d=='c' else (y,x)
                    if root!='a0' and not alike(p,c) and hx==hy=='s' and root[0]!='r': continue
                    W[c][p]+=1; why[(c,p)][k+root[0]+hx+hy]+=1
            if root=='a0' and k=='c' and 0 in offs:
                for o,L in offs.items():
                    if o>0: sec[offs[0][-1][0]][(o,L[-1][0])]+=1
    # 5. sizes from allocations: the call whose result becomes the object, with a plain number among its arguments
    calls={}
    for f,d in F.items():
        sites={e[1]:e for e in d['ev'] if e[0]=='C'}
        for root,offs in seqs(f).items():
            if root[0]!='r' or 0 not in offs: continue
            e=sites.get(int(root[1:]))
            if not e: continue
            final=[x for x in offs[0] if x[1]!='d']
            if not final: continue
            for i in range(4):
                a=e[3+i]
                if isinstance(a,list) and a[0]=='n' and 8<=a[1]<1<<24: alloc[(str(e[2]),i)]+=1; calls.setdefault((str(e[2]),i),[]).append((final[-1][0],a[1],max(offs)))
    # an allocator is one that agrees with the sizes the deleting destructors give, or is used often
    good={}
    for key,L in calls.items():
        ag=sum(1 for t,n,_ in L if size.get(t) and n==size[t].most_common(1)[0][0]); no=sum(1 for t,n,_ in L if size.get(t) and n!=size[t].most_common(1)[0][0])
        fits=all(n>=m+8 for _,n,m in L)
        good[key]=(ag,no,len(L),fits)
    use={k for k,(ag,no,n,fits) in good.items() if fits and ag>=no*3 and (ag>0 or n>=3)}
    for key in use:
        for t,n,_ in calls[key]: newsize[t][n]+=1
    # 6. one parent for each table
    par={}; W=dict(W)
    for c,L in W.items():
        best=L.most_common(); top=[p for p,n in best if n*3>=best[0][1] and W.get(p,{}).get(c,0)<n]
        # the nearest: a candidate that itself comes from another candidate wins
        def up(p,seen=()):
            r=set()
            for q in W.get(p,{}):
                if q not in seen and q!=p: r|={q}|up(q,seen+(p,)) if len(seen)<8 else {q}
            return r
        near=[p for p in top if not any(q!=p and p in up(q) for q in top)] or top
        if near: par[c]=near[0]
    # 7. where no order was seen: the table with most entries in common at the same places, if it is known to be somebody's base
    # or holds "pure" entries. Entries that turn up at many different places are folded bodies and count for nothing.
    places=CD(set)
    for t,s in tables.items():
        for i,f in enumerate(s): places[f].add(i)
    index=CD(set)
    for t,s in tables.items():
        for i,f in enumerate(s):
            if len(places[f])==1: index[(i,f)].add(t)
    bases={p for p in par.values()}
    # which tables are ever the last one written into a fresh object (an abstract class never is)
    final=CT()
    for f in F:
        for root,offs in seqs(f).items():
            if root[0] in 'rsg':
                for o,L in offs.items():
                    L=[x for x in L if x[1]!='d']
                    if L: final[L[-1][0]]+=1
    for t in static: final[t]+=1
    # the "pure virtual" stub: in many tables, several times in one, and those tables are never the last one written
    pv=CT(); fin=CT()
    for t,s in tables.items():
        for f,n in CT(s).items():
            pv[f]+=n; fin[f]+=n*(final[t]>0)
    cand=[(n,f) for f,n in pv.items() if n>=10 and fin[f]<=0.1*n and len(places[f])>=3]
    purecall=max(cand)[1] if cand else None
    abstract={t for t,s in tables.items() if purecall in s}
    fall={}; family={}
    for c in tables:
        if c in par or c not in P or c in abstract: continue
        n=CT()
        for i,f in enumerate(tables[c]):
            if len(places[f])==1:
                for p in index[(i,f)]:
                    if p!=c and len(tables[p])<=len(tables[c]): n[p]+=1
        L=[]
        for p,k in n.items():
            if W.get(p,{}).get(c,0): continue
            pure_=sum(1 for f in tables[p] if f==purecall); 
            if pure_: L.append((k,-len(tables[p]),p))
        if L:
            k,_,p=max(L); ties=[x for x in L if x[0]==k]
            fall[c]=(p,k,p in bases,len(ties),sum(1 for f in set(tables[p]) if f!=purecall))
            if (len(ties)==1 and k>=2) or k>=3 or (len(ties)==1 and 2*k>=fall[c][4]): par[c]=p; why[(c,p)]['shared']+=1
    return dict(im=im,F=F,tables=tables,P=P,static=static,deld=deld,dt=dt,ct=ct,W=W,why=why,par=par,fall=fall,places=places,final=final,purecall=purecall,abstract=abstract,size=size,newsize=newsize,frees=frees,good=good,use=use,sec=sec,share=share,pure=pure,owner=owner,alike=alike)
if __name__=='__main__':
    import time; t0=time.time()
    r=infer(sys.argv[1],sys.argv[2])
    js=lambda D:{str(k):{str(a):b for a,b in v.items()} for k,v in D.items()}
    json.dump(dict(tables={str(t):s for t,s in r['tables'].items()},stored=[t for t in r['P'] if t in r['tables']],pairs=[[c,p] for c,p in r['par'].items()],byorder=[[c,p] for c,p in r['par'].items() if 'shared' not in r['why'][(c,p)]],purecall=r['purecall'],abstract=sorted(r['abstract']),size=js(r['size']),newsize=js(r['newsize']),ctors=sorted(r['ct']),dtors=sorted(r['dt']),deleting=sorted(r['deld']),pure=sorted(r['pure'])),open(sys.argv[3],'w'))
    print('tables',len(r['tables']),'ctors',len(r['ct']),'dtors',len(r['dt']),'deleting',len(r['deld']),'free fns',r['frees'],'allocators',[(k,v) for k,v in r['good'].items() if k in r['use']][:12],'%.1fs'%(time.time()-t0))
