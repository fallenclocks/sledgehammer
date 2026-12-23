# flags.py: yes/no values that are never written themselves but decide whether something is.
# A decision taken at one place in the code on the same field of many objects, where "yes" goes together with that
# object's data being in the save, is a flag; the data written for the "yes" ones says where the name of all of them is.
import collections
from flow import *
def flags(T,files):
    sn=T.snap; written={}
    for f in files:
        for t in tokens(T,f):
            for s in t['src'][:1]:
                k=s[0] if s[0] in T.acc else T.block(s[0]); c=T.acc.get(k)
                if c and c[3]: written.setdefault(c[3],s[0])       # the pointer the written bytes were reached through
                written.setdefault(s[0],s[0])
    fam=collections.defaultdict(dict)
    for step,rip,els in T.br:
        cs={T.cell(a&~VIA) for a in els}
        if len(cs)!=1: continue
        c=next(iter(cs)); 
        if sn.lib(c[0]) or c[0] not in T.acc or T.acc[c[0]][0]>4: continue
        fam[rip].setdefault(c[0],(c[1],T.acc[c[0]][2]))
    out=[]
    for rip,cells in fam.items():
        if len(cells)<4: continue
        off=collections.Counter(a-b[1] for a,b in cells.items()).most_common(1)[0][0]
        cells={a:b for a,b in cells.items() if a-b[1]==off}
        val={a:int.from_bytes(sn.read(a,b[0]),'little') for a,b in cells.items()}
        # offsets inside the object at which something was written
        rel=collections.Counter()
        for a,b in cells.items():
            for q in range(-0x40,0x200,8):
                if b[1]+q in written: rel[q]+=1
        best=None
        for q,n in rel.items():
            on=[a for a,b in cells.items() if b[1]+q in written]; 
            yes=[a for a in cells if val[a]]
            hit=len(set(on)&set(yes)); score=2*hit/(len(on)+len(yes)) if on or yes else 0
            both=0<len(on)<len(cells)
            if both and (best is None or score>best[0]): best=(score,q,on)
        if best and best[0]>0.8: out.append(dict(rip=rip,offset=off,cells=cells,val=val,score=best[0],name=best[1],on=best[2]))
    out.sort(key=lambda o:(-o['score'],-len(o['cells']))); return out
def text(sn,a):
    """a C++ string object or a pointer to text at a"""
    p=sn.u64(a); 
    if p is None: return None
    b=sn.read(p,120) if sn.region(p) else None
    if not b: return None
    b=b.split(b'\0')[0]
    return b.decode('latin1') if b and all(32<=c<127 for c in b) else None
if __name__=='__main__':
    import sys,json
    sn=Snap(sys.argv[2]); sn.base=0x140000000; sn.end=0x14473c000; T=Trace(sys.argv[1],sn)
    fs=flags(T,T.files); K=json.load(open(sys.argv[2].replace('.bin','.key.json')))['flags']; key={k[2]:k for k in K}
    for o in fs:
        r=sum(a in key for a in o['cells']); nm=sum(1 for a,b in o['cells'].items() if a in key and text(sn,b[1]+o['name'])==key[a][0])
        print('family at %x: %d cells at offset %x, agreement %.2f, name at offset %x; in the key %d, names right %d'%(o['rip'],len(o['cells']),o['offset'],o['score'],o['name'],r,nm))
        print('   e.g.',[(text(sn,b[1]+o['name']),o['val'][a]) for a,b in list(o['cells'].items())[:4]])
    print('flags in the key',len(K))
