# Scores tables and parent pairs of any result file {tables:{rva:[slots]}, pairs:[[child,parent]], ...} against a key.
import json,sys
def load_key(p):
    k=json.load(open(p)); T={int(r):t for r,t in k['tables'].items()}
    bycls={}
    for r,t in T.items():
        if t['cls']: 
            for n in t.get('names',[t['cls']]): bycls.setdefault(n,{})[t['off']]=r
    return k,T,bycls
def true_parents(k,T,bycls):
    """child table -> (nearest ancestor table in the image at the same place, set of all ancestor tables at that place)"""
    out={}
    for r,t in T.items():
        c=t['cls']
        if not c or c not in k['classes']: continue
        # RTTI lists the bases depth first, so along one chain the nearest comes first
        anc=[]; o=t['off']
        for d,(b,md,pd) in enumerate(k['classes'][c]['all']):
            if pd!=-1 or o-md<0: continue
            bt=bycls.get(b,{}).get(o-md)
            if bt and bt!=r: anc.append((d,bt))
        if anc: out[r]=(min(anc)[1],set(a for _,a in anc))
        else: out[r]=(None,set())
    return out
def score(keyp,tables,pairs,quiet=False,label=''):
    k,T,by=load_key(keyp); K=set(T); P=set(tables)
    tp=len(K&P); r={'found':tp,'of':len(K),'extra':len(P-K)}
    tr=true_parents(k,T,by)
    allp=sum(1 for c,(d,a) in tr.items() if d); pairs=set(map(tuple,pairs))
    ex=anc=rev=wrong=unk=0
    for c,p in pairs:
        if c not in tr or (p not in T and k['tables'][str(c)]['src']=='pdb'): unk+=1; continue
        d,a=tr[c]
        if p==d: ex+=1
        elif p in a: anc+=1
        elif p in tr and c in tr[p][1]: rev+=1
        else: wrong+=1
    r.update(pairs=len(pairs),direct=ex,ancestor=anc,reversed=rev,wrong=wrong,unknown=unk,true_pairs=allp)
    if not quiet: print(label,r)
    return r
if __name__=='__main__':
    b=json.load(open(sys.argv[2])); 
    score(sys.argv[1],{v['rva']:v['slots'] for v in b['vtables']},[(v['rva'],p) for v in b['vtables'] for p in v['base_vtable_hints']],label='today')
