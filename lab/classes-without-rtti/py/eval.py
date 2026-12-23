import json,sys,os,collections
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from score import score,load_key
n=sys.argv[1]; r=json.load(open(f'raw/{n}.out.json')); K=f'raw/{n}.key.json'
print('==',n)
score(K,{int(t):s for t,s in r['tables'].items()},r['pairs'],label='new  ')
score(K,{int(t):s for t,s in r['tables'].items()},r['byorder'],label='  by write order only')
print('  pure-virtual stub',r['purecall'],'abstract',len(r['abstract']))
if os.path.exists(f'raw/{n}.base.json'):
    b=json.load(open(f'raw/{n}.base.json')); score(K,{v['rva']:v['slots'] for v in b['vtables']},[(v['rva'],p) for v in b['vtables'] for p in v['base_vtable_hints']],label='today')
k,T,by=load_key(K); fn={int(a):v for a,v in k['funcs'].items()}
def kinds(f): return {x[0] for x in fn.get(f,[])}
for nm,S,want in (('ctor',set(r['ctors']),{'ctor'}),('dtor',set(r['dtors'])-set(r['deleting']),{'dtor','_D'}),('deleting',set(r['deleting']),{'_G','_E'})):
    named=[f for f in S if f in fn]; ok=[f for f in named if kinds(f)&want]
    print(f"{nm}: predicted {len(S)}, of them {len(named)} have a ctor/dtor name in the key: {len(ok)} right, {len(named)-len(ok)} wrong kind; the key has {sum(1 for f in fn if kinds(f)&want)}")
# sizes: agreement of the two roads, and the key when it has sizes
s1={int(t):v for t,v in r['size'].items()}; s2={int(t):v for t,v in r['newsize'].items()}
top=lambda v: int(max(v.items(),key=lambda x:x[1])[0])
both=[t for t in s1 if t in s2]; print('sizes: from delete',len(s1),'from new',len(s2),'both',len(both),'agree',sum(top(s1[t])==top(s2[t]) for t in both),'ambiguous delete',sum(len(v)>1 for v in s1.values()))
if any('size' in c for c in k['classes'].values()):
    for nm,s in (('delete',s1),('new',s2),('either',{**s2,**s1})):
        L=[(T[t]['cls'],top(v)) for t,v in s.items() if t in T and T[t]['cls'] in k['classes']]
        ok=sum(k['classes'][c]['size']==v for c,v in L); print('  size key',nm,'right',ok,'wrong',len(L)-ok,'of',len(by))
