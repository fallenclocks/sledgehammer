# Answer key: tables, class hierarchy, function kinds. Written before the first run of the method.
import sys,os,re,json,subprocess
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from peimg import Img
exe,out=sys.argv[1],sys.argv[2]; pub=sys.argv[3] if len(sys.argv)>3 else None
im=Img(exe); B=im.base; m=im.m
key={'tables':{},'classes':{},'funcs':{},'col':[]}
# RTTI
cols={}
import struct
for n,va,sz,ch in im.secs:
    if ch&0x20000000: continue
    for r in range(va,min(va+sz,im.size-24),4):
        if m[r:r+4]==b'\1\0\0\0' and im.u32(r+20)==r:
            td=im.u32(r+12); nm=im.cstr(td+16)
            if nm.startswith('.?A'): cols[B+r]=(nm,im.u32(r+4),im.u32(r+16))
def chd(h):
    n=im.u32(h+8); a=im.u32(h+12); L=[]
    for i in range(min(n,200)):
        b=im.u32(a+4*i); L.append((im.cstr(im.u32(b)+16),im.u32(b+4),struct.unpack_from('<i',m,b+8)[0],struct.unpack_from('<i',m,b+12)[0]))
    return L
if cols:
    for n,va,sz,ch in im.secs:
        if ch&0x20000000: continue
        for r in range(va,min(va+sz,im.size-16),8):
            v=im.u64(r)
            if v in cols and im.is_code(im.u64(r+8)-B):
                nm,off,h=cols[v]
                key['tables'][r+8]={'cls':nm,'off':off,'src':'rtti'}; key['col'].append(r)
                if nm not in key['classes']:
                    L=chd(h); direct=[]; i=1
                    while i<len(L): direct.append([L[i][0],L[i][2],L[i][3]]); i+=1+L[i][1]
                    key['classes'][nm]={'direct':direct,'all':[[x[0],x[2],x[3]] for x in L[1:]]}
# symbols
names={}
if pub and os.path.exists(pub):
    segs=[s[1] for s in im.secs]
    t=open(pub,errors='replace').read()
    for a,sg,of in re.findall(r"S_PUB32 \[size = \d+\] `(.*)`\n\s+flags = .*?, addr = (\d+):(\d+)",t):
        if int(sg)-1<len(segs): names.setdefault(segs[int(sg)-1]+int(of),[]).append(a)
for r,l in im.exports().items(): names.setdefault(r,[]).extend(l)
sp=[(r,a) for r,l in names.items() for a in set(l) if a.startswith('??_7') or a.startswith('??0') or a.startswith('??1') or a.startswith('??_G') or a.startswith('??_E') or a.startswith('??_D')]
if sp:
    d=subprocess.run(['llvm-undname'],input='\n'.join(a for _,a in sp),capture_output=True,text=True).stdout.split('\n')
    L=[x for x in d if x.strip()]
    dem={}
    i=0
    while i<len(L)-1:
        if L[i].startswith('??'): dem[L[i]]=L[i+1]; i+=2
        else: i+=1
    for r,a in sp:
        x=dem.get(a,'')
        if a.startswith('??_7'):
            mm=re.match(r"const (.*)::`vftable'(?:\{for `(.*)'\})?",x)
            if mm:
                e=key['tables'].setdefault(r,{'cls':None,'off':None,'src':'pdb'}); e.setdefault('sym',[]).append([mm.group(1),mm.group(2)])
        else:
            k={'??0':'ctor','??1':'dtor','??_':a[2:4]}[a[:3]]
            key['funcs'].setdefault(r,[]).append([k,x])
print(os.path.basename(exe),'tables',len(key['tables']),'rtti',sum(t['src']=='rtti' for t in key['tables'].values()),'classes',len(key['classes']),'funcs',len(key['funcs']),'folded table names',sum(len(t.get('sym',[]))>1 for t in key['tables'].values()))
json.dump(key,open(out,'w'))
