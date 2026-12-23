# Makes the copy that the method is allowed to see: RTTI records, the pointers to them, type names and export names are wiped.
import sys,os,json,struct
sys.path.insert(0,os.path.dirname(os.path.abspath(__file__)))
from peimg import Img
exe,key,out=sys.argv[1:4]
im=Img(exe); b=bytearray(im.b); k=json.load(open(key))
pe=struct.unpack_from('<I',b,0x3c)[0]; ns,=struct.unpack_from('<H',b,pe+6); os_,=struct.unpack_from('<H',b,pe+20); opt=pe+24
S=[struct.unpack_from('<IIII',b,opt+os_+40*i+8) for i in range(ns)]
def off(r):
    for vs,va,rs,rp in S:
        if va<=r<va+rs: return rp+r-va
def wipe(r,n):
    o=off(r)
    if o is not None: b[o:o+n]=b'\0'*n
cnt=0
for n,va,sz,ch in im.secs:
    if ch&0x20000000: continue
    for r in range(va,min(va+sz,im.size-24),4):
        if im.m[r:r+4]==b'\1\0\0\0' and im.u32(r+20)==r and im.cstr(im.u32(r+12)+16).startswith('.?A'):
            td=im.u32(r+12); wipe(td,16+len(im.cstr(td+16))); wipe(r,24); cnt+=1
for r in k.get('col',[]): wipe(r,8)
va,sz=im.dirs[0]
if va:
    n=im.u32(va+24); nm=im.u32(va+32)
    for i in range(n):
        a=im.u32(nm+4*i); wipe(a,len(im.cstr(a)))
if 'creg' in json.dumps(k['tables'])[:200000]:
    # Doom: names and sizes in the class records
    import re
    for c in k['classes']:
        a=im.m.find(b'\0'+c.encode()+b'\0'); 
        if a>0: wipe(a+1,len(c))
open(out,'wb').write(b); print(os.path.basename(out),'locators wiped',cnt)
