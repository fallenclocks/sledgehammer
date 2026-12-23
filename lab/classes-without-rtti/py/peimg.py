import struct,bisect
class Img:
    def __init__(s,path):
        s.b=b=open(path,'rb').read(); pe=struct.unpack_from('<I',b,0x3c)[0]
        ns,=struct.unpack_from('<H',b,pe+6); os_,=struct.unpack_from('<H',b,pe+20); opt=pe+24
        s.base,=struct.unpack_from('<Q',b,opt+24); s.size,=struct.unpack_from('<I',b,opt+56)
        s.dirs=[struct.unpack_from('<II',b,opt+112+8*i) for i in range(16)]
        s.secs=[]
        m=bytearray(s.size)
        for i in range(ns):
            o=opt+os_+40*i; nm=b[o:o+8].split(b'\0')[0].decode('latin1'); vs,va,rs,rp=struct.unpack_from('<IIII',b,o+8); ch,=struct.unpack_from('<I',b,o+36)
            s.secs.append((nm,va,max(vs,rs),ch)); n=min(rs,max(vs,rs)); m[va:va+n]=b[rp:rp+n]
        s.m=bytes(m[:s.size])
    def u32(s,r): return struct.unpack_from('<I',s.m,r)[0] if 0<=r<=s.size-4 else 0
    def u64(s,r): return struct.unpack_from('<Q',s.m,r)[0] if 0<=r<=s.size-8 else 0
    def sec(s,r):
        for n,va,sz,ch in s.secs:
            if va<=r<va+sz: return n,va,sz,ch
    def is_code(s,r):
        x=s.sec(r); return bool(x and x[3]&0x20000000)
    def cstr(s,r,n=2000):
        if not 0<r<s.size: return ''
        e=s.m.find(b'\0',r,r+n); return s.m[r:e].decode('latin1') if e>0 else ''
    def pdata(s):
        va,sz=s.dirs[3]; return [struct.unpack_from('<III',s.m,va+i) for i in range(0,sz-11,12) if s.u32(va+i)]
    def relocs(s):
        va,sz=s.dirs[5]; out=[]; p=va
        while p<va+sz:
            pg,n=struct.unpack_from('<II',s.m,p)
            if n<8: break
            for k in range((n-8)//2):
                e,=struct.unpack_from('<H',s.m,p+8+2*k)
                if e>>12==10: out.append(pg+(e&0xfff))
            p+=n
        return out
    def exports(s):
        va,sz=s.dirs[0]
        if not va: return {}
        n=s.u32(va+24); f=s.u32(va+28); nm=s.u32(va+32); o=s.u32(va+36); out={}
        for i in range(n):
            ordn=struct.unpack_from('<H',s.m,o+2*i)[0]; out.setdefault(s.u32(f+4*ordn),[]).append(s.cstr(s.u32(nm+4*i)))
        return out
