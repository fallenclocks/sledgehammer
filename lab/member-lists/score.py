import sys
key={}
for l in open('key.txt'):
    a,b,o=l.split('\t'); key[a,b]=int(o)
r=w=x=0; s=set()
for l in open(sys.argv[1]):
    p=l.rstrip().split('\t')
    if len(p)!=5 or p[0]!='0': continue
    if (p[1],p[3]) not in key: x+=1
    elif key[p[1],p[3]]==int(p[4]): r+=1; s.add((p[1],p[3]))
    else: w+=1
print('right',r,'wrong',w,'other',x,'of',len(key))
