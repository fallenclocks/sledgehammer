// stand-in: a list of classes of an engine that keeps names, hashes and places, with made-up names
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <string>
#include <vector>
#include <unordered_map>
using namespace std; typedef uint64_t u64;
u64 fnv(const char*s){u64 h=0xCBF29CE484222325ull; while(*s) h=(h^(uint8_t)*s++)*0x100000001B3ull; return h;}
struct Acc{virtual ~Acc(){} }; template<int N> struct AccT:Acc{int n=N;~AccT(){}};
struct Prop{ virtual ~Prop(){} const char*name; u64 hash; void*type; u64 pad; int number; Acc*acc; void*x; uint32_t off; uint32_t pad2; };
struct Body; struct Cls{ u64 id; u64 zero; const char*name; u64 hash; Body*body; uint16_t kind; uint8_t align; uint8_t p; uint32_t size; };
struct Body{ void*vt; Cls*cls; u64 a[6]; vector<Prop*> props; u64 b[17]; Acc d; u64 e[4]; };
extern const char* const words[]; extern const int nwords;
unordered_map<u64,Cls*> reg;
int main(int c,char**v){ int variant=c>1?atoi(v[1]):0; unsigned r=12345; auto rnd=[&](int n){r=r*1103515245+12345; return (int)((r>>16)%n);}; FILE*k=fopen("key.txt","w"); vector<void*> noise;
  for(int i=0;i<300;i++){ auto*cl=new Cls{}; const char*n=words[i]; cl->name=n; cl->hash=fnv(n); cl->id=i|0x8000; cl->body=new Body{}; cl->body->cls=cl; cl->kind=4; cl->align=8; int m=rnd(14); uint32_t o=8; for(int j=0;j<m;j++){ for(int q=rnd(3);q>0;q--) noise.push_back(malloc(24+rnd(200))); auto*p=new Prop{}; int w=300+rnd(nwords-300); bool dup=false; for(auto*z:cl->body->props) if(z->hash==fnv(words[w])) dup=true; if(dup){delete p;continue;} p->name=variant==1?nullptr:words[w]; p->hash=fnv(words[w]); p->number=j; p->acc=new AccT<1>; p->off=o; fprintf(k,"%s\t%s\t%u\n",n,words[w],o); int sz[]={4,8,4,16,1,32}; uint32_t z=sz[rnd(6)]; o+=z; if(rnd(2)) o=(o+7)&~7; if((o&3)) o=(o+3)&~3; cl->body->props.push_back(p);} cl->size=(o+15)&~7; reg[cl->hash]=cl; }
  fclose(k); printf("ready %lu\n",GetCurrentProcessId()); fflush(stdout); Sleep(120000); return noise.size()+reg.size(); }
