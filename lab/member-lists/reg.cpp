// Finds lists of (member name, place) that a program built in memory. Reads data only; no layout is given.
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <cctype>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <unordered_map>
#include <algorithm>
#include <atomic>
#include <thread>
#include <chrono>
#include <tuple>
#include <mutex>
#define NOMINMAX
#include <windows.h>
using namespace std; typedef uint64_t u64; typedef uint32_t u32; typedef int64_t i64;
struct R{u64 a,n,o;}; vector<R> rg; uint8_t*M; u64 total;
inline i64 off(u64 a){ static thread_local size_t last=0; if(a>=rg[last].a&&a<rg[last].a+rg[last].n) return rg[last].o+(a-rg[last].a);
  size_t lo=0,hi=rg.size(); while(lo<hi){size_t m=(lo+hi)/2; if(rg[m].a<=a) lo=m+1; else hi=m;} if(!lo) return -1; lo--; if(a<rg[lo].a+rg[lo].n){last=lo;return rg[lo].o+(a-rg[lo].a);} return -1;}
inline u64 end_of(u64 a){off(a); size_t lo=0,hi=rg.size(); while(lo<hi){size_t m=(lo+hi)/2; if(rg[m].a<=a) lo=m+1; else hi=m;} return rg[lo-1].a+rg[lo-1].n;}
inline bool rd8(u64 a,u64&v){i64 o=off(a); if(o<0||(u64)o+8>total) return false; memcpy(&v,M+o,8); return true;}
inline bool rd4(u64 a,u32&v){i64 o=off(a); if(o<0||(u64)o+4>total) return false; memcpy(&v,M+o,4); return true;}
bool idc[256],id0[256];
int textlen(u64 a){ i64 o=off(a); if(o<0||!id0[M[o]]) return 0; int n=1; while(n<80&&(u64)o+n<total&&idc[M[o+n]]) n++; return (n>=2&&n<80&&M[o+n]==0)?n:0;}
string text(u64 a){int n=textlen(a); return n?string((char*)M+off(a),n):"";}
unordered_map<u64,u64> hname; // FNV-1a 64 of every text of the program
// text of a name slot: a pointer to a text, or the text itself (short strings are kept inline)
string name_at(u64 a){u64 v; if(rd8(a,v)&&v>4096){ if(v>>47){auto it=hname.find(v); return it==hname.end()?"":text(it->second);}int n=textlen(v); if(n) return string((char*)M+off(v),n);} int n=textlen(a); if(n>=3) return string((char*)M+off(a),n); n=textlen(a+1); if(n>=3){return string((char*)M+off(a+1),n);} return "";}
bool strict(const string&q){ if(q.size()<2) return false; for(char ch:q) if(!isalnum((unsigned char)ch)&&ch!='_') return false; return true;}
string mname(u64 a){string q=name_at(a); return strict(q)?q:"";}
static FILE* tmpfile_(){ static atomic<int> n{0}; char d[300],f[400]; GetTempPathA(300,d); snprintf(f,400,"%sreg%lu_%d.tmp",d,GetCurrentProcessId(),n++); return fopen(f,"w+bD"); } // the log of one try: counts only
struct Lay{int kind; int s; int e; int d; double votes; int runs;}; // kind 0 rows, 1 pointers
bool rising(const vector<u32>&v){ if(v.back()>=(1u<<20)||v[0]>=(1u<<16)) return false; set<u32> st; int al=0; for(size_t i=1;i<v.size();i++){ if(v[i]<=v[i-1]) return false; st.insert(v[i]-v[i-1]); if((v[i]&3)==0) al++; } return st.size()>=2&&al*2>=(int)v.size()-1;}
int main(int c,char**v){ for(int i=0;i<256;i++){idc[i]=isalnum(i)||strchr("_:<>, .*~-",i)&&i; id0[i]=isalpha(i)||i=='_';}
  HANDLE hs=OpenFileMappingA(FILE_MAP_READ,FALSE,"Local\\shcopy"); if(!hs){puts("no copy is held");return 2;} M=(uint8_t*)MapViewOfFile(hs,FILE_MAP_READ,0,0,0); u64*hd=(u64*)M; if(hd[0]!=0x5348434f50593031ull){puts("copy not ready");return 2;} total=hd[2]; struct Q{u64 a,n,o,t;}; Q*q=(Q*)(M+32); vector<R> img; for(u64 i=0;i<hd[1];i++){ rg.push_back({q[i].a,q[i].n,q[i].o}); if(q[i].t==0x1000000) img.push_back(rg.back()); } sort(rg.begin(),rg.end(),[](auto&x,auto&y){return x.a<y.a;});
  for(auto&r:img){ u64 h=0; for(u64 i=0;i<r.n;){ if(!idc[M[r.o+i]]){i++;continue;} u64 j=i; h=0xCBF29CE484222325ull; while(j<r.n&&idc[M[r.o+j]]&&j-i<80){h=(h^M[r.o+j])*0x100000001B3ull;j++;} if(j<r.n&&!M[r.o+j]&&j-i>=2&&id0[M[r.o+i]]) hname.emplace(h,r.a+i); i=j+1; } }
  auto T0=chrono::steady_clock::now(); auto tick=[&](const char*w){fprintf(stderr,"%6.1fs %s\n",chrono::duration<double>(chrono::steady_clock::now()-T0).count(),w);};
  // 1 slots
  vector<u64> slots; vector<vector<bool>> bit(rg.size());
  vector<pair<u64,int>> pruns; vector<pair<u64,u64>> P;
  for(size_t r=0;r<rg.size();r++){ bit[r].assign(rg[r].n/8+1,false); u64*w=(u64*)(M+rg[r].o); u64 n=rg[r].n/8; u64 st=0; int run=0;
    for(u64 i=0;i<n;i++){ u64 x=w[i]; bool ptr=x>65536&&x<(1ull<<47)&&off(x)>=0; if(ptr) P.push_back({rg[r].a+i*8,x}); bool tx=(ptr&&textlen(x))||((x>>47)&&hname.count(x)); if(tx){bit[r][i]=true; slots.push_back(rg[r].a+i*8);} 
      if(ptr&&!tx&&!(x&7)){ if(!run) st=rg[r].a+i*8; run++; } else { if(run>=4) pruns.push_back({st,run}); run=0; } } if(run>=4) pruns.push_back({st,run}); }
  tick("slots"); fprintf(stderr,"%zu name slots, %zu pointer runs\n",slots.size(),pruns.size());
  auto isslot=[&](u64 a){ size_t lo=0,hi=rg.size(); while(lo<hi){size_t m=(lo+hi)/2; if(rg[m].a<=a) lo=m+1; else hi=m;} if(!lo) return false; lo--; if(a>=rg[lo].a+rg[lo].n) return false; return (bool)bit[lo][(a-rg[lo].a)/8];};
  if(c>2){ // known class objects: name, FNV-1a 64 of the name, body, size; written to a file that stays on this PC
    FILE*f=fopen(v[2],"wb"); size_t n=0,b=0,z=0; for(u64 a:slots){ u64 t,h,bo,ba; u32 si; if(!rd8(a,t)||t>>47||!rd8(a+8,h)) continue; string q=text(t); u64 x=0xCBF29CE484222325ull; for(char ch:q) x=(x^(uint8_t)ch)*0x100000001B3ull; if(q.empty()||x!=h) continue; n++; bo=0; ba=0; si=0; rd8(a+16,bo); rd4(a+28,si); bool back=rd8(bo+8,ba)&&ba==a-16; b+=back; z+=si>0; fprintf(f,"%llx\t%s\t%u\t%llx\t%d\n",(unsigned long long)(a-16),q.c_str(),si,(unsigned long long)bo,(int)back); } fclose(f); fprintf(stderr,"%zu places hold a name and its hash, %zu with a body that points back, %zu with a size\n",n,b,z); tick("class objects"); }
  // 2 rows
  map<tuple<int,int,int>,pair<double,int>> vote; map<pair<int,int>,int> tested; struct Run{int kind,s,e;u64 a;int n;}; vector<Run> runs;
  for(int s=16;s<=256;s+=8){ for(u64 a:slots){ if(isslot(a-s)) continue; int n=1; while(n<4000&&isslot(a+(u64)n*s)) n++; if(n<4) continue; 
      set<u64> nm; bool st0=true; for(int i=0;i<n&&st0;i++){u64 x; rd8(a+i*s,x); nm.insert(x); st0=strict(name_at(a+i*s));} if(!st0||(int)nm.size()<n) continue; runs.push_back({0,s,0,a,n}); tested[{s,0}]++;
      for(int d=-(s-8);d<=s-4;d+=4){ if(d==0||d==4) continue; vector<u32> col(n); bool ok=true; for(int i=0;i<n&&ok;i++){ ok=rd4(a+i*s+d,col[i]); if(ok&&i&&col[i]<=col[i-1]) ok=false; } if(ok&&rising(col)){auto&q=vote[{s,-1,d}]; q.first+=min(n,20); q.second++;} } } }
  tick("rows");
  // 2b lists of pointers to records
  for(auto&pr:pruns){ int L=min(pr.second,3000); vector<u64> t(L); for(int i=0;i<L;i++) rd8(pr.first+8*i,t[i]);
    for(int e=0;e<=120;e+=8){ int i=0; while(i<L){ if(mname(t[i]+e).empty()){i++;continue;} int j=i; set<string> nm; while(j<L){string q=mname(t[j]+e); if(q.empty()||!nm.insert(q).second) break; j++;} int n=j-i; if(n>=4){ runs.push_back({1,0,e,pr.first+8*i,n}); tested[{0,e}]++;
          for(int d=0;d<=252;d+=4){ if(d==e||d==e+4) continue; vector<u32> col; bool ok=true; for(int k=i;k<j&&ok;k++){u32 x; ok=rd4(t[k]+d,x); if(ok&&col.size()&&x<=col.back()) ok=false; col.push_back(x);} if(ok&&rising(col)){auto&q=vote[{0,e,d}]; q.first+=min(n,20); q.second++;} } }
        i=max(j,i+1);} } }
  tick("pointer lists");
  vector<tuple<double,int,int,int,int,int>> top; for(auto&[k,q]:vote){auto[s,e,d]=k; int te=s?tested[{s,0}]:tested[{0,e}]; top.push_back({q.first,s,e,d,q.second,te});} sort(top.rbegin(),top.rend());
  fprintf(stderr,"layouts: score stride namepos placepos lists_rising lists_tested\n"); for(size_t i=0;i<top.size()&&i<14;i++){auto[q,s,e,d,n,t]=top[i]; fprintf(stderr,"  %7.0f %4d %4d %4d %5d %5d\n",q,s,e,d,n,t);}
  // the same list seen at twice its stride is no other layout
  vector<tuple<double,int,int,int,int,int>> cand; for(auto&t:top){ auto[q,s,e,d,n,x]=t; if(n<3) continue; cand.push_back(t); if(cand.size()>=60) break; }
  struct Res{double score=0; vector<string> out; string log; int i;}; vector<Res> res(cand.size()); atomic<int> nx{0};
  auto work=[&](int ix){ auto[q0,s,e,d,n0,t0]=cand[ix]; auto&out=res[ix].out; res[ix].i=ix; char*lb=0; size_t ln=0; FILE*lg=tmpfile_(); double score=0; [&]{
  
  // 3 owner: who points to the start of a list
  unordered_map<u64,vector<pair<int,int>>> beg; for(size_t i=0;i<runs.size();i++){auto&r=runs[i]; if(s?(r.kind||r.s!=s):(!r.kind||r.e!=e)) continue; vector<u32> col; bool ok=true; for(int k=0;k<r.n&&ok;k++){u32 x; u64 rec=r.a+(u64)k*s; if(!s) rd8(r.a+8*k,rec); ok=rd4(rec+d,x)&&(col.empty()||x>col.back()); col.push_back(x);} if(!ok) continue; if(s) for(int k=0;k<s;k+=8) beg[r.a-k].push_back({(int)i,k}); else beg[r.a].push_back({(int)i,0}); }
  map<pair<int,int>,int> kv; struct H{u64 at;int run,k,how;}; vector<H> hs; u64 st=s?s:8;
  for(auto&[pa,pv]:P){{ auto it=beg.find(pv); if(it==beg.end()) continue; u64 wo=off(pa); u64*w=(u64*)(M+wo); i64 i=0; if(wo<32||wo+48>total) continue; for(auto&[ru,k]:it->second){ int n=runs[ru].n; int how=0; if(w[i+1]==w[i]+n*st) how=1; else for(int j=-3;j<=4&&!how;j++){ if(j==0) continue; u32 lo=(u32)w[i+j],hi=w[i+j]>>32; if((int)lo==n) how=10+j; else if((int)hi==n) how=30+j;} if(how){kv[{k,how}]++; hs.push_back({pa,ru,k,how});} } } }
  pair<int,int> best{0,0}; int bv=0; for(auto&[k,n]:kv) if(n>bv){bv=n;best=k;} fprintf(lg,"owner: name stands at +%d of a row, length told by %d (%d lists of %zu)\n",best.first,best.second,bv,beg.size()/(s?s/8:1)); 
  int k=best.first,how=best.second; struct O{u64 at,b;int n;}; vector<O> os;
  auto good=[&](u64 b,int n){ if(n<1||n>4000) return false; set<string> nm; u32 last=0; int up=0; for(int i=0;i<n;i++){u64 rec=b+(u64)i*st; if(!s&&!rd8(b+8*i,rec)) return false; string q=mname(rec+(s?k:e)); if(q.empty()||!nm.insert(q).second) return false; u32 x; if(!rd4(rec+(s?k:0)+d,x)||x>=(1u<<24)) return false; if(i&&x>=last) up++; last=x;} return up*10>=(n-1)*8; };
  if(!how) return;
  for(auto&[pa,b]:P){{ if(b&7) continue; u64 wo=off(pa); if(wo<32||wo+48>total) continue; u64*w=(u64*)(M+wo); i64 i=0; i64 n=0; if(how==1){ i64 df=w[i+1]-b; if(df<=0||df%st||df/(i64)st>4000) continue; n=df/st;} else {int j=how<20?how-10:how-30; n=how<20?(u32)w[i+j]:(u32)(w[i+j]>>32); if(n<1||n>4000) continue;} if(good(b,n)) os.push_back({pa,b,(int)n}); } }
  // one list can have several who point to it
  fprintf(lg,"%zu lists with an owner\n",os.size());
  auto label=[&](vector<u64>&at,int&bf,int&cov){ map<int,set<string>> sc; map<int,int> have; for(u64 a:at) for(int f=-160;f<=160;f+=8){string q=name_at(a+f); if(!q.empty()){have[f]++; sc[f].insert(q);} } bf=0;cov=0; for(auto&[f,x]:sc) if((int)x.size()>cov){cov=x.size();bf=f;} };
  vector<u64> at; {vector<u64> a2; for(auto&o:os) if(o.n>1) a2.push_back(o.at); at=a2;} int f,cov; label(at,f,cov); fprintf(lg,"type name at %+d of the owner's list: %d names for %zu\n",f,cov,at.size());
  if(cov*2<(int)at.size()){ // one step further up
    unordered_map<u64,vector<pair<int,int>>> up; for(size_t i=0;i<os.size();i++) for(int j=0;j<=512;j+=8) up[os[i].at-j].push_back({(int)i,j}); map<int,int> jv; vector<tuple<u64,int,int>> hh; for(auto&[pa,pv]:P){auto it=up.find(pv); if(it==up.end()) continue; for(auto&[x,j]:it->second) hh.push_back({pa,x,j}); }
    // choose the step whose holders have the most different names
    int bj=0,bf=0,bc=0; map<int,vector<pair<u64,int>>> by; for(auto&[a,x,j]:hh) by[j].push_back({a,x}); for(auto&[j,l]:by){ vector<u64> z; for(auto&q:l) z.push_back(q.first); if(z.size()>200000) continue; int f2,c2; label(z,f2,c2); if(c2>bc){bc=c2;bj=j;bf=f2;} }
    fprintf(lg,"one step up: through +%d, name at %+d, %d names\n",bj,bf,bc); if(bc>cov){ vector<O> o2; for(auto&[a,x]:by[bj]) if(!name_at(a+bf).empty()) o2.push_back({a,os[x].b,os[x].n}); os=o2; f=bf; } }
  // size: never smaller than the last place, and close to it
  int bg=0; double bs=1e18; for(int g=-160;g<=160;g+=4){ int ok=0,tot=0; vector<double> ra; set<u32> dv; for(auto&o:os){ if(o.n<2||name_at(o.at+f).empty()) continue; u64 rec=o.b+(u64)(o.n-1)*st; if(!s) rd8(o.b+8*(o.n-1),rec); u32 last,z; if(!rd4(rec+(s?k:0)+d,last)||!rd4(o.at+g,z)) continue; tot++; if(z>last&&z<(1u<<24)){ok++; ra.push_back((z+16.)/(last+16.)); dv.insert(z);} } if(tot>5&&ok*100>=tot*85&&dv.size()>5){ nth_element(ra.begin(),ra.begin()+ra.size()/2,ra.end()); double m=ra[ra.size()/2]; if(m<bs){bs=m;bg=g;} } }
  fprintf(lg,"size at %+d (median %.2f of the last place)\n",bg,bs<1e18?bs:0.0);
  set<string> seen,good_types; set<u32> sizes; map<int,int> lens; for(auto&o:os) lens[min(o.n,3)]++;  for(auto&o:os){ string on=name_at(o.at+f); if(on.empty()) on="?"; u32 z=0; if(bs<1e18) rd4(o.at+bg,z); sizes.insert(z); { u64 rec=o.b+(u64)(o.n-1)*st; if(!s) rd8(o.b+8*(o.n-1),rec); u32 la=0; rd4(rec+(s?k:0)+d,la); if(on!="?"&&z>la&&o.n>1) good_types.insert(on);}  for(int i=0;i<o.n;i++){u64 rec=o.b+(u64)i*st; if(!s) rd8(o.b+8*i,rec); u32 x; rd4(rec+(s?k:0)+d,x); string l=on+"\t"+to_string(z)+"\t"+name_at(rec+(s?k:e))+"\t"+to_string(x); if(seen.insert(l).second) {out.push_back(l);} } }
{ // how the size fits, for the log
 map<int,int> okc; int tot=0; for(auto&o:os){ if(o.n<2||name_at(o.at+f).empty()) continue; tot++; u64 rec=o.b+(u64)(o.n-1)*st; if(!s) rd8(o.b+8*(o.n-1),rec); u32 last,z; rd4(rec+(s?k:0)+d,last); for(int g=-160;g<=160;g+=4) if(rd4(o.at+g,z)&&z>last&&z<65536*4) okc[g]++; } int g=0; for(auto&[a,b]:okc) if(b>okc[g]) g=a; fprintf(lg,"best size place %+d fits %d of %d\n",g,okc[g],tot);}
  {int same=0,tot=0; for(auto&o:os){string q=name_at(o.at+f); u32 z; if(!q.empty()&&rd4(o.at+bg,z)){tot++; same+=z==q.size();}} if(same*3>tot) {fprintf(lg,"refused: the size is the length of the name\n"); return;}}
  if(bs>3||sizes.size()<min<size_t>(12,good_types.size()/5)||lens[3]*3<(int)os.size()) {fprintf(lg,"refused: sizes do not look like sizes, or lists are too short\n"); score=0; return;}
  score=good_types.size(); fprintf(lg,"%zu types with a name and a fitting size\n",good_types.size()); }(); {fflush(lg); long z=ftell(lg); rewind(lg); string t(z,0); t.resize(fread(&t[0],1,z,lg)); fclose(lg); res[ix].log=t;} res[ix].score=score; };
  vector<thread> th; for(int t=0;t<(int)max(2u,min(12u,thread::hardware_concurrency()*3/4));t++) th.emplace_back([&]{int i; while((i=nx++)<(int)cand.size()) work(i);}); for(auto&t:th) t.join();
  sort(res.begin(),res.end(),[](auto&a,auto&b){return a.score>b.score;});
  for(size_t i=0;i<res.size()&&i<(size_t)(c>1?atoi(v[1]):3);i++){ auto[q,s,e,d,n,t]=cand[res[i].i]; fprintf(stderr,"== stride %d name %d place %d: %g\n%s",s,e,d,res[i].score,res[i].log.c_str()); }
  for(size_t i=0;i<res.size()&&i<5;i++) if(res[i].score>=5) for(auto&l:res[i].out) printf("%zu\t%s\n",i,l.c_str());
  tick("done"); }
