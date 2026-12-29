// Reads the data (never the code) of ONE running program, read-only, a few seconds apart, and holds it in memory for
// other programs on this PC. Look 1 is whole, later looks keep only the pages that changed. Writes nothing to disk and
// nothing to the program. No retry: a refusal ends it. Empty pages take no room, and when less than <MB to leave free> is free it stops copying.
// holder2 <pid> <most GB> <looks> <gap s> <room for changes, MB> <MB to leave free> [name]
#define NOMINMAX
#include <windows.h>
#include <tlhelp32.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>
struct Head{uint64_t magic,regions,modules,looks,regionsAt,modulesAt,looksAt,total;};
struct Reg{uint64_t addr,len,off;uint32_t type,protect;};          // off = ~0: not copied (code, mapped, shared with the graphics card)
struct Mod{uint64_t base,size;}; struct Look{uint64_t ms,pages,at;}; // at: array of {address, offset}
int main(int c,char**v){
  if(c<7){puts("holder2 <pid> <most GB> <looks> <gap s> <MB for changes> <MB to leave free> [name]");return 2;}
  DWORD pid=strtoul(v[1],0,10); uint64_t most=strtoull(v[2],0,10)<<30, room=strtoull(v[5],0,10)<<20; int looks=atoi(v[3]),gap=atoi(v[4]);
  std::string name=std::string("Local\\")+(c>7?v[7]:"shcopy2");
  SetPriorityClass(GetCurrentProcess(),BELOW_NORMAL_PRIORITY_CLASS);
  uint64_t spare=strtoull(v[6],0,10)<<20; auto freeMem=[]{MEMORYSTATUSEX q; q.dwLength=sizeof q; GlobalMemoryStatusEx(&q); return std::min(q.ullAvailPhys,q.ullAvailPageFile);}; bool tight=false;
  std::vector<Mod> mods; std::wstring exe; HANDLE t=CreateToolhelp32Snapshot(TH32CS_SNAPMODULE,pid); MODULEENTRY32W me; me.dwSize=sizeof me;
  if(t!=INVALID_HANDLE_VALUE&&Module32FirstW(t,&me)) do {if(mods.empty())exe=me.szExePath; mods.push_back({(uint64_t)me.modBaseAddr,me.modBaseSize});} while(Module32NextW(t,&me)); CloseHandle(t);
  if(mods.empty()){printf("REFUSED: no modules, error %lu. Stopping.\n",GetLastError());return 3;}
  HANDLE p=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid);
  if(!p){printf("REFUSED: OpenProcess error %lu. Stopping.\n",GetLastError());return 3;}
  // Some games let their whole program be run once it is loaded. What the program FILE calls data (its header and the
  // sections without code, whole pages) is copied all the same; what it calls code never is.
  struct Dat{uint64_t from,to;bool w;}; std::vector<Dat> dat; { std::vector<uint8_t> f(65536); DWORD n=0; HANDLE h=CreateFileW(exe.c_str(),GENERIC_READ,FILE_SHARE_READ,0,OPEN_EXISTING,0,0);
    if(h!=INVALID_HANDLE_VALUE){ReadFile(h,f.data(),(DWORD)f.size(),&n,0);CloseHandle(h);} auto d=(IMAGE_DOS_HEADER*)f.data(); if(n>4096&&d->e_magic==IMAGE_DOS_SIGNATURE&&(uint32_t)d->e_lfanew<4096){ auto nt=(IMAGE_NT_HEADERS64*)(f.data()+d->e_lfanew); auto sec=IMAGE_FIRST_SECTION(nt); int k=nt->FileHeader.NumberOfSections; uint64_t base=mods[0].base;
      if(nt->Signature==IMAGE_NT_SIGNATURE&&(uint8_t*)(sec+k)<=f.data()+n){ auto isCode=[&](int i){return (sec[i].Characteristics&(IMAGE_SCN_MEM_EXECUTE|IMAGE_SCN_CNT_CODE))!=0;}; dat.push_back({base,base+4096,false});
        for(int i=0;i<k;i++) if(!isCode(i)&&!(sec[i].VirtualAddress&4095)){ Dat q{base+sec[i].VirtualAddress,base+((sec[i].VirtualAddress+(uint64_t)sec[i].Misc.VirtualSize+4095)&~4095ull),(sec[i].Characteristics&IMAGE_SCN_MEM_WRITE)!=0}; bool shares=false; for(int j=0;j<k;j++) if(isCode(j)){uint64_t b=base+sec[j].VirtualAddress,e=b+sec[j].Misc.VirtualSize; shares|=b<q.to&&q.from<e;} if(!shares&&q.to>q.from) dat.push_back(q); } } } }
  std::sort(dat.begin(),dat.end(),[](const Dat&x,const Dat&y){return x.from<y.from;});
  std::vector<Reg> r; uint64_t total=0,code=0,other=0,left=0,told=0; MEMORY_BASIC_INFORMATION m; uint64_t a=0x10000;
  while(a<0x7fffffff0000ull&&VirtualQueryEx(p,(void*)a,&m,sizeof m)==sizeof m){ uint64_t b=(uint64_t)m.BaseAddress,n=m.RegionSize; a=b+n; if(!n)break;
    if(m.State!=MEM_COMMIT||(m.Protect&(PAGE_GUARD|PAGE_NOACCESS))||!m.Protect) continue;
    bool x=m.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY), skip=x||m.Type==MEM_MAPPED||(m.Protect&(PAGE_WRITECOMBINE|PAGE_NOCACHE));
    if(x){ uint64_t at=b,e=b+n; for(auto&q:dat){ uint64_t f=std::max(q.from,at),g=std::min(q.to,e); if(f>=g) continue; if(f>at){r.push_back({at,f-at,~0ull,m.Type,m.Protect});code+=f-at;} bool fits=total+(g-f)<=most; r.push_back({f,g-f,fits?total:~0ull,m.Type,(DWORD)(q.w?PAGE_READWRITE:PAGE_READONLY)}); if(fits)total+=g-f; else left+=g-f; told+=g-f; at=g; } if(at<e){r.push_back({at,e-at,~0ull,m.Type,m.Protect});code+=e-at;} continue; }
    if(x) code+=n; else if(skip) other+=n; else if(total+n>most){left+=n;skip=true;}
    r.push_back({b,n,skip?~0ull:total,m.Type,m.Protect}); if(!skip) total+=n; }
  if(!total){printf("REFUSED: no readable data (error %lu). Stopping.\n",GetLastError());return 3;}
  auto up=[](uint64_t x){return (x+65535)&~65535ull;};
  Head h{0x3259504f434853ull,r.size(),mods.size(),(uint64_t)looks,sizeof(Head),0,0,0}; h.modulesAt=h.regionsAt+r.size()*sizeof(Reg); h.looksAt=h.modulesAt+mods.size()*sizeof(Mod);
  uint64_t head=up(h.looksAt+looks*sizeof(Look)), changes=head+total, all=changes+room; h.total=all;
  HANDLE s=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,(DWORD)(all>>32),(DWORD)all,name.c_str());
  uint8_t*M=s?(uint8_t*)MapViewOfFile(s,FILE_MAP_ALL_ACCESS,0,0,all):0; if(!M){printf("no room for %llu MB, error %lu\n",(unsigned long long)(all>>20),GetLastError());return 4;}
  uint64_t bad=0,got=0,begin=GetTickCount64(); std::vector<Look> L; const uint64_t C=4u<<20; std::vector<uint8_t> buf(C);
  auto get=[&](uint64_t at,uint8_t*to,uint64_t want){ SIZE_T n=0; if(ReadProcessMemory(p,(void*)at,to,want,&n)){got+=n;return;} for(uint64_t q=0;q<want;q+=4096){SIZE_T k=0; if(ReadProcessMemory(p,(void*)(at+q),to+q,4096,&k)) got+=k; else {memset(to+q,0,4096); bad+=4096;}} };
  static const uint8_t zero[4096]={}; uint64_t missed=0,held=0; L.push_back({0,0,0}); for(auto&x:r) if(x.off!=~0ull){ x.off+=head; for(uint64_t o=0;o<x.len;o+=C){ if(tight||freeMem()<spare+C){tight=true; missed+=std::min(C,x.len-o); continue;} uint64_t n=std::min(C,x.len-o); get(x.addr+o,buf.data(),n); for(uint64_t q=0;q<n;q+=4096) if(memcmp(buf.data()+q,zero,4096)){memcpy(M+x.off+o+q,buf.data()+q,4096); held+=4096;} } if(bad>(64ull<<20)&&got<bad){puts("REFUSED: most reads fail. Stopping.");return 3;} }
  printf("look 1: %llu MB in %llu ms, %llu MB not empty, %llu MB missed for lack of memory, %llu MB unreadable\n",(unsigned long long)(got>>20),(unsigned long long)(GetTickCount64()-begin),(unsigned long long)(held>>20),(unsigned long long)(missed>>20),(unsigned long long)(bad>>20)); fflush(stdout);
  uint64_t at=changes; std::vector<uint8_t*> now; // the newest version of each page is compared, so each look holds what changed since look 1
  for(int l=1;l<looks&&!tight;l++){ Sleep(gap*1000); std::vector<std::pair<uint64_t,uint64_t>> pg; uint64_t ms=GetTickCount64()-begin; bool full=false;
    for(auto&x:r) if(x.off!=~0ull&&!full) for(uint64_t o=0;o<x.len&&!full;o+=C){ uint64_t n=std::min(C,x.len-o); get(x.addr+o,buf.data(),n); for(uint64_t q=0;q<n;q+=4096) if(memcmp(buf.data()+q,M+x.off+o+q,4096)){ if(at+4096+(4<<20)>all||(!(pg.size()&1023)&&freeMem()<spare)){full=true;break;} memcpy(M+at,buf.data()+q,4096); pg.push_back({x.addr+o+q,at}); at+=4096; } }
    uint64_t bytes=pg.size()*16; if(at+bytes>all){puts("no room for the list of changes, this look is dropped");break;} memcpy(M+at,pg.data(),bytes); L.push_back({ms,pg.size(),at}); at+=(bytes+4095)&~4095ull;
    printf("look %d after %llu ms: %zu MB changed%s\n",l+1,(unsigned long long)ms,pg.size()>>8,full?", ROOM FULL":""); fflush(stdout); }
  printf("%llu KB of the program can be run but is data by its file, and was copied\n",(unsigned long long)(told>>10));
  CloseHandle(p); // the program is not touched after this line
  memcpy(M+h.regionsAt,r.data(),r.size()*sizeof(Reg)); memcpy(M+h.modulesAt,mods.data(),mods.size()*sizeof(Mod)); memcpy(M+h.looksAt,L.data(),L.size()*sizeof(Look)); h.looks=L.size(); memcpy(M,&h,sizeof h);
  printf("READY: %zu regions, %zu modules, %llu MB held; left out: %llu MB code, %llu MB mapped or graphics, %llu MB over the limit\nThe program is no longer open here. Holding until this process ends.\n",r.size(),mods.size(),(unsigned long long)(total>>20),(unsigned long long)(code>>20),(unsigned long long)(other>>20),(unsigned long long)(left>>20)); fflush(stdout);
  Sleep(INFINITE); }
