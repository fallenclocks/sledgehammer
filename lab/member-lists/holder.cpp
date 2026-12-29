// Reads the data (never the code) of ONE running program once, read-only, and holds the copy in memory for
// other programs on this PC. Writes nothing to disk and nothing to the program. No retry: a refusal ends it.
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstdlib>
#include <vector>
struct Head{uint64_t magic,count,total,exe;}; struct Reg{uint64_t addr,len,off,type;};
int main(int c,char**v){
  if(c<3){puts("holder <pid> <most GB>");return 2;}
  DWORD pid=strtoul(v[1],0,10); uint64_t most=strtoull(v[2],0,10)<<30;
  SetPriorityClass(GetCurrentProcess(),BELOW_NORMAL_PRIORITY_CLASS);
  HANDLE p=OpenProcess(PROCESS_QUERY_INFORMATION|PROCESS_VM_READ,FALSE,pid);
  if(!p){printf("REFUSED: OpenProcess error %lu. Stopping.\n",GetLastError());return 3;}
  std::vector<Reg> r; uint64_t total=0,code=0,mapped=0,left=0; MEMORY_BASIC_INFORMATION m; uint64_t a=0x10000;
  while(a<0x7fffffff0000ull&&VirtualQueryEx(p,(void*)a,&m,sizeof m)==sizeof m){ uint64_t b=(uint64_t)m.BaseAddress,n=m.RegionSize; a=b+n; if(!n)break;
    if(m.State!=MEM_COMMIT||(m.Protect&(PAGE_GUARD|PAGE_NOACCESS))) continue;
    if(m.Protect&(PAGE_EXECUTE|PAGE_EXECUTE_READ|PAGE_EXECUTE_READWRITE|PAGE_EXECUTE_WRITECOPY)){code+=n;continue;}
    if(m.Type==MEM_MAPPED){mapped+=n;continue;}
    if(m.Protect&PAGE_WRITECOMBINE){mapped+=n;continue;}
    if(total+n>most){left+=n;continue;}
    r.push_back({b,n,total,m.Type}); total+=n; }
  if(r.empty()){printf("REFUSED: no readable data (error %lu). Stopping.\n",GetLastError());return 3;}
  uint64_t head=(sizeof(Head)+r.size()*sizeof(Reg)+65535)&~65535ull, all=head+total;
  HANDLE s=CreateFileMappingA(INVALID_HANDLE_VALUE,0,PAGE_READWRITE,(DWORD)(all>>32),(DWORD)all,"Local\\shcopy");
  uint8_t*M=s?(uint8_t*)MapViewOfFile(s,FILE_MAP_ALL_ACCESS,0,0,all):0; if(!M){printf("no room for %llu MB, error %lu\n",(unsigned long long)(all>>20),GetLastError());return 4;}
  DWORD t0=GetTickCount(); uint64_t got=0,bad=0;
  for(auto&x:r){ x.off+=head; for(uint64_t o=0;o<x.len;){ SIZE_T want=x.len-o<(16u<<20)?x.len-o:(16u<<20),n=0; if(ReadProcessMemory(p,(void*)(x.addr+o),M+x.off+o,want,&n)){got+=n;} else { for(uint64_t q=0;q<want;q+=4096){ SIZE_T k=0; if(ReadProcessMemory(p,(void*)(x.addr+o+q),M+x.off+o+q,4096,&k)) got+=k; else bad+=4096; } } o+=want;
      if(bad>(64ull<<20)&&got<bad){puts("REFUSED: most reads fail. Stopping.");return 3;} } }
  CloseHandle(p); // the program is not touched after this line
  Head h{0x5348434f50593031ull,r.size(),all,0}; memcpy(M,&h,sizeof h); memcpy(M+sizeof h,r.data(),r.size()*sizeof(Reg));
  printf("READY: %zu regions, %llu MB read in %lu ms, %llu MB unreadable; left out: %llu MB code, %llu MB mapped, %llu MB over the limit\nThe program is no longer open here. Holding the copy until this process ends.\n",r.size(),(unsigned long long)(got>>20),GetTickCount()-t0,(unsigned long long)(bad>>20),(unsigned long long)(code>>20),(unsigned long long)(mapped>>20),(unsigned long long)(left>>20)); fflush(stdout);
  Sleep(INFINITE); }
