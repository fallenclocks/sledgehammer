// A made-up game for a rehearsal: an engine that keeps its own list of classes and members, a town
// with people, a player, a menu, a save. No screen: what it would show stands in screen.txt.
// Files that somebody makes play for them: "load" loads the save, "hurt", "earn" change the player.
#include <windows.h>
#include <cstdio>
#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>
#include <unordered_map>
#include <cstdarg>
using namespace std; typedef uint64_t u64;
extern const char* const words[]; extern const int nwords;
static u64 fnv(const char*s){u64 h=0xCBF29CE484222325ull; while(*s) h=(h^(uint8_t)*s++)*0x100000001B3ull; return h;}
struct Acc{virtual ~Acc(){} }; template<int N> struct AccT:Acc{int n=N;~AccT(){}};
struct Prop{ virtual ~Prop(){} const char*name; u64 hash; void*type; u64 pad; int number; Acc*acc; void*x; uint32_t off; uint32_t pad2; };
struct Body; struct Cls{ u64 id; u64 zero; const char*name; u64 hash; Body*body; uint16_t kind; uint8_t align; uint8_t p; uint32_t size; };
struct Body{ void*vt; Cls*cls; u64 a[6]; vector<Prop*> props; u64 b[17]; Acc d; u64 e[4]; };
static unordered_map<u64,Cls*> reg; static vector<void*> noise; static unsigned seed;
static int rnd(int n){seed=seed*1103515245+12345; return (int)((seed>>16)%n);}
static Cls* cls(const char*n,uint32_t size){ auto*c=new Cls{}; c->name=n; c->hash=fnv(n); c->id=reg.size()|0x8000; c->body=new Body{}; c->body->cls=c; c->kind=4; c->align=8; c->size=size; reg[c->hash]=c; return c; }
static void prop(Cls*c,const char*n,uint32_t off){ for(int q=rnd(3);q>0;q--) noise.push_back(malloc(24+rnd(200))); auto*p=new Prop{}; p->name=n; p->hash=fnv(n); p->number=c->body->props.size(); p->acc=new AccT<1>; p->off=off; c->body->props.push_back(p); }
__attribute__((noinline)) void Log(const char*file,int line,const char*fn,const char*fmt,...){ static FILE*f=fopen("log.txt","w"); va_list a; va_start(a,fmt); fprintf(f,"%s(%d) %s: ",file,line,fn); vfprintf(f,fmt,a); fputc('\n',f); fflush(f); va_end(a); }
#define LOG(...) Log("src/game/" __FILE__,__LINE__,__PRETTY_FUNCTION__,__VA_ARGS__)

struct Entity{ virtual ~Entity(){} virtual void Tick(float){} virtual int Kind(){return 0;} uint32_t entityId; uint32_t flags=1; };
struct VitalComponent{ virtual ~VitalComponent(){} virtual void Hurt(float); float maxHealth=100; float currentHealth=100; float regen=0; Entity*owner; };
struct Wallet{ virtual ~Wallet(){} virtual void Earn(int); int32_t gold=0; int32_t debt=0; Entity*owner; };
struct Settlement:Entity{ int Kind()override{return 2;} string displayName; int32_t prosperity; float taxRate; int32_t population=0; Entity*mayor=nullptr; };
struct Resident:Entity{ int Kind()override{return 1;} void Tick(float)override; string displayName; int32_t age; float opinionOfPlayer; float mood; VitalComponent*vital; Resident*spouse=nullptr; Settlement*home; int32_t wage; float posX,posY; };
struct Player:Entity{ int Kind()override{return 3;} float posX=1,posY=2; VitalComponent*vital; Wallet*wallet; int32_t renown=12; float morality=0.5f; };
struct GameClock{ virtual ~GameClock(){} virtual void Advance(float); float hour=8; int32_t day=3; };
struct World{ virtual ~World(){} virtual void Update(float); void LoadSave(const char*); void SaveGame(const char*); bool ready=false; Player*player=nullptr; GameClock*clock=nullptr; vector<Resident*> residents; vector<Settlement*> settlements; };
__attribute__((noinline)) void VitalComponent::Hurt(float by){ currentHealth-=by; if(currentHealth<0) currentHealth=0; }
__attribute__((noinline)) void Wallet::Earn(int by){ gold+=by; }
__attribute__((noinline)) void GameClock::Advance(float dt){ hour+=dt*0.1f; if(hour>=24){hour-=24;day++;} }
void Resident::Tick(float dt){ mood+=(rnd(100)-50)*0.01f; if(mood<0)mood=0; if(mood>10)mood=10; posX+=dt*(rnd(3)-1); posY+=dt*(rnd(3)-1); }
World* g_world; int32_t g_pad[600]={3,1,4}; int32_t g_time[3]={12,8,0}; int32_t g_pad2[600]={5,9};
__attribute__((noinline)) void World::Update(float dt){ if(!ready) return; clock->Advance(dt); g_time[2]+=5; if(g_time[2]>=60){g_time[2]=0; if(++g_time[1]>=60){g_time[1]=0; g_time[0]=(g_time[0]+1)%24;}} g_pad[rnd(600)]=rnd(100); g_pad2[rnd(600)]=rnd(60); for(auto*r:residents) r->Tick(dt); player->posX+=dt; }
__attribute__((noinline)) void World::SaveGame(const char*path){ LOG("saving to %s",path); FILE*f=fopen(path,"w"); if(!f){ LOG("cannot write %s",path); return; } fprintf(f,"health %f gold %d day %d\n",player->vital->currentHealth,player->wallet->gold,clock->day); fclose(f); LOG("saved %d people",(int)residents.size()); }
__attribute__((noinline)) void World::LoadSave(const char*path){ LOG("loading %s",path); seed=GetTickCount();
  for(int i=0;i<40;i++){ auto*s=new Settlement; s->entityId=9000+i*7; s->displayName="Settlement of "+string(words[300+i]); s->prosperity=10+rnd(90); s->taxRate=0.05f*(1+rnd(8)); settlements.push_back(s);}
  vector<int> ids; for(int i=0;i<640;i++) ids.push_back(1000+i*3); for(int i=639;i>0;i--) swap(ids[i],ids[rnd(i+1)]);
  for(int i=0;i<640;i++){ for(int q=rnd(4);q>0;q--) noise.push_back(malloc(16+rnd(300))); auto*r=new Resident; r->entityId=ids[i]; r->displayName=string(words[400+rnd(500)])+" of "+words[900+rnd(300)]; r->age=16+rnd(60); r->opinionOfPlayer=(rnd(200)-100)*0.5f; r->mood=rnd(100)*0.1f; r->vital=new VitalComponent; r->vital->owner=r; r->vital->maxHealth=50+rnd(100); r->vital->currentHealth=r->vital->maxHealth; r->wage=5+rnd(50); r->home=settlements[rnd(40)]; r->home->population++; r->posX=rnd(4000)*0.5f; r->posY=rnd(4000)*0.5f; residents.push_back(r);}
  for(int i=0;i+1<400;i+=2){ residents[i]->spouse=residents[i+1]; residents[i+1]->spouse=residents[i]; }
  for(auto*s:settlements) s->mayor=residents[rnd(640)];
  clock=new GameClock; auto*p=new Player; p->entityId=1; p->vital=new VitalComponent; p->vital->owner=p; p->vital->maxHealth=120; p->vital->currentHealth=93; p->wallet=new Wallet; p->wallet->gold=4125; p->wallet->owner=p; player=p; ready=true; LOG("loaded %d people",(int)residents.size()); }
static bool asked(const char*n){ return DeleteFileA(n)!=0; }
int main(){ seed=GetTickCount()^GetCurrentProcessId();
  for(int i=0;i<300;i++){ auto*c=cls(words[i],0); int m=rnd(14); uint32_t o=8; vector<int> had; for(int j=0;j<m;j++){ int w=300+rnd(nwords-300); bool dup=false; for(int h:had) dup|=h==w; if(dup) continue; had.push_back(w); prop(c,words[w],o); int sz[]={4,8,4,16,4,32}; o+=sz[rnd(6)]; } c->size=(o+15)&~7; }
#pragma GCC diagnostic ignored "-Winvalid-offsetof"
#define P(T,f) prop(c,#f,offsetof(T,f))
#ifndef NAMELESS
  {auto*c=cls("Entity",sizeof(Entity));P(Entity,entityId);P(Entity,flags);}
  {auto*c=cls("VitalComponent",sizeof(VitalComponent));P(VitalComponent,maxHealth);P(VitalComponent,currentHealth);P(VitalComponent,regen);P(VitalComponent,owner);}
  {auto*c=cls("Wallet",sizeof(Wallet));P(Wallet,gold);P(Wallet,debt);P(Wallet,owner);}
  {auto*c=cls("Settlement",sizeof(Settlement));P(Settlement,entityId);P(Settlement,flags);P(Settlement,displayName);P(Settlement,prosperity);P(Settlement,taxRate);P(Settlement,population);P(Settlement,mayor);}
  {auto*c=cls("Resident",sizeof(Resident));P(Resident,entityId);P(Resident,flags);P(Resident,displayName);P(Resident,age);P(Resident,opinionOfPlayer);P(Resident,mood);P(Resident,vital);P(Resident,spouse);P(Resident,home);P(Resident,wage);P(Resident,posX);P(Resident,posY);}
  {auto*c=cls("Player",sizeof(Player));P(Player,entityId);P(Player,flags);P(Player,posX);P(Player,posY);P(Player,vital);P(Player,wallet);P(Player,renown);P(Player,morality);}
  {auto*c=cls("GameClock",sizeof(GameClock));P(GameClock,hour);P(GameClock,day);}
  {auto*c=cls("World",sizeof(World));P(World,ready);P(World,player);P(World,clock);P(World,residents);P(World,settlements);}
#endif
  g_world=new World; DWORD t0=GetTickCount();
  while(GetTickCount()-t0<3600000 && !asked("quit")){ if(!g_world->ready&&asked("load")) g_world->LoadSave("save.txt"); if(g_world->ready){ if(asked("hurt")) g_world->player->vital->Hurt(11.5f); if(asked("earn")) g_world->player->wallet->Earn(36); if(asked("save")) g_world->SaveGame("save.txt"); g_world->Update(0.1f);} 
    FILE*f=fopen("screen.txt","w"); if(f){ if(g_world->ready) fprintf(f,"health %.0f gold %d.%02d time %d:%02d\n",g_world->player->vital->currentHealth,g_world->player->wallet->gold/100,g_world->player->wallet->gold%100,(g_time[0]+11)%12+1,g_time[1]); else fprintf(f,"menu\n"); fclose(f);} Sleep(100);} return noise.size()+reg.size()>5; }
