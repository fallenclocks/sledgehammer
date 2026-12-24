// registry <folder>: a stand-in for a game that keeps its own list of types with named fields, as many engines do.
// Objects say their type through their first virtual function. Every 3 seconds it saves them by that list: name, kind and value of each field.
// It prints the answer key: address and full name of every saved value.
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <direct.h>
#include <string>
#include <vector>
#include <windows.h>
typedef uint64_t u64; typedef uint32_t u32;
static u64 fnv(const char* s) { u64 h = 0xCBF29CE484222325ull; while (*s) h = (h ^ (uint8_t)*s++) * 0x100000001B3ull; return h; }
static u64 intern(const char* s) { static std::vector<char*> pool; char* p = (char*)malloc(strlen(s) + 9); memset(p, 0, 8); strcpy(p + 8, s); pool.push_back(p); return fnv(s); }
// The first virtual function of a kind destroys it. Plain kinds work their name out; the others have it in memory.
struct Kind { virtual void destroy() { *(void* volatile*)this = nullptr; } virtual u64 name() { return n; } virtual u32 bytes() { return size; } u64 pad = 0, n = 0; u32 size = 0; };
struct Plain : Kind { const char* text; u32 wide; u64 name() override { return fnv(text); } u32 bytes() override { return wide; } Plain(const char* t, u32 w) { intern(t); text = t; wide = w; } };
template <class T> struct List { T* a = nullptr; u32 room = 0, count = 0; void add(T x) { if (count == room) { room = room ? room * 2 : 4; a = (T*)realloc(a, room * sizeof(T)); } a[count++] = x; } };
struct Type; struct Field { Kind* kind; u64 name, group; Type* owner; u32 place, more; u64 flags; };
struct Function { virtual void run() {} u64 pad = 0, full, name; Field* result; List<Field*> given, inside; u32 number, flags; u64 more[8] = {}; Type* owner; };
struct Type : Kind { Type* parent = nullptr; List<Field*> fields; List<Function*> functions, fixed; u32 total = 0; u32 bytes() override { return total; } };
struct Elements : Kind { Type* inner = nullptr; u32 fixed = 0; };
struct Object { virtual Type* type() = 0; virtual Type* real() { return type(); } virtual ~Object() {} };
static Plain U32("Uint32", 4), F32("Float", 4), B8("Bool", 1); struct Part { u32 id; float worth; };
struct Thing : Object { static Type T; u32 serial = 0; float x = 0, y = 0; Type* type() override { return &T; } };
struct Lungs { u64 other[3]; float breath; u32 most; };
// `armor`, `kills` and the lungs are saved, but they are not on the list of fields. Only functions that scripts can call tell what they are.
struct Fighter : Thing { static Type T; float health = 0; u32 level = 0; bool alive = true; List<Part> bag; u32 armor = 0; uint8_t marks = 0; Lungs* lungs = nullptr; u32 kills = 0; Type* type() override { return &T; } };
struct Door : Thing { static Type T; bool open = false; u32 lock = 0; Type* type() override { return &T; } };
// A class made by a script: the object has the table of `Script`, its real type stands in it, and its values lie in a block of their own.
struct Script : Thing { static Type T; Type* mine = &T; char* block = nullptr; Type* type() override { return &T; } Type* real() override { return mine; } };
Type Thing::T, Fighter::T, Door::T, Script::T; static Type Lamp, Radio; static Type PartType; static Elements PartList, PartPair;
static void field(Type& t, Kind& k, const char* n, u32 at, bool apart = false) { t.fields.add(new Field{&k, intern(n), intern("saved"), &t, at, 0, apart ? 33u : 1u}); }
static void type(Type& t, const char* n, Type* up, u32 size) { t.n = intern(n); t.parent = up; t.total = size; }
struct Frame { const uint8_t* code; void* vars; void* params; }; typedef void (*Native)(Object*, Frame*, void*, long long);
#define GETTER(name, kind, value) static void name(Object* o, Frame* f, void* out, long long) { f->code++; auto* me = (Fighter*)o; (void)me; kind v = value; if (out) *(kind*)out = v; }
GETTER(getArmor, u32, me->armor) GETTER(getKills, u32, me->kills) GETTER(getBreath, float, me->lungs->breath) GETTER(getMost, u32, me->lungs->most) GETTER(isMarked, bool, me->marks & 4) GETTER(getHealthShare, float, me->health / 100) GETTER(getSeven, u32, 7)
static void setArmor(Object* o, Frame* f, void*, long long) { f->code++; ((Fighter*)o)->armor = 5; }
static Native volatile natives[64], statics[64];
static void clock(Object*, Frame* f, void* out, long long) { f->code++; if (out) *(float*)out = 0.5f; }
static void days(Object*, Frame* f, void* out, long long) { f->code++; if (out) *(u32*)out = 12; }
static void function(Type& t, const char* n, Kind* result, u32 number, bool given = false, bool fixed = false) { auto* f = new Function; f->full = intern((std::string(n) + ";").c_str()); f->name = intern(n); f->result = result ? new Field{result, 0, 0, nullptr, 0, 0, 0} : nullptr; if (given) f->given.add(new Field{&U32, intern("amount"), 0, nullptr, 0, 0, 0}); f->number = number; f->flags = fixed ? 3 : 1; f->owner = &t; (fixed ? t.fixed : t.functions).add(f); }
struct Out { char* a = (char*)malloc(1 << 20); size_t n = 0; void put(const void* p, size_t k) { memcpy(a + n, p, k); n += k; } };
static void save(Out& o, Type* t, char* object, char* block, const std::string& path, bool say) {
    if (t->parent) save(o, t->parent, object, block, path, say);
    for (u32 i = 0; i < t->fields.count; i++) {
        Field* f = t->fields.a[i]; char* base = f->flags & 32 ? block : object; o.put(&f->name, 8); u64 kind = f->kind->name(); o.put(&kind, 8); std::string at = path + "." + std::to_string(f->name);
        if (f->kind == &PartList) { auto& l = *(List<Part>*)(base + f->place); o.put(&l.count, 4); for (u32 k = 0; k < l.count; k++) save(o, &PartType, (char*)&l.a[k], nullptr, at + "[" + std::to_string(k) + "]", say); }
        else if (f->kind == &PartPair) for (u32 k = 0; k < 2; k++) save(o, &PartType, base + f->place + k * sizeof(Part), nullptr, at + "[" + std::to_string(k) + "]", say);
        else { o.put(base + f->place, f->kind->bytes()); if (say) printf("V %p %u %s\n", base + f->place, f->kind->bytes(), at.c_str()); }
    }
}
int main(int argc, char** argv) {
    setvbuf(stdout, nullptr, _IOFBF, 1 << 20); PartList.n = intern("array:gamePart"); PartList.size = 16; PartList.inner = &PartType; PartPair.n = intern("[2]gamePart"); PartPair.size = 2 * sizeof(Part); PartPair.inner = &PartType; PartPair.fixed = 2;
    type(PartType, "gamePart", nullptr, sizeof(Part)); field(PartType, U32, "id", 0); field(PartType, F32, "worth", 4);
    Fighter f0; Door d0; Thing* t0 = &f0; auto off = [](void* o, void* m) { return (u32)((char*)m - (char*)o); };
    type(Thing::T, "gameThing", nullptr, sizeof(Thing)); field(Thing::T, U32, "serial", off(t0, &t0->serial)); field(Thing::T, F32, "x", off(t0, &t0->x)); field(Thing::T, F32, "y", off(t0, &t0->y));
    type(Fighter::T, "gameFighter", &Thing::T, sizeof(Fighter)); field(Fighter::T, F32, "health", off(&f0, &f0.health)); field(Fighter::T, U32, "level", off(&f0, &f0.level)); field(Fighter::T, B8, "alive", off(&f0, &f0.alive)); field(Fighter::T, PartList, "bag", off(&f0, &f0.bag));
    type(Door::T, "gameDoor", &Thing::T, sizeof(Door)); field(Door::T, B8, "open", off(&d0, &d0.open)); field(Door::T, U32, "lock", off(&d0, &d0.lock));
    type(Script::T, "gameScript", &Thing::T, sizeof(Script)); type(Lamp, "Lamp", &Script::T, sizeof(Script)); type(Radio, "Radio", &Lamp, sizeof(Script));
    field(Lamp, B8, "lit", 0, true); field(Lamp, F32, "bright", 4, true); field(Lamp, PartPair, "bulbs", 8, true); for (u32 i = 0; i < 30; i++) field(Radio, U32, strdup(("station" + std::to_string(i)).c_str()), 24 + i * 4, true);
    { Native all[] = { getSeven, getArmor, setArmor, getKills, getBreath, getMost, isMarked, getHealthShare, getSeven, getSeven, setArmor }; u32 n = 1; for (auto f : all) natives[n++] = f; }
    function(Fighter::T, "GetArmor", &U32, 2); function(Fighter::T, "SetArmor", nullptr, 3, true); function(Fighter::T, "GetKills", &U32, 4); function(Fighter::T, "GetBreath", &F32, 5); function(Fighter::T, "GetMostBreath", &U32, 6); function(Fighter::T, "IsMarked", &B8, 7); function(Fighter::T, "GetHealthShare", &F32, 8);
    function(Thing::T, "GetSeven", &U32, 1); function(Door::T, "GetLuck", &U32, 9); function(Door::T, "GetRank", &U32, 10); function(Door::T, "Slam", nullptr, 11);
    for (u32 i = 0; i < 4; i++) { statics[20 + i] = i % 2 ? clock : days; function(Thing::T, strdup(("Rule" + std::to_string(i)).c_str()), i % 2 ? (Kind*)&F32 : &U32, 20 + i, false, true); }
    std::vector<Object*> all; for (u32 i = 0; i < 60; i++) { Thing* t; if (i % 3) { auto* f = new Fighter; f->health = 40.5f + i; f->level = 3 + i; f->armor = 40 + i; f->marks = i; f->kills = i * 7; f->lungs = new Lungs{{1, 2, 3}, 9.5f + i, 20 + i}; for (u32 k = 0; k < i % 5; k++) f->bag.add(Part{1000 + i * 10 + k, 1.25f * k + i}); t = f; } else { auto* d = new Door; d->lock = 7000 + i; d->open = i % 2; t = d; } if (i % 5 == 4) { delete t; auto* s = new Script; s->mine = i % 2 ? &Lamp : &Radio; s->block = (char*)calloc(1, 160); s->block[0] = i % 3 == 0; *(float*)(s->block + 4) = i * 0.75f; for (u32 k = 0; k < 2; k++) *(Part*)(s->block + 8 + k * 8) = Part{90000 + i * 2 + k, 3.5f + i}; for (u32 k = 0; k < 30; k++) *(u32*)(s->block + 24 + k * 4) = i * 1000 + k; t = s; }
        t->serial = 500000 + i; t->x = i * 2.5f; t->y = -1.0f * i; all.push_back(t); }
    std::string dir = argc > 1 ? argv[1] : "regsaves"; _mkdir(dir.c_str());
    for (int round = 0; round < 12; round++) {
        Sleep(3000); for (auto* o : all) ((Thing*)o)->x += 0.5f;
        std::string slot = dir + "\\slot" + std::to_string(round); _mkdir(slot.c_str()); Out o;
        for (size_t i = 0; i < all.size(); i++) { Type* t = all[i]->real(); if (auto* f = dynamic_cast<Fighter*>(all[i])) { o.put(&f->armor, 4); o.put(&f->marks, 1); o.put(&f->lungs->breath, 4); o.put(&f->lungs->most, 4); o.put(&f->kills, 4); if (!round) printf("M %p 4 GetArmor\nM %p 1 IsMarked\nM %p 4 GetBreath\nM %p 4 GetMostBreath\nM %p 4 GetKills\n", (void*)&f->armor, (void*)&f->marks, (void*)&f->lungs->breath, (void*)&f->lungs->most, (void*)&f->kills); } auto* script = dynamic_cast<Script*>(all[i]); o.put(&t->n, 8); save(o, t, (char*)all[i], script ? script->block : nullptr, std::to_string(i), round == 0); }
        FILE* w = fopen((slot + "\\save.dat").c_str(), "wb"); fwrite(o.a, 1, o.n, w); fclose(w); free(o.a); printf("saved %d\n", round); fflush(stdout);
    }
}
