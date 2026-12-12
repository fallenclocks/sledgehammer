// A tiny game for Sledgehammer's known-answer tests. Written for this repository; no
// game code. It has what discovery looks for in real engines: RTTI classes with an
// overridden virtual method, a script-native table registered by 32-bit joaat hash
// with the names elsewhere in the image as text, and a health field written through
// a virtual call.

#include <cstdint>
#include <cstddef>
#include <type_traits>

namespace ka {

constexpr uint32_t joaat(const char* s) {
    uint32_t h = 0;
    for (; *s; ++s) {
        char c = *s;
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
        h += static_cast<uint8_t>(c);
        h += h << 10;
        h ^= h >> 6;
    }
    h += h << 3;
    h ^= h >> 11;
    h += h << 15;
    return h;
}

// Forces the hash at compile time, even at /Od: the registration then loads it as an
// immediate, as engines do.
#define KA_HASH(s) (std::integral_constant<uint32_t, ::ka::joaat(s)>::value)

class Entity {
public:
    virtual ~Entity() {}
    virtual void TakeDamage(float amount) { health -= amount; }
    virtual float Speed() const { return 1.0f; }
    float health = 100.0f;
};

class Player : public Entity {
public:
    void TakeDamage(float amount) override { health -= amount * armor; }
    float Speed() const override { return 5.0f; }
    float armor = 0.5f;
    int ammo = 6;
};

class Horse : public Entity {
public:
    void TakeDamage(float amount) override { health -= amount * 2.0f; }
    float stamina = 50.0f;
};

}  // namespace ka

namespace {
using ka::Entity;
using ka::Horse;
using ka::Player;

typedef void (*NativeFn)(void*);

struct NativeSlot {
    uint32_t hash;
    NativeFn fn;
};

NativeSlot g_natives[32];
int g_native_count = 0;
Player* g_player = nullptr;
Horse* g_horse = nullptr;

__declspec(noinline) void register_native(uint32_t hash, NativeFn fn) {
    if (g_native_count < 32) {
        g_natives[g_native_count].hash = hash;
        g_natives[g_native_count].fn = fn;
        ++g_native_count;
    }
}

__declspec(noinline) void n_get_player_health(void* out) { *static_cast<float*>(out) = g_player->health; }
__declspec(noinline) void n_set_player_health(void* in) { g_player->health = *static_cast<float*>(in); }
__declspec(noinline) void n_get_player_ammo(void* out) { *static_cast<int*>(out) = g_player->ammo; }
__declspec(noinline) void n_give_player_ammo(void* in) { g_player->ammo += *static_cast<int*>(in); }
__declspec(noinline) void n_get_horse_stamina(void* out) { *static_cast<float*>(out) = g_horse->stamina; }
__declspec(noinline) void n_spawn_horse(void*) { if (!g_horse) g_horse = new Horse(); }
__declspec(noinline) void n_damage_player(void* in) { g_player->TakeDamage(*static_cast<float*>(in)); }
__declspec(noinline) void n_damage_horse(void* in) { g_horse->TakeDamage(*static_cast<float*>(in)); }
__declspec(noinline) void n_get_player_speed(void* out) { *static_cast<float*>(out) = g_player->Speed(); }

// Debug text that happens to contain the native names, as engines' logs and help do;
// returned from code so each string is referenced by an instruction.
__declspec(noinline) const char* help_text(int i) {
    switch (i) {
        case 0: return "get_player_health: returns the player's health";
        case 1: return "set_player_health: sets the player's health";
        case 2: return "get_player_ammo: rounds in the current weapon";
        case 3: return "give_player_ammo: adds rounds";
        case 4: return "get_horse_stamina: the horse's stamina";
        case 5: return "spawn_horse: creates the player's horse";
        case 6: return "damage_player: hurts the player";
        case 7: return "damage_horse: hurts the horse";
        default: return "get_player_speed: walking speed";
    }
}

}  // namespace

extern "C" char __ImageBase;  // The linker's symbol for this module's base.

extern "C" {

struct KaEntry {
    const char* name;
    const void* addr;
};

__declspec(noinline) void ka_register_natives() {
    register_native(KA_HASH("get_player_health"), n_get_player_health);
    register_native(KA_HASH("set_player_health"), n_set_player_health);
    register_native(KA_HASH("get_player_ammo"), n_get_player_ammo);
    register_native(KA_HASH("give_player_ammo"), n_give_player_ammo);
    register_native(KA_HASH("get_horse_stamina"), n_get_horse_stamina);
    register_native(KA_HASH("spawn_horse"), n_spawn_horse);
    register_native(KA_HASH("damage_player"), n_damage_player);
    register_native(KA_HASH("damage_horse"), n_damage_horse);
    register_native(KA_HASH("get_player_speed"), n_get_player_speed);
}

__declspec(noinline) const char* ka_help(int i) { return help_text(i); }

// The answer key: native name -> function.
__declspec(noinline) size_t ka_answer_key(KaEntry* out, size_t cap) {
    const KaEntry key[] = {
        {"get_player_health", reinterpret_cast<const void*>(n_get_player_health)},
        {"set_player_health", reinterpret_cast<const void*>(n_set_player_health)},
        {"get_player_ammo", reinterpret_cast<const void*>(n_get_player_ammo)},
        {"give_player_ammo", reinterpret_cast<const void*>(n_give_player_ammo)},
        {"get_horse_stamina", reinterpret_cast<const void*>(n_get_horse_stamina)},
        {"spawn_horse", reinterpret_cast<const void*>(n_spawn_horse)},
        {"damage_player", reinterpret_cast<const void*>(n_damage_player)},
        {"damage_horse", reinterpret_cast<const void*>(n_damage_horse)},
        {"get_player_speed", reinterpret_cast<const void*>(n_get_player_speed)},
    };
    size_t n = sizeof(key) / sizeof(key[0]);
    for (size_t i = 0; i < n && i < cap; ++i) out[i] = key[i];
    return n;
}

__declspec(noinline) void ka_start() {
    if (!g_player) g_player = new Player();
    ka_register_natives();
}

__declspec(noinline) const void* ka_module_base() { return &__ImageBase; }

__declspec(noinline) float* ka_player_health() { return &g_player->health; }
__declspec(noinline) size_t ka_health_offset() {
    return static_cast<size_t>(reinterpret_cast<char*>(&g_player->health) - reinterpret_cast<char*>(g_player));
}

// One game tick in which the player takes damage through the virtual call.
__declspec(noinline) void ka_hurt_player(float amount) { n_damage_player(&amount); }

}  // extern "C"
