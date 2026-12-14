#include "rtti_fixture_layout.hpp"

namespace sh_rtti {

__declspec(noinline) void Entity::TakeDamage(float amount) {
    health -= amount;
}

__declspec(noinline) float Entity::Speed() const {
    return health * 0.05f + 1.0f;
}

__declspec(noinline) void Player::TakeDamage(float amount) {
    float mitigated = amount * (1.0f - armor * 0.5f);
    if (mitigated < 0.0f) {
        mitigated = 0.0f;
    }
    health -= mitigated;
}

__declspec(noinline) float Player::Speed() const {
    return 6.0f + (armor * 0.25f) + (static_cast<float>(ammo) * 0.01f);
}

__declspec(noinline) void Horse::TakeDamage(float amount) {
    health -= amount * 0.75f;
    stamina -= amount * 0.25f;
    if (stamina < 0.0f) {
        stamina = 0.0f;
    }
}

__declspec(noinline) float Horse::Speed() const {
    return 12.0f + (stamina * 0.1f);
}

__declspec(noinline) void World::Tick(float dt) {
    if (player != nullptr) {
        player->TakeDamage(dt);
    }
    if (horse != nullptr) {
        horse->TakeDamage(dt * 0.5f);
    }
}

}  // namespace sh_rtti

sh_rtti::World* g_world = nullptr;

extern "C" __declspec(dllexport) __declspec(noinline) void ep01(float dt) {
    if (g_world != nullptr) {
        g_world->Tick(dt);
    }
}

extern "C" __declspec(dllexport) __declspec(noinline) void ep02(float dmg) {
    if (g_world != nullptr && g_world->player != nullptr) {
        g_world->player->TakeDamage(dmg);
    }
}

extern "C" __declspec(dllexport) __declspec(noinline) void ep03(int32_t delta) {
    if (g_world != nullptr && g_world->player != nullptr) {
        g_world->player->ammo += delta;
        g_world->player->stamina_cap += delta;
    }
}

extern "C" __declspec(dllexport) __declspec(noinline) void ep04(float dmg) {
    if (g_world != nullptr && g_world->horse != nullptr) {
        g_world->horse->TakeDamage(dmg);
    }
}

int main() {
    volatile float v_dt = 0.016f;
    volatile float v_dmg = 10.0f;
    volatile int32_t v_delta = 2;

    auto* entity = new sh_rtti::Entity();
    auto* player = new sh_rtti::Player();
    auto* horse = new sh_rtti::Horse();
    auto* world = new sh_rtti::World();

    world->player = player;
    world->horse = horse;
    g_world = world;

    ep01(v_dt);
    ep02(v_dmg);
    ep03(v_delta);
    ep04(v_dmg);

    sh_rtti::Entity* volatile entities[3] = {entity, player, horse};
    volatile float sink = 0.0f;
    for (int i = 0; i < 3; ++i) {
        entities[i]->TakeDamage(v_dt);
        sink = sink + entities[i]->Speed();
    }
    sh_rtti::World* volatile v_world = world;
    v_world->Tick(v_dt);

    g_world = nullptr;
    delete world;
    delete horse;
    delete player;
    delete entity;

    if (sink < -1.0e9f) {
        return 1;
    }
    return 0;
}
