#ifndef SH_RTTI_FIXTURE_LAYOUT_HPP
#define SH_RTTI_FIXTURE_LAYOUT_HPP

#include <cstdint>

namespace sh_rtti {

class Entity {
public:
    virtual ~Entity() = default;
    virtual void TakeDamage(float amount);
    virtual float Speed() const;

#ifdef BUILD_V2
    uint64_t v2_entity_pad = 0;
#endif
    float health = 100.0f;
};

class Player : public Entity {
public:
    void TakeDamage(float amount) override;
    float Speed() const override;

#ifdef BUILD_V2
    uint64_t v2_player_pad = 0;
#endif
    float armor = 0.5f;
    int32_t ammo = 12;
    uint8_t player_pad[0x58] = {};
#ifdef BUILD_V2
    uint64_t v2_stamina_pad = 0;
#endif
    int32_t stamina_cap = 100;
};

class Horse : public Entity {
public:
    void TakeDamage(float amount) override;
    float Speed() const override;

    float stamina = 50.0f;
};

class World {
public:
    virtual ~World() = default;
    virtual void Tick(float dt);

#ifdef BUILD_V2
    uint64_t v2_world_pad = 0;
#endif
    Player* player = nullptr;
    Horse* horse = nullptr;
};

}  // namespace sh_rtti

#endif
