#include "rtti_fixture_layout.hpp"

#include <cstddef>
#include <cstdio>
#include <cstring>

namespace sh_rtti {

void Entity::TakeDamage(float) {}
float Entity::Speed() const { return 0.0f; }
void Player::TakeDamage(float) {}
float Player::Speed() const { return 0.0f; }
void Horse::TakeDamage(float) {}
float Horse::Speed() const { return 0.0f; }
void World::Tick(float) {}

}  // namespace sh_rtti

namespace {

template <typename Class, typename Member>
size_t member_offset(Member Class::*ptr) {
    const Class obj{};
    return static_cast<size_t>(
        reinterpret_cast<const unsigned char*>(&(obj.*ptr)) -
        reinterpret_cast<const unsigned char*>(&obj));
}

template <typename Derived, typename Base, typename Member>
size_t inherited_member_offset(Member Base::*ptr) {
    const Derived derived{};
    const Base* base = &derived;
    return static_cast<size_t>(
        reinterpret_cast<const unsigned char*>(&(base->*ptr)) -
        reinterpret_cast<const unsigned char*>(&derived));
}

void print_reflection_line(
    const char* class_name,
    const char* field_name,
    size_t offset,
    size_t size,
    const char* type_tag) {
    std::printf(
        "{\"class_name\":\"%s\",\"field_name\":\"%s\",\"offset\":%zu,\"size\":%zu,\"type_tag\":\"%s\"}\n",
        class_name,
        field_name,
        offset,
        size,
        type_tag);
}

}  // namespace

int main(int argc, char** argv) {
    using sh_rtti::Entity;
    using sh_rtti::Horse;
    using sh_rtti::Player;
    using sh_rtti::World;

#ifdef BUILD_V2
    const char* build_name = "v2";
#else
    const char* build_name = "v1";
#endif

    const size_t entity_health_off = member_offset(&Entity::health);
    const size_t player_health_off = inherited_member_offset<Player>(&Entity::health);
    const size_t player_armor_off = member_offset(&Player::armor);
    const size_t player_ammo_off = member_offset(&Player::ammo);
    const size_t player_stamina_cap_off = member_offset(&Player::stamina_cap);
    const size_t horse_health_off = inherited_member_offset<Horse>(&Entity::health);
    const size_t horse_stamina_off = member_offset(&Horse::stamina);
    const size_t world_player_off = member_offset(&World::player);
    const size_t world_horse_off = member_offset(&World::horse);

    if (argc > 1 && std::strcmp(argv[1], "--reflection") == 0) {
        print_reflection_line("Entity", "health", entity_health_off, sizeof(float), "f32");
        print_reflection_line("Player", "health", player_health_off, sizeof(float), "f32");
        print_reflection_line("Player", "armor", player_armor_off, sizeof(float), "f32");
        print_reflection_line("Player", "ammo", player_ammo_off, sizeof(int32_t), "i32");
        print_reflection_line("Player", "stamina_cap", player_stamina_cap_off, sizeof(int32_t), "i32");
        print_reflection_line("Horse", "health", horse_health_off, sizeof(float), "f32");
        print_reflection_line("Horse", "stamina", horse_stamina_off, sizeof(float), "f32");
        print_reflection_line("World", "player", world_player_off, sizeof(Player*), "ptr");
        print_reflection_line("World", "horse", world_horse_off, sizeof(Horse*), "ptr");
        return 0;
    }

    std::printf(
        "{\n"
        "  \"build\": \"%s\",\n"
        "  \"classes\": {\n"
        "    \"Entity\": {\n"
        "      \"size\": %zu,\n"
        "      \"fields\": {\n"
        "        \"health\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"f32\"}\n"
        "      }\n"
        "    },\n"
        "    \"Player\": {\n"
        "      \"size\": %zu,\n"
        "      \"base\": \"Entity\",\n"
        "      \"fields\": {\n"
        "        \"health\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"f32\"},\n"
        "        \"armor\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"f32\"},\n"
        "        \"ammo\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"i32\"},\n"
        "        \"stamina_cap\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"i32\"}\n"
        "      }\n"
        "    },\n"
        "    \"Horse\": {\n"
        "      \"size\": %zu,\n"
        "      \"base\": \"Entity\",\n"
        "      \"fields\": {\n"
        "        \"health\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"f32\"},\n"
        "        \"stamina\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"f32\"}\n"
        "      }\n"
        "    },\n"
        "    \"World\": {\n"
        "      \"size\": %zu,\n"
        "      \"fields\": {\n"
        "        \"player\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"ptr\"},\n"
        "        \"horse\": {\"offset\": %zu, \"size\": %zu, \"type_tag\": \"ptr\"}\n"
        "      }\n"
        "    }\n"
        "  }\n"
        "}\n",
        build_name,
        sizeof(Entity),
        entity_health_off,
        sizeof(float),
        sizeof(Player),
        player_health_off,
        sizeof(float),
        player_armor_off,
        sizeof(float),
        player_ammo_off,
        sizeof(int32_t),
        player_stamina_cap_off,
        sizeof(int32_t),
        sizeof(Horse),
        horse_health_off,
        sizeof(float),
        horse_stamina_off,
        sizeof(float),
        sizeof(World),
        world_player_off,
        sizeof(Player*),
        world_horse_off,
        sizeof(Horse*));
    return 0;
}
