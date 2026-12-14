// Hand-written fixture for dummy-dx12-host: a few polymorphic classes so tools that
// walk MSVC RTTI (vtable -> CompleteObjectLocator -> TypeDescriptor and the class
// hierarchy) have something real to find in CI. Not taken from any game.

#include <new>
#include <typeinfo>

class DummyEntity {
public:
    virtual ~DummyEntity() {}
    virtual int kind() const { return 1; }
    int id = 7;
};

class DummyPlayer : public DummyEntity {
public:
    int kind() const override { return 2; }
    float health = 100.0f;
};

class DummyVehicle : public DummyEntity {
public:
    int kind() const override { return 3; }
};

class DummyDriveable {
public:
    virtual ~DummyDriveable() {}
    virtual int seats() const { return 2; }
};

// Multiple inheritance: a second vtable whose locator has a non-zero offset.
class DummyCar : public DummyVehicle, public DummyDriveable {
public:
    int kind() const override { return 4; }
    int seats() const override { return 4; }
};

static DummyPlayer g_player;
static DummyVehicle g_vehicle;
static DummyCar g_car;

// 0 = player, 1 = vehicle, 2 = car (as DummyEntity*), 3 = car (as DummyDriveable*).
extern "C" const void* sh_dummy_rtti_object(int which) {
    switch (which) {
    case 0: return static_cast<const DummyEntity*>(&g_player);
    case 1: return static_cast<const DummyEntity*>(&g_vehicle);
    case 2: return static_cast<const DummyEntity*>(&g_car);
    case 3: return static_cast<const DummyDriveable*>(&g_car);
    default: return nullptr;
    }
}

// Virtual call through the entity vtable, so the vtables are really used.
extern "C" int sh_dummy_rtti_kind(int which) {
    const void* p = which == 3 ? nullptr : sh_dummy_rtti_object(which);
    return p ? static_cast<const DummyEntity*>(p)->kind() : -1;
}

// --- For the self-test's primitives scenario (src/primitives.rs) ---

// Room for one entity at a time, for the destroy-and-reuse check.
alignas(DummyCar) static unsigned char g_slot[sizeof(DummyCar)];

// Constructs a player (0) or a vehicle (1) in the buffer.
extern "C" void* sh_dummy_rtti_make(int which) {
    return which == 0 ? static_cast<DummyEntity*>(new (g_slot) DummyPlayer)
                      : static_cast<DummyEntity*>(new (g_slot) DummyVehicle);
}

// Destroys the entity in the buffer.
extern "C" void sh_dummy_rtti_destroy(void* p) {
    static_cast<DummyEntity*>(p)->~DummyEntity();
}

// A virtual call the compiler cannot resolve at build time.
extern "C" int sh_dummy_rtti_call_kind(const void* p) {
    return static_cast<const DummyEntity*>(p)->kind();
}

// 1 when typeid(*p) is the class `which` names.
extern "C" int sh_dummy_rtti_typeid_is(const void* p, int which) {
    const DummyEntity* e = static_cast<const DummyEntity*>(p);
    return (which == 0 ? typeid(*e) == typeid(DummyPlayer)
                       : typeid(*e) == typeid(DummyVehicle)) ? 1 : 0;
}

// 1 when dynamic_cast to the class `which` names succeeds.
extern "C" int sh_dummy_rtti_cast_ok(const void* p, int which) {
    const DummyEntity* e = static_cast<const DummyEntity*>(p);
    return (which == 0 ? dynamic_cast<const DummyPlayer*>(e) != nullptr
                       : dynamic_cast<const DummyVehicle*>(e) != nullptr) ? 1 : 0;
}
