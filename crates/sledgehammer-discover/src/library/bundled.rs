//! Names that a public library brought into the program. They say nothing about the game: the
//! `Region` of a physics library is no town, and its `IJob` is nobody's work.

/// The outermost namespaces of libraries that games often carry. Each is taken by one library
/// or its makers. Words that a game could use for itself, such as `local`, are not here.
const NAMESPACES: &str = "\
    absl AK ankerl asio Assimp ATL BearSSL boost Botan brotli capnp Catch CLI cohtml concurrency \
    Concurrency crashpad CryptoPP cv cxxopts D3D12MA DirectX doctest double_conversion eastl \
    embree fastgltf FidelityFX flatbuffers fmod FMOD fmt folly glm glslang google \
    google_breakpad Graphine grpc HarfBuzz icu ImGui Imath internalABP internalMBP \
    IrrXML JPH Json leveldb libtorrent llvm magic_enum meshopt Microsoft mimalloc moodycamel \
    msgpack nlohmann oneapi OpenVDB ozz physx picojson plog Poco protobuf pugi pybind11 \
    pxrFlattenHelpers QuantLib rapidjson rapidxml re2 rocksdb Scaleform sentry simdjson snappy \
    soloud spdlog spirv_cross spv spvtools std stdext tbb tinygltf tinyobj tinyxml2 Umbra \
    uWS v8 websocketpp wil winrt WTL YAML zstd";

/// Whether the outermost namespace of a name is that of a public library.
#[must_use]
pub fn is_bundled(name: &str) -> bool {
    let name = ["class ", "struct ", "enum "]
        .iter()
        .find_map(|word| name.strip_prefix(word))
        .unwrap_or(name);
    let Some((first, _)) = name.split_once("::") else {
        return false;
    };
    // `icu_69` and `v8` have their version in the name.
    let plain = first.trim_end_matches(|c: char| c.is_ascii_digit() || c == '_');
    NAMESPACES
        .split_whitespace()
        .any(|known| known == first || known == plain)
}

#[cfg(test)]
mod tests {
    use super::is_bundled;

    #[test]
    fn only_the_outermost_namespace_of_a_library_counts() {
        for name in [
            "physx::Sc::Scene",
            "class physx::PxActor",
            "internalMBP::Region",
            "icu_69::Region",
            "google::protobuf::Message",
        ] {
            assert!(is_bundled(name), "{name}");
        }
        for name in [
            "Region",
            "game::Region",
            "game::physx::Bridge",
            "Json",
            "physxGame::Region",
            "",
        ] {
            assert!(!is_bundled(name), "{name}");
        }
    }
}
