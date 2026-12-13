//! Closed vocabulary. No free-form game-derived text is copied into a model packet.
//! An association is a lexical cue only, including possible false positives.
use std::collections::BTreeSet;

const TOPICS:&[(&str,&str)] = &[
    ("graphics","render renderer rendering graphics gpu scene draw shader pixel vertex material light lighting shadow fog sky wind reflection occlusion dxgi vulkan directx display swapchain"),
    ("texture","texture textures mip mipmap sampler atlas sprite image bitmap"),
    ("geometry","mesh geometry model lod polygon tessellation vertex vertices triangle"),
    ("camera","camera cam view viewport projection frustum perspective zoom fov"),
    ("animation","animation animations animate anim anims clip pose blend skeleton skeletal bone joint locomotion motion gesture facial ik"),
    ("physics","physics physical impulse force mass velocity rigid body cloth ragdoll constraint gravity damping acceleration"),
    ("collision","collision collisions collide contact intersect ray raycast sweep bounds bound hit radius"),
    ("sound","audio sound music voice speech dialogue dialog mixer streamvolume volume bank track radio sfx speaker listener wave reverb"),
    ("interface","ui hud menu menus widget screen panel button prompt cursor icon overlay frontend scaleform subtitle subtitles blip"),
    ("text","font glyph text string strings language locale localization translation label labels"),
    ("controls","control controls input inputs keyboard mouse key binding bindings controller gamepad pad rumble axis stick"),
    ("character","character characters actor actors pedestrian pedestrians ped peds npc human population crowd personality"),
    ("player","player players avatar protagonist"),
    ("appearance","appearance outfit clothing clothes skin hair face body component components customization"),
    ("navigation","navigation nav path route waypoint navmesh road lane traffic node nodes pathfind"),
    ("behavior","ai behavior behaviour goal task tasks decision perception scenario sequence reaction intelligence awareness action actions"),
    ("world","world region area zone location map level terrain weather time cycle environment water river vegetation interior room landscape ground"),
    ("transport","vehicle vehicles car train boat wheel drive driving transport seat engine mount"),
    ("creature","animal animals creature species horse bird fish wildlife herd"),
    ("object","object objects entity entities prop props instance archetype spawn despawn"),
    ("position","position coordinate coordinates matrix transform rotation direction heading distance vector orientation offset scale speed"),
    ("items","inventory item items equipment equip pickup bag slot shop purchase price currency reward loot"),
    ("attributes","health damage stamina attribute attributes stat stats score experience rank skill fatigue"),
    ("gameplay","gameplay mission missions quest objective event events challenge activity checkpoint trigger story game session"),
    ("script","script scripts scripting native command interpreter vm opcode stack argument arguments parameter parameters args"),
    ("cinematics","cinematic cutscene movie video timeline playback recording replay capture"),
    ("multiplayer","network net online multiplayer peer lobby matchmaking sync replication replicated remote packet server client connection socket bandwidth"),
    ("profile","profile account user login achievement achievements settings options preferences platform entitlement"),
    ("persistence","save saving saved storage database cache cached serialization serialize deserialize persistent persistence"),
    ("file-io","file files path directory folder read write disk io data archive package pack resource resources parse parser xml json binary metadata config configuration"),
    ("loading","loading load loaded loader unload streaming stream streamed asset assets request requests streaming dictionary"),
    ("memory","memory allocate alloc allocator allocation deallocate free heap pool capacity buffer pointer address limit size bytes overflow"),
    ("containers","array list map set queue hash table vector index count iterator handle id reference registry collection"),
    ("concurrency","thread threads threading mutex lock semaphore fence job jobs worker scheduler channel async wait signal pending dispatch"),
    ("time","time timer clock frame duration elapsed milliseconds timestamp delta tick interval latency"),
    ("diagnostics","error errors warning warn fail failed failure invalid missing unsupported unexpected exception assert log debug trace null bad unable mismatch unknown exceeded empty corrupt"),
    ("instrumentation","profiler profile profiling performance measurement counter metrics statistics analytics telemetry benchmark budget sample samples"),
    ("creation","create created init initialise initialize setup construct start begin open"),
    ("release","delete destroy remove release clear reset shutdown free stop close end detach"),
    ("lookup","get find lookup query check validate valid has exists search resolve select"),
    ("change","set update change add insert push pop apply enable disable activate register attach send receive process execute"),
];

pub(super) fn classify(texts: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<&'static str> {
    let tokens: BTreeSet<_> = texts
        .into_iter()
        .flat_map(|s| crate::dehash::words(s.as_ref()))
        .map(|s| s.to_ascii_lowercase())
        .collect();
    TOPICS
        .iter()
        .filter_map(|(topic, words)| {
            words
                .split_ascii_whitespace()
                .any(|t| tokens.contains(t))
                .then_some(*topic)
        })
        .collect()
}
