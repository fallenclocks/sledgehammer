//! Private layout ground-truth generator. Compiled separately from struct_fixture.rs.

#[path = "struct_layout.rs"]
mod layout;

use layout::{Actor, SubStats, Weather};
use std::mem::{offset_of, size_of};

fn main() {
    let build = if cfg!(v2) { "v2" } else { "v1" };
    println!(
        "{{\n\
         \x20 \"build\": \"{build}\",\n\
         \x20 \"structs\": {{\n\
         \x20   \"Actor\": {{\n\
         \x20     \"size\": {actor_size},\n\
         \x20     \"fields\": {{\n\
         \x20       \"health\": {{\"offset\": {a_health}, \"width\": {w_i32}, \"value_kind\": \"int\"}},\n\
         \x20       \"armor\": {{\"offset\": {a_armor}, \"width\": {w_f32}, \"value_kind\": \"float\"}},\n\
         \x20       \"decoy_count\": {{\"offset\": {a_decoy}, \"width\": {w_i32}, \"value_kind\": \"int\"}},\n\
         \x20       \"sub\": {{\"offset\": {a_sub}, \"width\": {w_ptr}, \"value_kind\": \"pointer\"}},\n\
         \x20       \"vec4\": {{\"offset\": {a_vec4}, \"width\": {w_vec4}, \"value_kind\": \"vector\"}},\n\
         \x20       \"mana\": {{\"offset\": {a_mana}, \"width\": {w_i32}, \"value_kind\": \"int\"}}\n\
         \x20     }}\n\
         \x20   }},\n\
         \x20   \"SubStats\": {{\n\
         \x20     \"size\": {sub_size},\n\
         \x20     \"fields\": {{\n\
         \x20       \"crit_rate\": {{\"offset\": {s_crit}, \"width\": {w_f32}, \"value_kind\": \"float\"}},\n\
         \x20       \"power\": {{\"offset\": {s_power}, \"width\": {w_i32}, \"value_kind\": \"int\"}}\n\
         \x20     }}\n\
         \x20   }},\n\
         \x20   \"Weather\": {{\n\
         \x20     \"size\": {weather_size},\n\
         \x20     \"fields\": {{\n\
         \x20       \"wind\": {{\"offset\": {w_wind}, \"width\": {w_i32}, \"value_kind\": \"int\"}},\n\
         \x20       \"rain\": {{\"offset\": {w_rain}, \"width\": {w_f32}, \"value_kind\": \"float\"}}\n\
         \x20     }}\n\
         \x20   }}\n\
         \x20 }}\n\
         }}",
        build = build,
        actor_size = size_of::<Actor>(),
        a_health = offset_of!(Actor, health),
        a_armor = offset_of!(Actor, armor),
        a_decoy = offset_of!(Actor, decoy_count),
        a_sub = offset_of!(Actor, sub),
        a_vec4 = offset_of!(Actor, vec4),
        a_mana = offset_of!(Actor, mana),
        sub_size = size_of::<SubStats>(),
        s_crit = offset_of!(SubStats, crit_rate),
        s_power = offset_of!(SubStats, power),
        weather_size = size_of::<Weather>(),
        w_wind = offset_of!(Weather, wind),
        w_rain = offset_of!(Weather, rain),
        w_i32 = size_of::<i32>(),
        w_f32 = size_of::<f32>(),
        w_ptr = size_of::<*mut SubStats>(),
        w_vec4 = size_of::<[f32; 4]>(),
    );
}
