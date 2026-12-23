//! What is kept of a caught moment beside the memory copy: who holds the copy, and every thread's registers.
use serde_json::{json, Value};

#[derive(Clone, Default)]
pub struct Thread { pub id: u32, pub teb: u64, pub start: String, pub gpr: [u64; 16], pub rip: u64, pub flags: u64, pub xmm: [u128; 16], pub stack: Vec<(String, u64, u64)> }

#[derive(Default)]
pub struct Moment { pub copy: String, pub why: String, pub hit: u32, pub base: u64, pub modules: Vec<(u64, String)>, pub threads: Vec<Thread> }

fn h(v: &Value) -> u64 { u64::from_str_radix(v.as_str().unwrap_or("0"), 16).unwrap_or(0) }

impl Moment {
    pub fn save(&self, path: &std::path::Path) -> std::io::Result<()> {
        let v = json!({ "copy": self.copy, "why": self.why, "hit": self.hit, "base": format!("{:x}", self.base),
            "modules": self.modules.iter().map(|m| json!([format!("{:x}", m.0), m.1])).collect::<Vec<_>>(),
            "threads": self.threads.iter().map(|t| json!({ "id": t.id, "teb": format!("{:x}", t.teb), "start": t.start, "rip": format!("{:x}", t.rip), "flags": format!("{:x}", t.flags),
                "gpr": t.gpr.iter().map(|x| format!("{x:x}")).collect::<Vec<_>>(), "xmm": t.xmm.iter().map(|x| format!("{x:x}")).collect::<Vec<_>>(),
                "stack": t.stack.iter().map(|f| json!([f.0, format!("{:x}", f.1), format!("{:x}", f.2)])).collect::<Vec<_>>() })).collect::<Vec<_>>() });
        std::fs::write(path, serde_json::to_string_pretty(&v)?)
    }
    pub fn load(path: &str) -> Self {
        let v: Value = serde_json::from_slice(&std::fs::read(path).expect("the moment file")).expect("a moment file");
        let list = |v: &Value| v.as_array().cloned().unwrap_or_default();
        Self { copy: v["copy"].as_str().unwrap_or("").into(), why: v["why"].as_str().unwrap_or("").into(), hit: v["hit"].as_u64().unwrap_or(0) as u32, base: h(&v["base"]),
            modules: list(&v["modules"]).iter().map(|m| (h(&m[0]), m[1].as_str().unwrap_or("").to_string())).collect(),
            threads: list(&v["threads"]).iter().map(|t| {
                let mut o = Thread { id: t["id"].as_u64().unwrap_or(0) as u32, teb: h(&t["teb"]), start: t["start"].as_str().unwrap_or("").into(), rip: h(&t["rip"]), flags: h(&t["flags"]), ..Thread::default() };
                for (i, x) in list(&t["gpr"]).iter().enumerate() { o.gpr[i] = h(x) }
                for (i, x) in list(&t["xmm"]).iter().enumerate() { o.xmm[i] = u128::from_str_radix(x.as_str().unwrap_or("0"), 16).unwrap_or(0) }
                o.stack = list(&t["stack"]).iter().map(|f| (f[0].as_str().unwrap_or("").to_string(), h(&f[1]), h(&f[2]))).collect();
                o
            }).collect() }
    }
}
