//! Local numeric client for independently authenticated fixtures. No fallback resolver.
use serde_json::json;
use sledgehammer_scan::package::{Package, Requirements};
use std::{fs, path::Path, process::ExitCode};

fn main() -> Result<ExitCode, Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    let [dir, library, build, requirements] = args.as_slice() else {
        return Err("usage: numeric_client DIR LIBRARY BUILD_SHA256 REQUIREMENTS.json".into());
    };
    let dir = Path::new(dir);
    let requirements: Requirements = serde_json::from_slice(&fs::read(requirements)?)?;
    if requirements
        .features
        .iter()
        .flat_map(|f| &f.dependencies)
        .any(|d| d.key.is_some() || d.id.is_none())
    {
        return Err("numeric selectors only".into());
    }
    let pkg = Package::open(
        &fs::read(dir.join("manifest.json"))?,
        &fs::read(dir.join("table.shrt"))?,
        library,
        build,
    )?;
    let report = pkg.check(&requirements)?;
    let mut result = json!(report);
    result["trust"] = json!("unsigned");
    for (index, feature) in requirements.features.iter().enumerate() {
        if !report.features[index].enabled {
            continue;
        }
        for (i, d) in feature.dependencies.iter().enumerate() {
            if let Ok(location) = pkg.lookup(library, d) {
                result["features"][index]["dependencies"][i]["location"] = json!(location);
            }
        }
    }
    println!("{result}");
    Ok(ExitCode::from(if report.compatible { 0 } else { 2 }))
}
