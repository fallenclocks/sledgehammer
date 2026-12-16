//! Optional system typography. Never read fonts from project or profile folders.
use super::egui;

pub(super) fn fonts(ctx: &egui::Context) -> egui::FontFamily {
    #[cfg(windows)]
    {
        if let Some(fonts) = FONTS.get_or_init(system_fonts) {
            ctx.set_fonts(fonts.clone());
            return egui::FontFamily::Name("Semibold".into());
        }
    }
    #[cfg(not(windows))]
    let _ = ctx;
    egui::FontFamily::Proportional
}

#[cfg(windows)]
static FONTS: std::sync::OnceLock<Option<egui::FontDefinitions>> = std::sync::OnceLock::new();

#[cfg(windows)]
fn windows_drive() -> Option<std::path::PathBuf> {
    use std::path::{Component, Path, Prefix};
    let windows = std::env::var_os("SystemRoot")?;
    let root = Path::new(&windows);
    let mut parts = root.components();
    let Component::Prefix(prefix) = parts.next()? else {
        return None;
    };
    if !matches!(prefix.kind(), Prefix::Disk(_))
        || parts.next() != Some(Component::RootDir)
        || !parts.next()?.as_os_str().eq_ignore_ascii_case("Windows")
        || parts.next().is_some()
    {
        return None;
    }
    Some(root.parent()?.to_owned())
}

#[cfg(windows)]
fn system_fonts() -> Option<egui::FontDefinitions> {
    use std::path::Path;
    let drive = windows_drive()?;
    let mut defs = egui::FontDefinitions::default();
    for (name, file) in [
        ("Segoe UI", "Windows/Fonts/segoeui.ttf"),
        ("Segoe UI Semibold", "Windows/Fonts/seguisb.ttf"),
    ] {
        let bytes = crate::data::read(&drive, Path::new(file), 4 << 20).ok()?;
        if !bytes.starts_with(&[0, 1, 0, 0]) {
            return None;
        }
        defs.font_data
            .insert(name.into(), egui::FontData::from_owned(bytes).into());
    }
    let regular = defs.families.get_mut(&egui::FontFamily::Proportional)?;
    regular.insert(0, "Segoe UI".into());
    let mut bold = regular.clone();
    bold.insert(0, "Segoe UI Semibold".into());
    defs.families
        .insert(egui::FontFamily::Name("Semibold".into()), bold);
    // egui's parser panics on invalid font data. Validate once before registering.
    std::panic::catch_unwind(|| {
        let fonts = egui::epaint::text::Fonts::new(
            1.,
            2048,
            egui::epaint::AlphaFromCoverage::Linear,
            defs.clone(),
        );
        for family in [
            egui::FontFamily::Proportional,
            egui::FontFamily::Name("Semibold".into()),
        ] {
            let font = egui::FontId::new(16., family);
            if !fonts.has_glyphs(&font, "Sledgehammer 0123456789")
                || !(10.0..=28.0).contains(&fonts.row_height(&font))
            {
                return None;
            }
        }
        Some(defs)
    })
    .ok()
    .flatten()
}

// Load optional system fonts only when a page actually contains catalog rows.
// Keep the primary proportional face first so Latin metrics stay unchanged.
#[cfg(windows)]
pub(super) fn localized_fonts(ctx: &egui::Context) {
    let id = egui::Id::new("localized system fonts");
    if ctx.data_mut(|data| {
        let loaded = data.get_temp::<bool>(id).unwrap_or(false);
        data.insert_temp(id, true);
        loaded
    }) {
        return;
    }
    static LOCALIZED: std::sync::OnceLock<Option<egui::FontDefinitions>> =
        std::sync::OnceLock::new();
    if let Some(defs) = LOCALIZED.get_or_init(localized_definitions) {
        ctx.set_fonts(defs.clone());
        ctx.request_repaint();
    }
}

#[cfg(windows)]
fn localized_definitions() -> Option<egui::FontDefinitions> {
    let drive = windows_drive()?;
    let mut defs = FONTS.get_or_init(system_fonts).clone().unwrap_or_default();
    let mut added = false;
    for (file, sample) in [
        ("Windows/Fonts/msyh.ttc", "\u{4e2d}\u{6587}"),
        ("Windows/Fonts/msgothic.ttc", "\u{3042}\u{30a2}"),
        ("Windows/Fonts/malgun.ttf", "\u{d55c}\u{ae00}"),
    ] {
        let Ok(bytes) = crate::data::read(&drive, std::path::Path::new(file), 24 << 20) else {
            continue;
        };
        if !bytes.starts_with(b"ttcf") && !bytes.starts_with(&[0, 1, 0, 0]) {
            continue;
        }
        let mut candidate = defs.clone();
        candidate
            .font_data
            .insert(file.into(), egui::FontData::from_owned(bytes).into());
        candidate
            .families
            .get_mut(&egui::FontFamily::Proportional)?
            .push(file.into());
        // A corrupt collection must not discard other working faces. Test the
        // first face of each collection independently before installing it.
        let valid = std::panic::catch_unwind(|| {
            let mut probe = candidate.clone();
            probe
                .families
                .insert(egui::FontFamily::Proportional, vec![file.into()]);
            let fonts = egui::epaint::text::Fonts::new(
                1.,
                2048,
                egui::epaint::AlphaFromCoverage::Linear,
                probe,
            );
            fonts.has_glyphs(&egui::FontId::proportional(16.), sample)
        })
        .unwrap_or(false);
        if valid {
            defs = candidate;
            added = true;
        }
    }
    added.then_some(defs)
}

#[cfg(all(test, windows))]
#[test]
fn localized_proportional_face_covers_installed_scripts() {
    let Some(drive) = windows_drive() else { return };
    let required = [
        "Windows/Fonts/msyh.ttc",
        "Windows/Fonts/msgothic.ttc",
        "Windows/Fonts/malgun.ttf",
    ];
    if !required.iter().all(|file| drive.join(file).is_file()) {
        return;
    }
    let defs = localized_definitions().expect("installed CJK system fonts");
    for file in required {
        assert!(defs.font_data.contains_key(file), "missing fallback {file}");
    }
    let fonts =
        egui::epaint::text::Fonts::new(1., 2048, egui::epaint::AlphaFromCoverage::Linear, defs);
    for size in [14., 16.] {
        let face = egui::FontId::proportional(size);
        for sample in [
            "Sledgehammer 0123456789",
            "\u{4e2d}\u{6587}",
            "\u{65e5}\u{672c}\u{8a9e}\u{3042}\u{30a2}",
            "\u{d55c}\u{ae00}",
        ] {
            assert!(
                fonts.has_glyphs(&face, sample),
                "missing glyphs for {sample}"
            );
        }
    }
}
