// SPDX-FileCopyrightText: 2026 Ken Tobias
// SPDX-License-Identifier: GPL-3.0-or-later

//! Installed package count detection.
//!
//! Supports Pacman (Arch / MSYS2), Dpkg (Debian), Portage (Gentoo), XBPS (Void),
//! RPM / rpm-ostree (Fedora/RHEL/Silverblue), Flatpak, Snap, APK (Alpine), Nix,
//! Homebrew (macOS & Linuxbrew), MacPorts, Scoop, Chocolatey, WinGet (portable),
//! and Cargo (`~/.cargo/.crates.toml` / `.crates2.json`).

/// Builds the SQLite URI used to read the RPM database without write access.
///
/// `/var/lib/rpm/rpmdb.sqlite` is owned by root (mode 0644) inside a root-owned directory,
/// so an unprivileged process cannot create the journal sidecar files SQLite wants — and
/// SQLite reports that as `attempt to write a readonly database` on the **query**, not on
/// `open()`. Plain `mode=ro` is not enough for the same reason: it still needs to touch the
/// directory. `immutable=1` promises SQLite the file will not change while it is open, which
/// lets it skip locking and sidecars entirely, so the count succeeds as a normal user.
///
/// This is why `Packages` previously appeared only under `sudo`.
#[cfg(all(
    feature = "packages",
    any(not(any(target_os = "macos", target_os = "windows")), test)
))]
fn rpm_db_uri(path: &str) -> String {
    format!("file:{path}?immutable=1")
}

/// Selects the active RPM SQLite database path and display label (`"rpm"` or `"rpm-ostree"`).
#[cfg(all(
    feature = "packages",
    any(not(any(target_os = "macos", target_os = "windows")), test)
))]
fn select_rpm_db_and_label(
    primary_exists: bool,
    ostree_db_exists: bool,
    ostree_booted: bool,
) -> Option<(&'static str, &'static str)> {
    let label = if ostree_booted { "rpm-ostree" } else { "rpm" };
    if primary_exists {
        Some(("/var/lib/rpm/rpmdb.sqlite", label))
    } else if ostree_db_exists {
        Some(("/usr/share/rpm/rpmdb.sqlite", label))
    } else {
        None
    }
}

/// Counts Pacman package directories under a `local` database directory (Linux or MSYS2).
#[cfg(not(target_os = "macos"))]
fn count_pacman_packages(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .count()
}

/// Counts active Snap package directories under `/snap` or `/var/lib/snapd/snap`,
/// ignoring wrapper directories like `bin` and files like `README`.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn count_snap_packages(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| {
            let name = e.file_name();
            let name = name.to_string_lossy();
            !name.starts_with('.') && name != "bin"
        })
        .filter(|e| e.path().join("current").symlink_metadata().is_ok())
        .count()
}

/// Counts installed Alpine packages from `/lib/apk/db/installed` (one `P:` line per package).
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn parse_apk_installed(content: &str) -> usize {
    content.lines().filter(|l| l.starts_with("P:")).count()
}

/// Skips whitespace bytes in `bytes` starting at `idx`.
fn skip_json_ws(bytes: &[u8], mut idx: usize) -> usize {
    while idx < bytes.len() && bytes[idx].is_ascii_whitespace() {
        idx += 1;
    }
    idx
}

/// Skips a JSON string literal starting at the opening `"` byte `bytes[idx]`,
/// returning the index immediately after its closing `"`.
fn skip_json_string(bytes: &[u8], idx: usize) -> Option<usize> {
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    let mut i = idx + 1;
    let mut escaping = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaping {
            escaping = false;
        } else if b == b'\\' {
            escaping = true;
        } else if b == b'"' {
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

/// Parses a JSON string literal starting at the opening `"` byte `bytes[idx]`,
/// returning `(decoded_string, next_index)`.
fn parse_json_string(bytes: &[u8], idx: usize) -> Option<(String, usize)> {
    if bytes.get(idx) != Some(&b'"') {
        return None;
    }
    let mut i = idx + 1;
    let mut out = Vec::new();
    let mut escaping = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaping {
            out.push(b);
            escaping = false;
        } else if b == b'\\' {
            escaping = true;
        } else if b == b'"' {
            let text = String::from_utf8(out).ok()?;
            return Some((text, i + 1));
        } else {
            out.push(b);
        }
        i += 1;
    }
    None
}

/// Skips one complete JSON value (object, array, string, number, bool, or null),
/// returning the index immediately after it.
fn skip_json_value(bytes: &[u8], idx: usize) -> Option<usize> {
    let mut i = skip_json_ws(bytes, idx);
    match *bytes.get(i)? {
        b'"' => skip_json_string(bytes, i),
        b'{' | b'[' => {
            let mut depth = 0usize;
            while i < bytes.len() {
                match bytes[i] {
                    b'"' => {
                        i = skip_json_string(bytes, i)?;
                        continue;
                    }
                    b'{' | b'[' => depth += 1,
                    b'}' | b']' => {
                        depth -= 1;
                        if depth == 0 {
                            return Some(i + 1);
                        }
                    }
                    _ => {}
                }
                i += 1;
            }
            None
        }
        _ => {
            let start = i;
            while i < bytes.len()
                && !matches!(bytes[i], b',' | b'}' | b']' | b' ' | b'\n' | b'\r' | b'\t')
            {
                i += 1;
            }
            if i == start {
                None
            } else {
                Some(i)
            }
        }
    }
}

/// Counts direct entries in a named top-level JSON object (or array, when `allow_array` is set).
///
/// Used cleanly without `serde_json` for both Nix `manifest.json` (`"elements"`) and
/// Cargo `.crates2.json` (`"installs"`).
fn count_json_section_entries(
    content: &str,
    section_key: &str,
    allow_array: bool,
) -> Option<usize> {
    let bytes = content.as_bytes();
    let mut i = skip_json_ws(bytes, 0);
    if bytes.get(i) != Some(&b'{') {
        return None;
    }
    i += 1;
    loop {
        i = skip_json_ws(bytes, i);
        match bytes.get(i).copied() {
            Some(b'}') | None => return None,
            Some(b',') => {
                i += 1;
                continue;
            }
            Some(b'"') => {}
            Some(_) => return None,
        }
        let (key, after_key) = parse_json_string(bytes, i)?;
        i = skip_json_ws(bytes, after_key);
        if bytes.get(i) != Some(&b':') {
            return None;
        }
        i = skip_json_ws(bytes, i + 1);
        if key != section_key {
            i = skip_json_value(bytes, i)?;
            continue;
        }
        match bytes.get(i).copied() {
            Some(b'{') => {
                let mut count = 0usize;
                i += 1;
                loop {
                    i = skip_json_ws(bytes, i);
                    match bytes.get(i).copied() {
                        Some(b'}') | None => return Some(count),
                        Some(b',') => {
                            i += 1;
                            continue;
                        }
                        Some(b'"') => {
                            let after_entry_key = skip_json_string(bytes, i)?;
                            i = skip_json_ws(bytes, after_entry_key);
                            if bytes.get(i) != Some(&b':') {
                                return Some(count);
                            }
                            i = skip_json_value(bytes, i + 1)?;
                            count += 1;
                        }
                        Some(_) => return Some(count),
                    }
                }
            }
            Some(b'[') if allow_array => {
                let mut count = 0usize;
                i += 1;
                loop {
                    i = skip_json_ws(bytes, i);
                    match bytes.get(i).copied() {
                        Some(b']') | None => return Some(count),
                        Some(b',') => {
                            i += 1;
                            continue;
                        }
                        Some(_) => {
                            i = skip_json_value(bytes, i)?;
                            count += 1;
                        }
                    }
                }
            }
            _ => return None,
        }
    }
}

/// Counts installed Nix packages inside either `manifest.json` (`nix profile`)
/// or `manifest.nix` (`nix-env` / NixOS profile).
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn count_nix_manifest_text(content: &str) -> usize {
    let trimmed = content.trim_start();
    if trimmed.starts_with('{') {
        count_json_section_entries(trimmed, "elements", true).unwrap_or(0)
    } else {
        content.matches("type = \"derivation\"").count()
    }
}

/// Counts installed crates listed under `[v1]` in `$CARGO_HOME/.crates.toml`.
fn parse_cargo_crates_toml(content: &str) -> usize {
    let mut in_v1 = false;
    let mut count = 0usize;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_v1 = line == "[v1]";
            continue;
        }
        if in_v1 && line.starts_with('"') {
            if let Some(after_key) = skip_json_string(line.as_bytes(), 0) {
                if let Some(after_eq) = line[after_key..].trim_start().strip_prefix('=') {
                    if after_eq.trim_start().starts_with('[') {
                        count += 1;
                    }
                }
            }
        }
    }
    count
}

/// Counts installed crates under `"installs"` in `$CARGO_HOME/.crates2.json`.
fn parse_cargo_crates2_json(content: &str) -> usize {
    count_json_section_entries(content, "installs", false).unwrap_or(0)
}

/// Resolves `$CARGO_HOME` (falling back to `~/.cargo`) and counts `cargo install` crates.
fn detect_cargo_packages() -> usize {
    let cargo_home = std::env::var_os("CARGO_HOME")
        .filter(|v| !v.is_empty())
        .map(std::path::PathBuf::from)
        .or_else(|| dirs::home_dir().map(|h| h.join(".cargo")));
    let Some(cargo_home) = cargo_home else {
        return 0;
    };
    if let Ok(toml) = std::fs::read_to_string(cargo_home.join(".crates.toml")) {
        return parse_cargo_crates_toml(&toml);
    }
    if let Ok(json) = std::fs::read_to_string(cargo_home.join(".crates2.json")) {
        return parse_cargo_crates2_json(&json);
    }
    0
}

/// Counts non-hidden entries inside `dir` (skipping dotfiles such as Homebrew Caskroom's
/// `.metadata` directory and `.DS_Store`).
pub fn count_visible_dir_entries(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .count()
}

/// Counts active Flatpak installations under `dir` (`app/` or `runtime/`), skipping
/// dotfiles and empty directories left behind after `flatpak uninstall`.
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
pub fn count_active_flatpak_entries(dir: &std::path::Path) -> usize {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return 0;
    };
    entries
        .filter_map(|e| e.ok())
        .filter(|e| !e.file_name().to_string_lossy().starts_with('.'))
        .filter(|e| is_active_flatpak_entry(&e.path()))
        .count()
}

/// Returns `true` when a Flatpak `<id>` directory contains an active deployment
/// (`current` symlink or `<arch>/<branch>/active`).
#[cfg(any(not(any(target_os = "macos", target_os = "windows")), test))]
fn is_active_flatpak_entry(id_dir: &std::path::Path) -> bool {
    if id_dir.join("current").symlink_metadata().is_ok() {
        return true;
    }
    let Ok(archs) = std::fs::read_dir(id_dir) else {
        return false;
    };
    for arch in archs.flatten() {
        let Ok(branches) = std::fs::read_dir(arch.path()) else {
            continue;
        };
        for branch in branches.flatten() {
            if branch.path().join("active").symlink_metadata().is_ok() {
                return true;
            }
        }
    }
    false
}

/// Formats per-package-manager counts into a summary string.
///
/// A single manager renders as `"183 (brew)"`; multiple managers include the total and
/// breakdown, e.g. `"191 (183 brew, 8 brew-cask)"`.
pub fn format_package_counts(counts: &[(&str, usize)]) -> Option<String> {
    let active: Vec<(&str, usize)> = counts.iter().copied().filter(|(_, c)| *c > 0).collect();
    match active.as_slice() {
        [] => None,
        [(mgr, count)] => Some(format!("{} ({})", count, mgr)),
        many => {
            let total: usize = many.iter().map(|(_, c)| *c).sum();
            let breakdown: Vec<String> = many.iter().map(|(m, c)| format!("{} {}", c, m)).collect();
            Some(format!("{} ({})", total, breakdown.join(", ")))
        }
    }
}

pub(crate) fn detect_packages() -> Option<String> {
    let mut counts = detect_os_packages();
    let cargo = detect_cargo_packages();
    if cargo > 0 {
        counts.push(("cargo", cargo));
    }
    format_package_counts(&counts)
}

fn detect_os_packages() -> Vec<(&'static str, usize)> {
    #[cfg(target_os = "macos")]
    {
        let mut counts = Vec::new();
        let mut brew = 0;
        for cellar_path in &["/opt/homebrew/Cellar", "/usr/local/Cellar"] {
            brew += count_visible_dir_entries(std::path::Path::new(cellar_path));
        }
        if brew > 0 {
            counts.push(("brew", brew));
        }

        let mut cask = 0;
        for cask_path in &["/opt/homebrew/Caskroom", "/usr/local/Caskroom"] {
            cask += count_visible_dir_entries(std::path::Path::new(cask_path));
        }
        if cask > 0 {
            counts.push(("brew-cask", cask));
        }

        let macports =
            count_visible_dir_entries(std::path::Path::new("/opt/local/var/macports/software"));
        if macports > 0 {
            counts.push(("macports", macports));
        }

        counts
    }

    #[cfg(target_os = "windows")]
    {
        let mut counts = Vec::new();
        let mut scoop_dir_opt: Option<std::path::PathBuf> = None;
        if let Some(home) = dirs::home_dir() {
            let scoop_dir = std::env::var("SCOOP")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|_| home.join("scoop"));
            let scoop = count_visible_dir_entries(&scoop_dir.join("apps"));
            if scoop > 0 {
                counts.push(("scoop", scoop));
            }
            scoop_dir_opt = Some(scoop_dir);
        }

        let choco_install = std::env::var("ChocolateyInstall")
            .unwrap_or_else(|_| "C:\\ProgramData\\chocolatey".to_string());
        let choco = count_visible_dir_entries(&std::path::Path::new(&choco_install).join("lib"));
        if choco > 0 {
            counts.push(("choco", choco));
        }

        // WinGet portable / archive packages live directly under `%LOCALAPPDATA%\Microsoft\WinGet\Packages`;
        // checking that directory stays instantaneous without spawning `winget.exe list` (~1.5s).
        let local_appdata = std::env::var_os("LOCALAPPDATA")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(dirs::data_local_dir);
        if let Some(base) = local_appdata {
            let winget =
                count_visible_dir_entries(&base.join("Microsoft").join("WinGet").join("Packages"));
            if winget > 0 {
                counts.push(("winget", winget));
            }
        }

        // MSYS2 pacman databases.
        let mut msys_roots: Vec<std::path::PathBuf> = Vec::new();
        if let Some(msys) = std::env::var_os("MSYS2_PATH").filter(|v| !v.is_empty()) {
            msys_roots.push(std::path::PathBuf::from(msys));
        }
        msys_roots.push(std::path::PathBuf::from("C:\\msys64"));
        msys_roots.push(std::path::PathBuf::from("C:\\msys32"));
        if let Some(scoop_dir) = scoop_dir_opt {
            msys_roots.push(scoop_dir.join("apps").join("msys2").join("current"));
        }
        let mut seen_msys = Vec::new();
        let mut msys2_pacman = 0usize;
        for root in msys_roots {
            let local_db = root.join("var").join("lib").join("pacman").join("local");
            if let Ok(canon) = std::fs::canonicalize(&local_db) {
                if !seen_msys.contains(&canon) {
                    seen_msys.push(canon.clone());
                    msys2_pacman += count_pacman_packages(&canon);
                }
            }
        }
        if msys2_pacman > 0 {
            counts.push(("pacman", msys2_pacman));
        }

        counts
    }

    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        let mut counts: Vec<(&'static str, usize)> = Vec::new();

        let pacman = count_pacman_packages(std::path::Path::new("/var/lib/pacman/local"));
        if pacman > 0 {
            counts.push(("pacman", pacman));
        }

        if let Ok(entries) = std::fs::read_dir("/var/lib/dpkg/info") {
            let count = entries
                .filter_map(|e| e.ok())
                .filter(|e| e.path().extension().is_some_and(|ext| ext == "list"))
                .count();
            if count > 0 {
                counts.push(("dpkg", count));
            }
        }

        if let Ok(entries) = std::fs::read_dir("/var/db/pkg") {
            let count: usize = entries
                .filter_map(|e| e.ok())
                .map(|e| count_visible_dir_entries(&e.path()))
                .sum();
            if count > 0 {
                counts.push(("portage", count));
            }
        }

        if let Ok(entries) = std::fs::read_dir("/var/db/xbps") {
            let count = entries
                .filter_map(|e| e.ok())
                .filter(|e| {
                    e.file_name().to_string_lossy().starts_with("pkgdb-")
                        || e.path().extension().is_some_and(|ext| ext == "plist")
                })
                .filter(|e| !e.file_name().to_string_lossy().starts_with("pkgdb-"))
                .count();
            if count > 0 {
                counts.push(("xbps", count));
            }
        }

        #[cfg(feature = "packages")]
        {
            let primary_rpm = std::path::Path::new("/var/lib/rpm/rpmdb.sqlite").exists();
            let ostree_rpm = std::path::Path::new("/usr/share/rpm/rpmdb.sqlite").exists();
            let ostree_booted = std::path::Path::new("/run/ostree-booted").exists();
            if let Some((rpm_db, rpm_label)) =
                select_rpm_db_and_label(primary_rpm, ostree_rpm, ostree_booted)
            {
                use rusqlite::OpenFlags;
                let flags = OpenFlags::SQLITE_OPEN_READ_ONLY
                    | OpenFlags::SQLITE_OPEN_URI
                    | OpenFlags::SQLITE_OPEN_NO_MUTEX;
                match rusqlite::Connection::open_with_flags(rpm_db_uri(rpm_db), flags) {
                    Ok(conn) => {
                        // Exclude `gpg-pubkey` pseudo-packages (imported RPM signing keys) when the
                        // `Name` index table is present, matching `fastfetch` and `rpm -qa`.
                        let query_res = conn
                            .query_row(
                                "SELECT COUNT(*) FROM Name WHERE key != 'gpg-pubkey'",
                                [],
                                |row| row.get::<_, i64>(0),
                            )
                            .or_else(|_| {
                                conn.query_row("SELECT COUNT(*) FROM Packages", [], |row| {
                                    row.get::<_, i64>(0)
                                })
                            });
                        match query_res {
                            Ok(count) if count > 0 => counts.push((rpm_label, count as usize)),
                            Ok(_) => {}
                            // Surfaced rather than swallowed: the read-only-database failure this
                            // URI exists to prevent used to land here and vanish silently, so the
                            // field simply disappeared with no clue why.
                            Err(e) => {
                                eprintln!("warning: failed to query RPM database at {rpm_db}: {e}");
                            }
                        }
                    }
                    Err(e) => {
                        eprintln!("warning: failed to open RPM database at {rpm_db}: {e}");
                    }
                }
            }
        }

        if let Some(apk_db) = ["/lib/apk/db/installed", "/usr/lib/apk/db/installed"]
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok())
        {
            let apk = parse_apk_installed(&apk_db);
            if apk > 0 {
                counts.push(("apk", apk));
            }
        }

        let mut flatpak =
            count_active_flatpak_entries(std::path::Path::new("/var/lib/flatpak/app"))
                + count_active_flatpak_entries(std::path::Path::new("/var/lib/flatpak/runtime"));
        let home = dirs::home_dir();
        if let Some(ref home_dir) = home {
            let user_fp = home_dir.join(".local/share/flatpak");
            flatpak += count_active_flatpak_entries(&user_fp.join("app"))
                + count_active_flatpak_entries(&user_fp.join("runtime"));
        }
        if flatpak > 0 {
            counts.push(("flatpak", flatpak));
        }

        let mut seen_snap = Vec::new();
        let mut snap = 0usize;
        for snap_root in &["/snap", "/var/lib/snapd/snap"] {
            if let Ok(canon) = std::fs::canonicalize(snap_root) {
                if !seen_snap.contains(&canon) {
                    seen_snap.push(canon.clone());
                    snap += count_snap_packages(&canon);
                }
            }
        }
        if snap > 0 {
            counts.push(("snap", snap));
        }

        let state_home = std::env::var_os("XDG_STATE_HOME")
            .filter(|v| !v.is_empty())
            .map(std::path::PathBuf::from)
            .or_else(|| home.as_ref().map(|h| h.join(".local/state")));
        let mut nix_profiles: Vec<std::path::PathBuf> = Vec::new();
        nix_profiles.push(std::path::PathBuf::from("/nix/var/nix/profiles/default"));
        nix_profiles.push(std::path::PathBuf::from("/run/current-system"));
        if let Ok(user) = std::env::var("USER") {
            if !user.is_empty() {
                nix_profiles.push(std::path::PathBuf::from(format!(
                    "/etc/profiles/per-user/{user}"
                )));
            }
        }
        if let Some(ref home_dir) = home {
            nix_profiles.push(home_dir.join(".nix-profile"));
        }
        if let Some(ref st) = state_home {
            nix_profiles.push(st.join("nix/profiles/profile"));
            nix_profiles.push(st.join("nix/profiles/home-manager"));
        }
        let mut seen_nix = Vec::new();
        let mut nix = 0usize;
        for prof in nix_profiles {
            let Ok(canon) = std::fs::canonicalize(&prof) else {
                continue;
            };
            if seen_nix.contains(&canon) {
                continue;
            }
            seen_nix.push(canon.clone());
            if let Ok(json) = std::fs::read_to_string(canon.join("manifest.json")) {
                nix += count_nix_manifest_text(&json);
            } else if let Ok(nix_manifest) = std::fs::read_to_string(canon.join("manifest.nix")) {
                nix += count_nix_manifest_text(&nix_manifest);
            }
        }
        if nix > 0 {
            counts.push(("nix", nix));
        }

        let mut brew_prefixes: Vec<std::path::PathBuf> =
            vec![std::path::PathBuf::from("/home/linuxbrew/.linuxbrew")];
        if let Some(ref home_dir) = home {
            brew_prefixes.push(home_dir.join(".linuxbrew"));
        }
        if let Some(prefix) = std::env::var_os("HOMEBREW_PREFIX").filter(|v| !v.is_empty()) {
            brew_prefixes.push(std::path::PathBuf::from(prefix));
        }
        let mut seen_brew = Vec::new();
        let mut brew = 0usize;
        let mut cask = 0usize;
        for prefix in brew_prefixes {
            let Ok(canon) = std::fs::canonicalize(&prefix) else {
                continue;
            };
            if seen_brew.contains(&canon) {
                continue;
            }
            seen_brew.push(canon.clone());
            brew += count_visible_dir_entries(&canon.join("Cellar"));
            cask += count_visible_dir_entries(&canon.join("Caskroom"));
        }
        if brew > 0 {
            counts.push(("brew", brew));
        }
        if cask > 0 {
            counts.push(("brew-cask", cask));
        }

        counts
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(feature = "packages")]
    #[test]
    fn test_rpm_db_uri_requests_immutable() {
        // `immutable=1` is the load-bearing part: without it an unprivileged read of the
        // root-owned rpmdb fails with "attempt to write a readonly database".
        assert_eq!(
            rpm_db_uri("/var/lib/rpm/rpmdb.sqlite"),
            "file:/var/lib/rpm/rpmdb.sqlite?immutable=1"
        );
    }

    #[cfg(feature = "packages")]
    #[test]
    fn test_rpm_db_uri_is_a_file_uri() {
        // The `file:` scheme is what makes SQLITE_OPEN_URI parse the query string at all;
        // a bare path would silently ignore `immutable=1`.
        let uri = rpm_db_uri("/tmp/some.sqlite");
        assert!(uri.starts_with("file:"));
        assert!(uri.contains("?immutable=1"));
    }

    #[test]
    fn test_format_package_counts() {
        assert_eq!(format_package_counts(&[]), None);
        assert_eq!(
            format_package_counts(&[("brew", 0), ("brew-cask", 0)]),
            None
        );
        assert_eq!(
            format_package_counts(&[("brew", 183), ("brew-cask", 0)]),
            Some("183 (brew)".to_string())
        );
        assert_eq!(
            format_package_counts(&[("brew", 183), ("brew-cask", 8), ("macports", 0)]),
            Some("191 (183 brew, 8 brew-cask)".to_string())
        );
    }

    #[test]
    fn test_count_visible_dir_entries_skips_dotfiles() {
        let dir = std::env::temp_dir().join(format!("retch-pkg-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".metadata")).unwrap();
        std::fs::create_dir_all(dir.join("ghostty")).unwrap();
        std::fs::create_dir_all(dir.join("rectangle")).unwrap();
        assert_eq!(count_visible_dir_entries(&dir), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_count_active_flatpak_entries_skips_uninstalled_remnants() {
        let dir = std::env::temp_dir().join(format!("retch-flatpak-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        // Active app with `current` marker
        std::fs::create_dir_all(dir.join("org.mozilla.firefox/current")).unwrap();
        // Active runtime with `<arch>/<branch>/active` marker
        std::fs::create_dir_all(dir.join("org.freedesktop.Platform/x86_64/24.08/active")).unwrap();
        // Uninstalled remnant directory with no `current` or `active`
        std::fs::create_dir_all(dir.join("org.old.UninstalledApp/x86_64/stable")).unwrap();
        assert_eq!(count_active_flatpak_entries(&dir), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(feature = "packages")]
    #[test]
    fn test_select_rpm_db_and_label() {
        assert_eq!(
            select_rpm_db_and_label(true, false, false),
            Some(("/var/lib/rpm/rpmdb.sqlite", "rpm"))
        );
        assert_eq!(
            select_rpm_db_and_label(false, true, true),
            Some(("/usr/share/rpm/rpmdb.sqlite", "rpm-ostree"))
        );
        assert_eq!(
            select_rpm_db_and_label(true, true, true),
            Some(("/var/lib/rpm/rpmdb.sqlite", "rpm-ostree"))
        );
        assert_eq!(select_rpm_db_and_label(false, false, false), None);
    }

    #[test]
    fn test_count_snap_packages_skips_bin_and_remnants() {
        let dir = std::env::temp_dir().join(format!("retch-snap-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("bin")).unwrap();
        std::fs::write(dir.join("README"), b"snap readme").unwrap();
        std::fs::create_dir_all(dir.join("firefox/current")).unwrap();
        std::fs::create_dir_all(dir.join("bare/current")).unwrap();
        std::fs::create_dir_all(dir.join("stale-dir-without-current/12")).unwrap();
        assert_eq!(count_snap_packages(&dir), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_parse_apk_installed() {
        let fixture = "\
C:Q1abc=
P:musl
V:1.2.5-r0

C:Q1def=
P:busybox
V:1.36.1-r1

P:alpine-baselayout
V:3.6.5-r0
";
        assert_eq!(parse_apk_installed(fixture), 3);
        assert_eq!(parse_apk_installed(""), 0);
    }

    #[test]
    fn test_count_nix_manifest_text() {
        let json_v3 = r#"{
  "version": 3,
  "elements": {
    "hello": { "active": true, "storePaths": ["/nix/store/aaa-hello"], "nested": {"elements": 1} },
    "ripgrep": { "active": true, "attrPath": "nixpkgs#ripgrep", "escaped": "a\"b}c" }
  }
}"#;
        assert_eq!(count_nix_manifest_text(json_v3), 2);

        let json_v1 = r#"{"version": 1, "elements": [{"storePaths": ["/nix/store/a"]}, {"storePaths": ["/nix/store/b"]}, {"storePaths": ["/nix/store/c"]}]}"#;
        assert_eq!(count_nix_manifest_text(json_v1), 3);

        let manifest_nix = "\
[
  {
    name = \"hello-2.12.1\";
    out = { outPath = \"/nix/store/xxx\"; };
    type = \"derivation\";
  }
  {
    name = \"fd-10.2.0\";
    type = \"derivation\";
  }
]
";
        assert_eq!(count_nix_manifest_text(manifest_nix), 2);

        let single_line_nix =
            r#"[ { name = "hello"; type = "derivation"; } { name = "fd"; type = "derivation"; } ]"#;
        assert_eq!(count_nix_manifest_text(single_line_nix), 2);

        let utf8_json = r#"{"elements": {"café": {"desc": "héllo — world"}}}"#;
        assert_eq!(count_nix_manifest_text(utf8_json), 1);

        // Malformed inputs must terminate cleanly rather than looping.
        assert_eq!(count_nix_manifest_text(r#"{"elements": [}]}"#), 0);
        assert_eq!(count_nix_manifest_text(r#"{"elements": [,]}"#), 0);
    }

    #[test]
    fn test_parse_cargo_crates_manifests() {
        let toml = r#"[v1]
"bat 0.24.0 (registry+https://github.com/rust-lang/crates.io-index)" = ["bat"]
"cargo-update 16.0.0 (registry+https://github.com/rust-lang/crates.io-index)" = [
    "cargo-install-update",
    "cargo-install-update-config",
]
"just 1.36.0 (registry+https://github.com/rust-lang/crates.io-index)" = ["just"]
"#;
        assert_eq!(parse_cargo_crates_toml(toml), 3);

        let compact_toml = "[v1]\n\"eza 0.21.0 (registry+...)\"=[\"eza\"]\n";
        assert_eq!(parse_cargo_crates_toml(compact_toml), 1);

        let json = r#"{
  "installs": {
    "bat 0.24.0 (registry+...)": {"bins": ["bat"], "other": {"a": 1}},
    "just 1.36.0 (registry+...)": {"bins": ["just"]}
  },
  "v1": {}
}"#;
        assert_eq!(parse_cargo_crates2_json(json), 2);
        assert_eq!(parse_cargo_crates2_json(r#"{"installs": {"a": }}"#), 0);
    }
}
