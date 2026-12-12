use crate::engine::types::{Detection, Severity};
use std::path::Path;

#[derive(Clone, Debug)]
pub struct FileContext {
    pub path: String,
    pub name: String,
    pub ext: String,
    pub size: u64,
    pub severity: Severity,
    pub category: String,
    pub name_hint: String,
    pub details: Vec<String>,
}

pub fn quick_note(ctx: &FileContext) -> String {
    let path = ctx.path.to_lowercase();
    let name = ctx.name.to_lowercase();
    let ext = ctx.ext.to_lowercase();
    let mut parts: Vec<String> = Vec::new();

    // Location / origin
    let location = detect_location(&path);
    parts.push(format!("Location: {location}."));

    // Game / app context
    if let Some(game) = detect_game(&path, &name) {
        parts.push(format!("Game/app context: {game}."));
    }

    // Purpose / file type
    parts.push(format!("Likely role: {}.", describe_role(&name, &ext, &path)));

    // Why suspicious
    let why = describe_reason(ctx);
    if !why.is_empty() {
        parts.push(format!("Why flagged: {why}."));
    }

    // Guidance
    parts.push(guidance(ctx, &path).to_string());

    // Keep it compact
    let mut out = parts.join(" ");
    if out.len() > 700 {
        out.truncate(697);
        out.push_str("...");
    }
    out
}

pub fn is_known_game_path(path: &Path) -> bool {
    let p = path.to_string_lossy().to_lowercase();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    let in_game_dir = [
        "/steamapps/common/",
        "/steamapps/compatdata/",
        "/.steam/steam/",
        "/.local/share/steam/",
        "/.minecraft/",
        "/lutris/",
        "/heroic/",
        "/bottles/",
        "/.wine/",
        "/drive_c/",
        "c:/program files",
        "c:/program files (x86)",
        "/epic games/",
        "/gog galaxy/",
        "/origin games/",
        "/.local/share/com.epicgames",
        "/.var/app/com.valvesoftware.steam/",
        "/.var/app/com.heroicgameslauncher.hgl/",
        "/games/",
    ].iter().any(|n| p.contains(n));
    if in_game_dir {
        return true;
    }
    // Known anti-cheat components are common false positives even when downloaded.
    let anti_cheat = ["easyanticheat", "eac_launcher", "battleye", "beservice", "start_protected_game"];
    anti_cheat.iter().any(|n| p.contains(n) || name.contains(n))
}

pub fn note_for_detection(d: &Detection) -> String {
    let name = d.path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_else(|| d.name.clone());
    let ext = d.path
        .extension()
        .map(|s| s.to_string_lossy().to_lowercase())
        .unwrap_or_default();
    quick_note(&FileContext {
        path: d.path.to_string_lossy().to_string(),
        name,
        ext,
        size: d.size,
        severity: d.severity,
        category: d.category.clone(),
        name_hint: d.name.clone(),
        details: d.details.clone(),
    })
}

fn detect_location(path: &str) -> &'static str {
    let rules: &[(&[&str], &str)] = &[
        (&["/steam/steamapps", "/.steam/", "/steamapps/common/"], "Steam game files"),
        (&["/lutris/"], "Lutris game files"),
        (&["/heroic/"], "Heroic game launcher files"),
        (&["/bottles/"], "Bottles/Wine app files"),
        (&["/.wine/", "/wineprefix", "drive_c/"], "Wine/Windows compatibility prefix"),
        (&["/proton"], "Proton compatibility files"),
        (&["/.minecraft/", "/minecraft/"], "Minecraft game files"),
        (&["/epicgames", "/epic games/"], "Epic Games files"),
        (&["/gog"], "GOG game files"),
        (&["/origin/"], "Origin game files"),
        (&["/ubisoft"], "Ubisoft game files"),
        (&["/.local/share/flatpak/", "/var/lib/flatpak/"], "Flatpak application files"),
        (&["/snap/"], "Snap application files"),
        (&["/usr/bin/", "/usr/sbin/", "/usr/lib/", "/usr/share/"], "system package files"),
        (&["/opt/"], "third-party application files (/opt)"),
        (&["/downloads/"], "Downloads folder (manually downloaded file)"),
        (&["/desktop/"], "Desktop (user-placed file)"),
        (&["/documents/"], "Documents folder"),
        (&["/tmp/", "/.cache/"], "temporary/cache location"),
        (&["/home/"], "user home directory"),
    ];
    for (needles, label) in rules {
        if needles.iter().any(|n| path.contains(n)) {
            return label;
        }
    }
    "outside common app/game folders"
}

fn detect_game(path: &str, name: &str) -> Option<String> {
    let hay = format!("{path} {name}");
    let games: &[(&[&str], &str)] = &[
        (&["minecraft"], "Minecraft"),
        (&["counter-strike", "cs2", "csgo"], "Counter-Strike"),
        (&["dota"], "Dota"),
        (&["fortnite"], "Fortnite / Epic"),
        (&["gta"], "Grand Theft Auto"),
        (&["eldenring", "elden ring"], "Elden Ring"),
        (&["cyberpunk"], "Cyberpunk 2077"),
        (&["baldur"], "Baldur's Gate"),
        (&["valorant"], "Valorant"),
        (&["league of legends", "riot"], "Riot/League related"),
        (&["terraria"], "Terraria"),
        (&["among us"], "Among Us"),
        (&["unity"], "Unity-based game/app"),
        (&["unreal", "ue4", "ue5"], "Unreal Engine game/app"),
        (&["easyanticheat", "eac"], "Easy Anti-Cheat component"),
        (&["battleye"], "BattlEye anti-cheat component"),
        (&["steamworks"], "Steamworks component"),
    ];
    for (needles, label) in games {
        if needles.iter().any(|n| hay.contains(n)) {
            return Some(label.to_string());
        }
    }
    if path.contains("steamapps/common/") {
        // Try to extract the game folder name.
        if let Some(pos) = path.find("steamapps/common/") {
            let rest = &path[pos + "steamapps/common/".len()..];
            let game = rest.split('/').next().unwrap_or("").trim();
            if !game.is_empty() {
                return Some(format!("Steam game '{game}'"));
            }
        }
    }
    None
}

fn describe_role(name: &str, ext: &str, path: &str) -> String {
    if path.contains("easyanticheat") || name.contains("easyanticheat") || name.contains("eac_") {
        return "anti-cheat/launcher component (often uses drivers/injection-like behavior legitimately)".to_string();
    }
    if path.contains("battleye") || name.contains("battleye") {
        return "anti-cheat component".to_string();
    }
    match ext {
        "exe" | "dll" => "Windows executable/library (may be a game binary, mod, crack, or malware)".to_string(),
        "so" => "Linux shared library used by a program/game".to_string(),
        "elf" | "" if path.contains("/bin/") => "Linux executable program".to_string(),
        "sh" | "bash" | "zsh" => "shell script (can automate actions; review commands if unexpected)".to_string(),
        "py" => "Python script".to_string(),
        "js" => "JavaScript file".to_string(),
        "jar" => "Java application/archive (common for Minecraft mods/launchers)".to_string(),
        "apk" => "Android application package".to_string(),
        "pdf" | "doc" | "docx" | "xls" | "xlsx" => "document file".to_string(),
        "png" | "jpg" | "jpeg" | "gif" | "webp" => "image file".to_string(),
        "conf" | "cfg" | "ini" | "json" | "yaml" | "yml" | "toml" => "configuration file".to_string(),
        "log" | "txt" => "text/log file".to_string(),
        _ => {
            if name.ends_with(".so") || name.contains(".so.") {
                "shared library".to_string()
            } else {
                format!("{} file", if ext.is_empty() { "unknown-type" } else { ext })
            }
        }
    }
}

fn describe_reason(ctx: &FileContext) -> String {
    let mut reasons: Vec<String> = Vec::new();
    let dl = ctx.details.iter().map(|s| s.to_lowercase()).collect::<Vec<_>>().join(" ");
    if dl.contains("signature") || dl.contains("hash") { reasons.push("matches a known malware signature/hash".to_string()); }
    if dl.contains("entropy") || dl.contains("packed") { reasons.push("looks packed/high-entropy (can hide code)".to_string()); }
    if dl.contains("macro") { reasons.push("contains macro/script behavior".to_string()); }
    if dl.contains("ransom") { reasons.push("shows ransomware-like indicators".to_string()); }
    if dl.contains("miner") || dl.contains("crypto") { reasons.push("shows crypto-miner indicators".to_string()); }
    if dl.contains("trojan") { reasons.push("shows trojan/backdoor indicators".to_string()); }
    if dl.contains("url") || dl.contains("http") || dl.contains("ip") { reasons.push("contains network indicators/URLs".to_string()); }
    if dl.contains("persistence") || dl.contains("cron") || dl.contains("autorun") { reasons.push("has persistence/autorun indicators".to_string()); }
    if reasons.is_empty() {
        reasons.push(match ctx.severity {
            Severity::Critical | Severity::High => "heuristics/signatures rated it high risk".to_string(),
            Severity::Medium => "heuristics found suspicious traits (may be a false positive)".to_string(),
            _ => "low-risk indicator".to_string(),
        });
    }
    // Add top detail snippet.
    if let Some(first) = ctx.details.first() {
        let mut s = first.clone();
        if s.len() > 140 { s.truncate(137); s.push_str("..."); }
        reasons.push(format!("top signal: {s}"));
    }
    reasons.truncate(3);
    reasons.join("; ")
}

fn guidance(ctx: &FileContext, path: &str) -> &'static str {
    let known_game = path.contains("steamapps/common/") || path.contains("/.minecraft/") || path.contains("easyanticheat") || path.contains("battleye");
    if known_game && ctx.severity == Severity::Medium {
        return "Guidance: likely a game/anti-cheat false positive if unmodified; verify game files before quarantining.";
    }
    if path.contains("/usr/bin/") || path.contains("/usr/lib/") {
        return "Guidance: system file — do not delete blindly; verify package ownership before action.";
    }
    match ctx.severity {
        Severity::Critical | Severity::High => "Guidance: do not run it; quarantine or remove after confirming it's not needed.",
        Severity::Medium => "Guidance: treat as suspicious; scan/quarantine if you don't recognize its source.",
        _ => "Guidance: no action needed unless you recognize other risky behavior.",
    }
}
