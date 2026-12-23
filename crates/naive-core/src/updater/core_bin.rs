//! Desktop `klzgrad/naiveproxy` core binary updater, archive extraction, and atomic rollback install.

use super::http::{fetch_bytes, fetch_bytes_with_timeout, ARCHIVE_FETCH_TIMEOUT};
use crate::config::AppConfig;
use crate::log_buf::{LogCategory, LogStore};
use std::fs;
use std::path::{Path, PathBuf};

/// Download & install the latest official `klzgrad/naiveproxy` binary for Desktop (macOS/Win/Linux).
pub async fn update_desktop_naive_binary(
    cfg: &AppConfig,
    data_dir: &Path,
    local_socks_available: bool,
    logs: &LogStore,
) -> Result<PathBuf, String> {
    let suffix = desktop_naive_asset_suffix()
        .ok_or_else(|| "unsupported desktop platform for auto-download".to_string())?;
    logs.push(
        LogCategory::Updater,
        format!("正在查询 klzgrad/naiveproxy 最新 Release ({suffix})..."),
    );
    let rel_bytes = fetch_bytes(
        "https://api.github.com/repos/klzgrad/naiveproxy/releases/latest",
        cfg,
        local_socks_available,
    )
    .await?;
    let rel: serde_json::Value =
        serde_json::from_slice(&rel_bytes).map_err(|e| format!("parse release JSON: {e}"))?;
    let tag = rel
        .get("tag_name")
        .and_then(|t| t.as_str())
        .unwrap_or("latest");
    let asset_url = rel
        .get("assets")
        .and_then(|a| a.as_array())
        .and_then(|arr| {
            arr.iter().find_map(|item| {
                let name = item.get("name")?.as_str()?;
                if name.ends_with(suffix) {
                    item.get("browser_download_url")?
                        .as_str()
                        .map(|s| s.to_string())
                } else {
                    None
                }
            })
        })
        .ok_or_else(|| format!("no matching naiveproxy asset ending with {suffix}"))?;

    logs.push(LogCategory::Updater, format!("正在下载 naiveproxy {tag}..."));
    let archive_bytes = fetch_bytes_with_timeout(
        &asset_url,
        cfg,
        local_socks_available,
        ARCHIVE_FETCH_TIMEOUT,
    )
    .await?;
    if archive_bytes.len() < 65_536 {
        return Err(format!(
            "downloaded archive suspiciously small ({} bytes)",
            archive_bytes.len()
        ));
    }
    let head = String::from_utf8_lossy(&archive_bytes[..archive_bytes.len().min(256)])
        .to_ascii_lowercase();
    if head.contains("<!doctype") || head.contains("<html") {
        return Err("downloaded archive is an HTML error page".to_string());
    }

    let tmp_dir = data_dir.join(format!("tmp_naive_upd_{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).map_err(|e| e.to_string())?;
    let _tmp_guard = TempDirGuard::new(tmp_dir.clone());

    let format = if suffix.ends_with(".zip") {
        ArchiveFormat::Zip
    } else {
        ArchiveFormat::TarXz
    };
    let archive_path = tmp_dir.join(if format == ArchiveFormat::Zip {
        "naive.zip"
    } else {
        "naive.tar.xz"
    });
    fs::write(&archive_path, &archive_bytes).map_err(|e| e.to_string())?;

    let extract_dir = tmp_dir.join("extracted");
    fs::create_dir_all(&extract_dir).map_err(|e| e.to_string())?;

    extract_archive(&archive_path, &extract_dir, format)?;

    let target_name = if cfg!(windows) { "naive.exe" } else { "naive" };
    let found = find_file_recursive(&extract_dir, target_name)
        .ok_or_else(|| format!("'{target_name}' not found inside archive"))?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&found, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod naive binary: {e}"))?;
    }

    let ver = crate::naive_proc::query_naive_version(&found);
    if ver == "not installed" || ver == "unknown" || ver.is_empty() {
        return Err("downloaded naive binary failed --version verification".to_string());
    }

    let bin_dir = data_dir.join("bin");
    fs::create_dir_all(&bin_dir).map_err(|e| e.to_string())?;
    let dest = bin_dir.join(target_name);
    install_binary_with_rollback(&found, &dest)?;

    logs.push(
        LogCategory::Updater,
        format!("naive 内核更新成功：{ver} → {}", dest.display()),
    );
    Ok(dest)
}

pub(super) struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl TempDirGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(super) fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ArchiveFormat {
    Zip,
    TarXz,
    TarGz,
}

pub(super) fn extract_archive(
    archive_path: &Path,
    extract_dir: &Path,
    format: ArchiveFormat,
) -> Result<(), String> {
    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let tar_ok = std::process::Command::new("tar")
            .creation_flags(CREATE_NO_WINDOW)
            .arg("-xf")
            .arg(archive_path)
            .arg("-C")
            .arg(extract_dir)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if tar_ok {
            return Ok(());
        }
        if format == ArchiveFormat::Zip {
            const EXPAND_SCRIPT: &str =
                "Expand-Archive -LiteralPath $env:UPD_ARCHIVE -DestinationPath $env:UPD_DEST -Force";
            let status = std::process::Command::new("powershell.exe")
                .creation_flags(CREATE_NO_WINDOW)
                .args(["-NoProfile", "-NonInteractive", "-Command", EXPAND_SCRIPT])
                .env("UPD_ARCHIVE", archive_path)
                .env("UPD_DEST", extract_dir)
                .status()
                .map_err(|e| format!("PowerShell Expand-Archive failed: {e}"))?;
            if status.success() {
                return Ok(());
            }
        }
        Err("failed to extract archive on Windows".to_string())
    }
    #[cfg(not(target_os = "windows"))]
    {
        let status = match format {
            ArchiveFormat::Zip => std::process::Command::new("unzip")
                .arg("-o")
                .arg(archive_path)
                .arg("-d")
                .arg(extract_dir)
                .status()
                .map_err(|e| format!("unzip failed: {e}"))?,
            ArchiveFormat::TarXz => std::process::Command::new("tar")
                .arg("-xJf")
                .arg(archive_path)
                .arg("-C")
                .arg(extract_dir)
                .status()
                .map_err(|e| format!("tar -xJf failed: {e}"))?,
            ArchiveFormat::TarGz => std::process::Command::new("tar")
                .arg("-xzf")
                .arg(archive_path)
                .arg("-C")
                .arg(extract_dir)
                .status()
                .map_err(|e| format!("tar -xzf failed: {e}"))?,
        };
        if !status.success() {
            return Err("failed to extract archive".to_string());
        }
        Ok(())
    }
}

/// Safely replace `dest` with `source` (staging on the same filesystem, backing up to `.bak`,
/// and rolling back automatically if replacement fails).
pub fn install_binary_with_rollback(source: &Path, dest: &Path) -> Result<(), String> {
    let parent = dest.parent().ok_or("invalid destination path")?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let name = dest
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("invalid destination filename")?;
    let staged = parent.join(format!("{name}.new.{}", std::process::id()));
    let bak = parent.join(format!("{name}.bak"));

    fs::copy(source, &staged).map_err(|e| format!("stage new binary failed: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&staged, fs::Permissions::from_mode(0o755));
    }

    let had_existing = dest.is_file();
    if had_existing {
        let _ = fs::remove_file(&bak);
        // On Windows, renaming a running .exe out of the way succeeds even while copy/overwrite fails
        if let Err(e) = fs::rename(dest, &bak) {
            let _ = fs::remove_file(&staged);
            return Err(format!("backup existing binary failed: {e}"));
        }
    }

    if let Err(e) = fs::rename(&staged, dest) {
        let _ = fs::remove_file(&staged);
        if had_existing {
            let _ = fs::rename(&bak, dest);
        }
        return Err(format!("install new binary failed (rolled back): {e}"));
    }
    Ok(())
}

pub(super) fn find_file_recursive(dir: &Path, filename: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && p.file_name().and_then(|n| n.to_str()) == Some(filename) {
            return Some(p);
        }
        if p.is_dir() {
            if let Some(found) = find_file_recursive(&p, filename) {
                return Some(found);
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub(super) fn find_dir_recursive(dir: &Path, dirname: &str) -> Option<PathBuf> {
    let entries = fs::read_dir(dir).ok()?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if p.file_name().and_then(|n| n.to_str()) == Some(dirname) {
                return Some(p);
            }
            if let Some(found) = find_dir_recursive(&p, dirname) {
                return Some(found);
            }
        }
    }
    None
}

fn desktop_naive_asset_suffix() -> Option<&'static str> {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => Some("mac-arm64-arm64.tar.xz"),
        ("macos", "x86_64") => Some("mac-x64-x64.tar.xz"),
        ("windows", "x86_64") => Some("win-x64.zip"),
        ("windows", "aarch64") => Some("win-arm64.zip"),
        ("linux", "x86_64") => Some("linux-x64.tar.xz"),
        ("linux", "aarch64") => Some("linux-arm64.tar.xz"),
        _ => None,
    }
}
