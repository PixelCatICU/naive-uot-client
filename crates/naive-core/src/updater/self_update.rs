//! SHA-256 verified desktop in-app self-update with atomic OS swap scripts & auto-relaunch.

#[cfg(not(target_os = "android"))]
use super::core_bin::{extract_archive, ArchiveFormat, TempDirGuard};
#[cfg(all(not(target_os = "android"), target_os = "macos"))]
use super::core_bin::find_dir_recursive;
#[cfg(all(not(target_os = "android"), not(target_os = "macos")))]
use super::core_bin::find_file_recursive;
#[cfg(not(target_os = "android"))]
use super::http::{fetch_bytes, fetch_bytes_with_timeout, ARCHIVE_FETCH_TIMEOUT};
#[cfg(not(target_os = "android"))]
use super::sha256::verify_sha256sums;
#[cfg(not(target_os = "android"))]
use super::{
    current_platform_tag, is_newer_semver, select_app_release_asset,
    select_desktop_self_update_asset, select_sha256sums_asset,
};
#[cfg(not(target_os = "android"))]
use crate::config::AppConfig;
#[cfg(not(target_os = "android"))]
use crate::log_buf::{LogCategory, LogStore};
use std::ffi::OsStr;
#[cfg(not(target_os = "android"))]
use std::fs;
use std::path::{Path, PathBuf};

/// Detect the enclosing macOS `.app` bundle directory from an executable path like
/// `/Applications/Naive UoT.app/Contents/MacOS/naive-uot-client`.
pub fn detect_macos_app_bundle(exe: &Path) -> Option<PathBuf> {
    let macos_dir = exe.parent()?;
    if macos_dir.file_name() != Some(OsStr::new("MacOS")) {
        return None;
    }
    let contents_dir = macos_dir.parent()?;
    if contents_dir.file_name() != Some(OsStr::new("Contents")) {
        return None;
    }
    let bundle_dir = contents_dir.parent()?;
    if bundle_dir.extension() != Some(OsStr::new("app")) {
        return None;
    }
    Some(bundle_dir.to_path_buf())
}

#[cfg(not(target_os = "android"))]
#[derive(Debug, Clone)]
pub enum DesktopUpdateOutcome {
    AlreadyLatest { current: String, latest: String },
    FallbackBrowser { url: String, reason: String },
    Ready(StagedAppUpdate),
}

#[cfg(not(target_os = "android"))]
#[derive(Debug, Clone)]
pub struct StagedAppUpdate {
    pub version: String,
    pub staged_dir: PathBuf,
    pub source_path: PathBuf,
    pub target_path: PathBuf,
    pub sibling_naive_src: Option<PathBuf>,
    pub sibling_naive_dst: Option<PathBuf>,
    pub sibling_wintun_src: Option<PathBuf>,
    pub sibling_wintun_dst: Option<PathBuf>,
}

#[cfg(not(target_os = "android"))]
fn is_dir_writable(dir: &Path) -> bool {
    let probe = dir.join(format!(".naive_upd_probe_{}", std::process::id()));
    match fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = fs::remove_file(&probe);
            true
        }
        Err(_) => false,
    }
}

/// Download, cryptographically verify (`SHA256SUMS`), extract, and stage the latest desktop
/// release for safe atomic in-app self-update.
#[cfg(not(target_os = "android"))]
pub async fn download_and_stage_desktop_app_update(
    cfg: &AppConfig,
    data_dir: &Path,
    local_socks_available: bool,
    logs: &LogStore,
) -> Result<DesktopUpdateOutcome, String> {
    let repo = cfg.update.github_repo.trim();
    if repo.is_empty() {
        return Err("未配置 GitHub Release 仓库".to_string());
    }
    let platform_tag = current_platform_tag();
    let app_api = format!("https://api.github.com/repos/{repo}/releases/latest");
    logs.push(
        LogCategory::Updater,
        format!("正在检查客户端最新版本 ({repo}, {platform_tag})..."),
    );

    let rel_bytes = fetch_bytes(&app_api, cfg, local_socks_available)
        .await
        .map_err(|e| format!("查询最新 Release 失败: {e}"))?;
    let rel: serde_json::Value =
        serde_json::from_slice(&rel_bytes).map_err(|e| format!("解析 Release JSON 失败: {e}"))?;
    let tag = rel
        .get("tag_name")
        .and_then(|t| t.as_str())
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "Release JSON 缺少 tag_name".to_string())?;

    let current_ver = format!("v{}", env!("CARGO_PKG_VERSION"));
    if !is_newer_semver(&current_ver, tag) {
        logs.push(
            LogCategory::Updater,
            format!("客户端已是最新版本（当前 {current_ver}，最新 {tag}）"),
        );
        return Ok(DesktopUpdateOutcome::AlreadyLatest {
            current: current_ver,
            latest: tag.to_string(),
        });
    }

    let assets = rel
        .get("assets")
        .and_then(|a| a.as_array())
        .ok_or_else(|| "Release JSON 缺少 assets 列表".to_string())?;

    let fallback_url = select_app_release_asset(assets, platform_tag)
        .or_else(|| {
            rel.get("html_url")
                .and_then(|u| u.as_str())
                .filter(|u| !u.is_empty())
                .map(str::to_string)
        })
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases/latest"));

    let current_exe =
        std::env::current_exe().map_err(|e| format!("无法获取当前可执行文件路径: {e}"))?;

    #[cfg(target_os = "macos")]
    let target_path = match detect_macos_app_bundle(&current_exe) {
        Some(bundle) => bundle,
        None => {
            logs.push(
                LogCategory::Updater,
                "检测到非 .app 应用包运行环境，已回退为浏览器下载",
            );
            return Ok(DesktopUpdateOutcome::FallbackBrowser {
                url: fallback_url,
                reason: "当前以开发二进制运行（非 .app 应用包），已改为浏览器下载安装包"
                    .to_string(),
            });
        }
    };

    #[cfg(not(target_os = "macos"))]
    let target_path = current_exe;

    let parent_dir = target_path
        .parent()
        .ok_or_else(|| "无法确定安装目录".to_string())?;
    if !is_dir_writable(parent_dir) {
        logs.push(
            LogCategory::Updater,
            format!(
                "当前安装目录无写入权限（{}），已回退为浏览器打开下载页",
                parent_dir.display()
            ),
        );
        return Ok(DesktopUpdateOutcome::FallbackBrowser {
            url: fallback_url,
            reason: "当前安装目录无写入权限，已改为浏览器打开下载页".to_string(),
        });
    }

    let Some((asset_name, asset_url)) = select_desktop_self_update_asset(assets, platform_tag)
    else {
        return Ok(DesktopUpdateOutcome::FallbackBrowser {
            url: fallback_url,
            reason: format!("未找到适用于 {platform_tag} 的自动更新包，已改为浏览器打开下载页"),
        });
    };

    let sums_url = select_sha256sums_asset(assets)
        .ok_or_else(|| "Release 缺少 SHA256SUMS 校验文件，已中止自动更新".to_string())?;

    logs.push(
        LogCategory::Updater,
        format!("正在下载 SHA256SUMS 校验清单 ({tag})..."),
    );
    let sums_bytes = fetch_bytes(&sums_url, cfg, local_socks_available)
        .await
        .map_err(|e| format!("下载 SHA256SUMS 失败: {e}"))?;
    let sums_text = std::str::from_utf8(&sums_bytes)
        .map_err(|_| "SHA256SUMS 不是有效的 UTF-8 文本".to_string())?;

    logs.push(
        LogCategory::Updater,
        format!("正在下载客户端 {tag} ({asset_name})..."),
    );
    let archive_bytes = fetch_bytes_with_timeout(
        &asset_url,
        cfg,
        local_socks_available,
        ARCHIVE_FETCH_TIMEOUT,
    )
    .await
    .map_err(|e| format!("下载客户端更新包失败: {e}"))?;

    if archive_bytes.is_empty() {
        return Err("下载的客户端更新包为空".to_string());
    }
    let head = String::from_utf8_lossy(&archive_bytes[..archive_bytes.len().min(256)])
        .to_ascii_lowercase();
    if head.contains("<!doctype") || head.contains("<html") {
        return Err("下载的客户端更新包为 HTML 错误页，已中止".to_string());
    }

    verify_sha256sums(sums_text, &asset_name, &archive_bytes)?;
    logs.push(
        LogCategory::Updater,
        format!(
            "SHA256 校验通过 ({asset_name}，{} bytes)",
            archive_bytes.len()
        ),
    );

    let staged_dir = data_dir.join(format!("tmp_app_upd_{}", std::process::id()));
    let _ = fs::remove_dir_all(&staged_dir);
    fs::create_dir_all(&staged_dir).map_err(|e| format!("创建临时解压目录失败: {e}"))?;
    let mut tmp_guard = TempDirGuard::new(staged_dir.clone());

    let format = if asset_name.ends_with(".zip") {
        ArchiveFormat::Zip
    } else if asset_name.ends_with(".tar.gz") || asset_name.ends_with(".tgz") {
        ArchiveFormat::TarGz
    } else if asset_name.ends_with(".tar.xz") {
        ArchiveFormat::TarXz
    } else {
        return Err(format!("不支持的更新包格式: {asset_name}"));
    };

    let archive_filename = match format {
        ArchiveFormat::Zip => "app_update.zip",
        ArchiveFormat::TarGz => "app_update.tar.gz",
        ArchiveFormat::TarXz => "app_update.tar.xz",
    };
    let archive_path = staged_dir.join(archive_filename);
    fs::write(&archive_path, &archive_bytes).map_err(|e| format!("写入更新包失败: {e}"))?;

    let extract_dir = staged_dir.join("extracted");
    fs::create_dir_all(&extract_dir).map_err(|e| format!("创建解压目录失败: {e}"))?;
    extract_archive(&archive_path, &extract_dir, format)?;

    #[cfg(target_os = "macos")]
    let (source_path, sibling_naive_src, sibling_naive_dst, sibling_wintun_src, sibling_wintun_dst) = {
        use std::os::unix::fs::PermissionsExt;
        let app_dir = extract_dir.join("Naive UoT.app");
        let app_dir = if app_dir.is_dir() {
            app_dir
        } else {
            find_dir_recursive(&extract_dir, "Naive UoT.app")
                .or_else(|| find_dir_recursive(&extract_dir, "NaiveProxy UoT.app"))
                .or_else(|| find_dir_recursive(&extract_dir, "NaiveProxy-UoT.app"))
                .ok_or_else(|| "更新包内未找到 Naive UoT.app".to_string())?
        };
        let main_bin = app_dir.join("Contents/MacOS/naive-uot-client");
        let main_meta = fs::metadata(&main_bin)
            .map_err(|_| "更新包内缺少 Contents/MacOS/naive-uot-client".to_string())?;
        if !main_meta.is_file() || main_meta.len() == 0 {
            return Err("更新包内的 naive-uot-client 可执行文件无效或为空".to_string());
        }
        fs::set_permissions(&main_bin, fs::Permissions::from_mode(0o755))
            .map_err(|e| format!("chmod naive-uot-client 失败: {e}"))?;

        let bundled_naive = app_dir.join("Contents/MacOS/naive");
        if bundled_naive.is_file() {
            let naive_meta =
                fs::metadata(&bundled_naive).map_err(|e| format!("检查内置 naive 失败: {e}"))?;
            if naive_meta.len() == 0 {
                return Err("更新包内内置 naive 可执行文件为空".to_string());
            }
            fs::set_permissions(&bundled_naive, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod bundled naive 失败: {e}"))?;
        }

        let _ = std::process::Command::new("xattr")
            .args(["-dr", "com.apple.quarantine"])
            .arg(&app_dir)
            .status();

        (app_dir, None, None, None, None)
    };

    #[cfg(not(target_os = "macos"))]
    let (source_path, sibling_naive_src, sibling_naive_dst, sibling_wintun_src, sibling_wintun_dst) = {
        let app_bin_name = if cfg!(windows) {
            "naive-uot-client.exe"
        } else {
            "naive-uot-client"
        };
        let naive_bin_name = if cfg!(windows) { "naive.exe" } else { "naive" };

        let app_bin = find_file_recursive(&extract_dir, app_bin_name)
            .ok_or_else(|| format!("更新包内未找到 {app_bin_name}"))?;
        let app_meta =
            fs::metadata(&app_bin).map_err(|e| format!("检查 {app_bin_name} 失败: {e}"))?;
        if !app_meta.is_file() || app_meta.len() == 0 {
            return Err(format!("更新包内的 {app_bin_name} 无效或为空"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&app_bin, fs::Permissions::from_mode(0o755))
                .map_err(|e| format!("chmod {app_bin_name} 失败: {e}"))?;
        }

        let sibling_src = find_file_recursive(&extract_dir, naive_bin_name);
        let sibling_dst = if let Some(ref ns) = sibling_src {
            let nmeta =
                fs::metadata(ns).map_err(|e| format!("检查 {naive_bin_name} 失败: {e}"))?;
            if !nmeta.is_file() || nmeta.len() == 0 {
                return Err(format!("更新包内的 {naive_bin_name} 无效或为空"));
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(ns, fs::Permissions::from_mode(0o755))
                    .map_err(|e| format!("chmod {naive_bin_name} 失败: {e}"))?;
            }
            Some(parent_dir.join(naive_bin_name))
        } else {
            None
        };

        let (wintun_src, wintun_dst) = if cfg!(windows) {
            if let Some(ws) = find_file_recursive(&extract_dir, "wintun.dll") {
                let wmeta =
                    fs::metadata(&ws).map_err(|e| format!("检查 wintun.dll 失败: {e}"))?;
                if !wmeta.is_file() || wmeta.len() == 0 {
                    return Err("更新包内的 wintun.dll 无效或为空".to_string());
                }
                (Some(ws), Some(parent_dir.join("wintun.dll")))
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };

        (app_bin, sibling_src, sibling_dst, wintun_src, wintun_dst)
    };

    logs.push(
        LogCategory::Updater,
        format!("客户端 {tag} 已就绪，准备替换 {}", target_path.display()),
    );

    // Keep staged_dir alive for the detached swap helper, which moves from it and deletes it.
    tmp_guard.disarm();
    Ok(DesktopUpdateOutcome::Ready(StagedAppUpdate {
        version: tag.to_string(),
        staged_dir,
        source_path,
        target_path,
        sibling_naive_src,
        sibling_naive_dst,
        sibling_wintun_src,
        sibling_wintun_dst,
    }))
}

/// Static POSIX shell script for macOS `.app` bundle atomic swap & relaunch.
/// All dynamic values are passed strictly as positional arguments (`$1`..`$5`), never interpolated.
#[cfg(any(target_os = "macos", all(unix, test)))]
const MACOS_SWAP_SCRIPT: &str = r#"trap '' HUP
pid="$1"
src="$2"
dst="$3"
tmp="$4"
relaunch="$5"
if [ -n "$pid" ] && [ "$pid" -gt 0 ] 2>/dev/null; then
  i=0
  while [ "$i" -lt 100 ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
    i=$((i + 1))
  done
fi
bak="${dst}.bak.$$"
rm -rf "$bak" 2>/dev/null || true
if [ -e "$dst" ]; then
  if ! mv "$dst" "$bak"; then
    rm -rf "$tmp"
    exit 1
  fi
fi
if mv "$src" "$dst"; then
  rm -rf "$bak" "$tmp"
else
  if [ -e "$bak" ]; then
    mv "$bak" "$dst" 2>/dev/null || true
  fi
  rm -rf "$tmp"
  exit 1
fi
xattr -dr com.apple.quarantine "$dst" 2>/dev/null || true
if [ "$relaunch" = "1" ]; then
  open -n "$dst" >/dev/null 2>&1 || true
fi
"#;

/// Static POSIX shell script for Linux binary (+ optional sibling `naive`) atomic swap & relaunch.
/// All dynamic values are passed strictly as positional arguments (`$1`..`$7`), never interpolated.
#[cfg(any(target_os = "linux", all(unix, test)))]
const LINUX_SWAP_SCRIPT: &str = r#"trap '' HUP
pid="$1"
src="$2"
dst="$3"
tmp="$4"
naive_src="$5"
naive_dst="$6"
relaunch="$7"
if [ -n "$pid" ] && [ "$pid" -gt 0 ] 2>/dev/null; then
  i=0
  while [ "$i" -lt 100 ]; do
    if ! kill -0 "$pid" 2>/dev/null; then
      break
    fi
    sleep 0.1
    i=$((i + 1))
  done
fi
bak="${dst}.bak.$$"
rm -f "$bak" 2>/dev/null || true
if [ -e "$dst" ]; then
  if ! mv "$dst" "$bak"; then
    rm -rf "$tmp"
    exit 1
  fi
fi
if mv "$src" "$dst"; then
  chmod 755 "$dst" 2>/dev/null || true
  rm -f "$bak"
else
  if [ -e "$bak" ]; then
    mv "$bak" "$dst" 2>/dev/null || true
  fi
  rm -rf "$tmp"
  exit 1
fi
if [ -n "$naive_src" ] && [ -n "$naive_dst" ] && [ -f "$naive_src" ]; then
  nbak="${naive_dst}.bak.$$"
  rm -f "$nbak" 2>/dev/null || true
  if [ -e "$naive_dst" ]; then
    mv "$naive_dst" "$nbak" 2>/dev/null || true
  fi
  if mv "$naive_src" "$naive_dst"; then
    chmod 755 "$naive_dst" 2>/dev/null || true
    rm -f "$nbak"
  else
    if [ -e "$nbak" ]; then
      mv "$nbak" "$naive_dst" 2>/dev/null || true
    fi
  fi
fi
rm -rf "$tmp"
if [ "$relaunch" = "1" ]; then
  "$dst" >/dev/null 2>&1 &
fi
"#;

/// Static PowerShell script for Windows `.exe` (+ optional sibling `naive.exe` & `wintun.dll`)
/// swap & relaunch. All dynamic values are passed strictly via `$env:UPD_*` environment variables,
/// never interpolated.
#[cfg(any(target_os = "windows", test))]
const WINDOWS_SWAP_SCRIPT: &str = r#"$ErrorActionPreference = 'Stop'
$pidVal = 0
if ($env:UPD_PID) { [int]::TryParse($env:UPD_PID, [ref]$pidVal) | Out-Null }
if ($pidVal -gt 0) {
  for ($i = 0; $i -lt 100; $i++) {
    if (-not (Get-Process -Id $pidVal -ErrorAction SilentlyContinue)) { break }
    Start-Sleep -Milliseconds 100
  }
  Start-Sleep -Milliseconds 150
}
$src = $env:UPD_SRC
$dst = $env:UPD_DST
$tmp = $env:UPD_TMP
$bak = "$dst.bak.$PID"
$hadDst = Test-Path -LiteralPath $dst
try {
  if (Test-Path -LiteralPath $bak) { Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue }
  if ($hadDst) {
    Move-Item -LiteralPath $dst -Destination $bak -Force
  }
  Move-Item -LiteralPath $src -Destination $dst -Force
  if ($hadDst -and (Test-Path -LiteralPath $bak)) {
    Remove-Item -LiteralPath $bak -Force -ErrorAction SilentlyContinue
  }
} catch {
  if ($hadDst -and (Test-Path -LiteralPath $bak) -and (-not (Test-Path -LiteralPath $dst))) {
    Move-Item -LiteralPath $bak -Destination $dst -Force -ErrorAction SilentlyContinue
  }
  if ($tmp -and (Test-Path -LiteralPath $tmp)) {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
  }
  exit 1
}
$nsrc = $env:UPD_NAIVE_SRC
$ndst = $env:UPD_NAIVE_DST
if ($nsrc -and $ndst -and (Test-Path -LiteralPath $nsrc)) {
  $nbak = "$ndst.bak.$PID"
  $hadNaive = Test-Path -LiteralPath $ndst
  try {
    if (Test-Path -LiteralPath $nbak) { Remove-Item -LiteralPath $nbak -Force -ErrorAction SilentlyContinue }
    if ($hadNaive) {
      Move-Item -LiteralPath $ndst -Destination $nbak -Force
    }
    Move-Item -LiteralPath $nsrc -Destination $ndst -Force
    if ($hadNaive -and (Test-Path -LiteralPath $nbak)) {
      Remove-Item -LiteralPath $nbak -Force -ErrorAction SilentlyContinue
    }
  } catch {
    if ($hadNaive -and (Test-Path -LiteralPath $nbak) -and (-not (Test-Path -LiteralPath $ndst))) {
      Move-Item -LiteralPath $nbak -Destination $ndst -Force -ErrorAction SilentlyContinue
    }
  }
}
$wsrc = $env:UPD_WINTUN_SRC
$wdst = $env:UPD_WINTUN_DST
if ($wsrc -and $wdst -and (Test-Path -LiteralPath $wsrc)) {
  $wbak = "$wdst.bak.$PID"
  $hadWintun = Test-Path -LiteralPath $wdst
  try {
    if (Test-Path -LiteralPath $wbak) { Remove-Item -LiteralPath $wbak -Force -ErrorAction SilentlyContinue }
    if ($hadWintun) {
      Move-Item -LiteralPath $wdst -Destination $wbak -Force
    }
    Move-Item -LiteralPath $wsrc -Destination $wdst -Force
    if ($hadWintun -and (Test-Path -LiteralPath $wbak)) {
      Remove-Item -LiteralPath $wbak -Force -ErrorAction SilentlyContinue
    }
  } catch {
    if ($hadWintun -and (Test-Path -LiteralPath $wbak) -and (-not (Test-Path -LiteralPath $wdst))) {
      Move-Item -LiteralPath $wbak -Destination $wdst -Force -ErrorAction SilentlyContinue
    }
  }
}
if ($tmp -and (Test-Path -LiteralPath $tmp)) {
  Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
Start-Process -FilePath $dst
"#;

/// Spawn a detached OS helper that waits for the current process to exit, atomically swaps the
/// staged update into place with `.bak` rollback on failure, cleans up `staged_dir`, and relaunches.
#[cfg(not(target_os = "android"))]
pub fn spawn_self_update_and_relaunch(staged: &StagedAppUpdate) -> Result<(), String> {
    use std::process::{Command, Stdio};

    if !staged.source_path.exists() {
        return Err(format!(
            "staged update artifact missing: {}",
            staged.source_path.display()
        ));
    }

    let pid = std::process::id().to_string();

    #[cfg(target_os = "macos")]
    {
        Command::new("/bin/sh")
            .args(["-c", MACOS_SWAP_SCRIPT, "--"])
            .arg(&pid)
            .arg(&staged.source_path)
            .arg(&staged.target_path)
            .arg(&staged.staged_dir)
            .arg("1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 macOS 自动更新脚本失败: {e}"))?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    {
        let naive_src = staged
            .sibling_naive_src
            .as_deref()
            .unwrap_or(Path::new(""));
        let naive_dst = staged
            .sibling_naive_dst
            .as_deref()
            .unwrap_or(Path::new(""));
        Command::new("/bin/sh")
            .args(["-c", LINUX_SWAP_SCRIPT, "--"])
            .arg(&pid)
            .arg(&staged.source_path)
            .arg(&staged.target_path)
            .arg(&staged.staged_dir)
            .arg(naive_src)
            .arg(naive_dst)
            .arg("1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 Linux 自动更新脚本失败: {e}"))?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        let naive_src = staged
            .sibling_naive_src
            .as_deref()
            .unwrap_or(Path::new(""));
        let naive_dst = staged
            .sibling_naive_dst
            .as_deref()
            .unwrap_or(Path::new(""));
        let wintun_src = staged
            .sibling_wintun_src
            .as_deref()
            .unwrap_or(Path::new(""));
        let wintun_dst = staged
            .sibling_wintun_dst
            .as_deref()
            .unwrap_or(Path::new(""));
        Command::new("powershell.exe")
            .creation_flags(CREATE_NO_WINDOW)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-WindowStyle",
                "Hidden",
                "-Command",
                WINDOWS_SWAP_SCRIPT,
            ])
            .env("UPD_PID", &pid)
            .env("UPD_SRC", &staged.source_path)
            .env("UPD_DST", &staged.target_path)
            .env("UPD_TMP", &staged.staged_dir)
            .env("UPD_NAIVE_SRC", naive_src)
            .env("UPD_NAIVE_DST", naive_dst)
            .env("UPD_WINTUN_SRC", wintun_src)
            .env("UPD_WINTUN_DST", wintun_dst)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| format!("启动 Windows 自动更新脚本失败: {e}"))?;
        Ok(())
    }

    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        let _ = pid;
        Err("当前桌面系统不支持应用内自动替换更新".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_os = "android"))]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(not(target_os = "android"))]
    static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

    #[cfg(not(target_os = "android"))]
    fn make_temp_dir(prefix: &str) -> PathBuf {
        let seq = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{}", std::process::id(), seq));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn detect_macos_app_bundle_paths() {
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Applications/Naive UoT.app/Contents/MacOS/naive-uot-client"
            )),
            Some(PathBuf::from("/Applications/Naive UoT.app"))
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Applications/NaiveProxy-UoT.app/Contents/MacOS/naive-uot-client"
            )),
            Some(PathBuf::from("/Applications/NaiveProxy-UoT.app"))
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Users/me/My Apps/Naive 'UoT'.app/Contents/MacOS/naive-uot-client"
            )),
            Some(PathBuf::from("/Users/me/My Apps/Naive 'UoT'.app"))
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Users/leo/Project/naive-uot-client/target/debug/naive-uot-client"
            )),
            None
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new("/tmp/fake.app/bin/naive-uot-client")),
            None
        );
        assert_eq!(
            detect_macos_app_bundle(Path::new(
                "/Applications/.app/Contents/MacOS/naive-uot-client"
            )),
            None
        );
    }

    #[cfg(not(target_os = "android"))]
    #[test]
    fn dir_writability_probe_works_and_cleans_up() {
        let dir = make_temp_dir("naive_upd_writable");
        assert!(is_dir_writable(&dir));
        // Ensure probe file was removed
        let remaining: Vec<_> = fs::read_dir(&dir).unwrap().flatten().collect();
        assert!(remaining.is_empty(), "probe file was not cleaned up");

        assert!(!is_dir_writable(&dir.join("does_not_exist")));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = dir.join("readonly");
            fs::create_dir_all(&ro_dir).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let is_root = unsafe { libc::geteuid() == 0 };
            if !is_root {
                assert!(!is_dir_writable(&ro_dir));
            }
            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn tar_gz_extract_and_sha256_verify_dry_run() {
        use super::super::sha256::sha256_hex;

        let dir = make_temp_dir("naive_upd_targz");
        let stage = dir.join("pack");
        let app_macos = stage.join("Naive UoT.app/Contents/MacOS");
        fs::create_dir_all(&app_macos).unwrap();
        fs::write(app_macos.join("naive-uot-client"), b"fake-app-binary-v1.0.9").unwrap();
        fs::write(app_macos.join("naive"), b"fake-naive-binary").unwrap();

        let archive_name = "naive-uot-client-v1.0.9-macos-arm64.tar.gz";
        let archive_path = dir.join(archive_name);
        let status = std::process::Command::new("tar")
            .arg("-czf")
            .arg(&archive_path)
            .arg("-C")
            .arg(&stage)
            .arg("Naive UoT.app")
            .status()
            .unwrap();
        assert!(status.success());

        let bytes = fs::read(&archive_path).unwrap();
        let sums = format!("{}  {archive_name}\n", sha256_hex(&bytes));
        verify_sha256sums(&sums, archive_name, &bytes).unwrap();

        let extract_dir = dir.join("extracted");
        fs::create_dir_all(&extract_dir).unwrap();
        extract_archive(&archive_path, &extract_dir, ArchiveFormat::TarGz).unwrap();

        assert_eq!(
            fs::read(extract_dir.join("Naive UoT.app/Contents/MacOS/naive-uot-client")).unwrap(),
            b"fake-app-binary-v1.0.9"
        );
        assert_eq!(
            fs::read(extract_dir.join("Naive UoT.app/Contents/MacOS/naive")).unwrap(),
            b"fake-naive-binary"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(all(unix, not(target_os = "android")))]
    #[test]
    fn macos_and_linux_swap_scripts_dry_run_and_rollback() {
        let dir = make_temp_dir("naive_upd_swap");

        // 1. macOS swap script dry-run (with spaces & single quotes in path to prove zero injection)
        let install_root = dir.join("My 'Apps' Dir");
        let dst_app = install_root.join("Naive UoT.app");
        let tmp_dir = dir.join("tmp_app_upd_test");
        let src_app = tmp_dir.join("extracted/Naive UoT.app");
        fs::create_dir_all(dst_app.join("Contents/MacOS")).unwrap();
        fs::create_dir_all(src_app.join("Contents/MacOS")).unwrap();
        fs::write(dst_app.join("Contents/MacOS/naive-uot-client"), b"old-v1.0.8").unwrap();
        fs::write(src_app.join("Contents/MacOS/naive-uot-client"), b"new-v1.0.9").unwrap();

        let status = std::process::Command::new("/bin/sh")
            .args(["-c", MACOS_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(&src_app)
            .arg(&dst_app)
            .arg(&tmp_dir)
            .arg("0") // relaunch=0 (dry-run: never invoke `open`)
            .status()
            .unwrap();
        assert!(status.success(), "macOS swap dry-run failed");
        assert_eq!(
            fs::read(dst_app.join("Contents/MacOS/naive-uot-client")).unwrap(),
            b"new-v1.0.9"
        );
        assert!(!tmp_dir.exists(), "tmp_dir should be cleaned after macOS swap");
        let leftover_baks: Vec<_> = fs::read_dir(&install_root)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".bak."))
            .collect();
        assert!(leftover_baks.is_empty(), "stale .bak left behind after swap");

        // 2. macOS swap script rollback when source is missing
        let tmp_dir_fail = dir.join("tmp_app_upd_fail");
        fs::create_dir_all(&tmp_dir_fail).unwrap();
        let missing_src = tmp_dir_fail.join("extracted/Missing.app");
        let fail_status = std::process::Command::new("/bin/sh")
            .args(["-c", MACOS_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(&missing_src)
            .arg(&dst_app)
            .arg(&tmp_dir_fail)
            .arg("0")
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!fail_status.success(), "expected non-zero exit on missing src");
        assert_eq!(
            fs::read(dst_app.join("Contents/MacOS/naive-uot-client")).unwrap(),
            b"new-v1.0.9",
            "original bundle must be rolled back intact"
        );
        assert!(!tmp_dir_fail.exists(), "tmp_dir must be cleaned on rollback");

        // 3. Linux swap script dry-run (binary + optional sibling naive) & rollback
        let linux_dir = dir.join("linux install");
        let linux_tmp = dir.join("tmp_linux_upd");
        fs::create_dir_all(&linux_dir).unwrap();
        fs::create_dir_all(&linux_tmp).unwrap();
        let dst_bin = linux_dir.join("naive-uot-client");
        let dst_naive = linux_dir.join("naive");
        let src_bin = linux_tmp.join("naive-uot-client");
        let src_naive = linux_tmp.join("naive");
        fs::write(&dst_bin, b"linux-app-old").unwrap();
        fs::write(&dst_naive, b"linux-naive-old").unwrap();
        fs::write(&src_bin, b"linux-app-new").unwrap();
        fs::write(&src_naive, b"linux-naive-new").unwrap();

        let l_status = std::process::Command::new("/bin/sh")
            .args(["-c", LINUX_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(&src_bin)
            .arg(&dst_bin)
            .arg(&linux_tmp)
            .arg(&src_naive)
            .arg(&dst_naive)
            .arg("0")
            .status()
            .unwrap();
        assert!(l_status.success(), "Linux swap dry-run failed");
        assert_eq!(fs::read(&dst_bin).unwrap(), b"linux-app-new");
        assert_eq!(fs::read(&dst_naive).unwrap(), b"linux-naive-new");
        assert!(!linux_tmp.exists(), "linux tmp_dir must be cleaned");

        // Linux rollback on missing source
        let linux_tmp_fail = dir.join("tmp_linux_fail");
        fs::create_dir_all(&linux_tmp_fail).unwrap();
        let l_fail = std::process::Command::new("/bin/sh")
            .args(["-c", LINUX_SWAP_SCRIPT, "--"])
            .arg("0")
            .arg(linux_tmp_fail.join("missing-bin"))
            .arg(&dst_bin)
            .arg(&linux_tmp_fail)
            .arg("")
            .arg("")
            .arg("0")
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert!(!l_fail.success());
        assert_eq!(fs::read(&dst_bin).unwrap(), b"linux-app-new");
        assert!(!linux_tmp_fail.exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn windows_swap_script_swaps_wintun_dll_via_env_vars_with_rollback() {
        assert!(WINDOWS_SWAP_SCRIPT.contains("$wsrc = $env:UPD_WINTUN_SRC"));
        assert!(WINDOWS_SWAP_SCRIPT.contains("$wdst = $env:UPD_WINTUN_DST"));
        assert!(
            WINDOWS_SWAP_SCRIPT.contains("Move-Item -LiteralPath $wsrc -Destination $wdst -Force")
        );
        assert!(
            WINDOWS_SWAP_SCRIPT.contains("Move-Item -LiteralPath $wbak -Destination $wdst -Force")
        );
    }
}
