use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};

pub const LEGACY_DEAD_CHNROUTE6_URL: &str =
    "https://raw.githubusercontent.com/Loyalsoldier/geoip/release/text/cn-ipv6.txt";
pub const DEFAULT_CHNROUTE6_URL: &str =
    "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProxyMode {
    SystemProxy,
    Tun,
}

#[allow(clippy::derivable_impls)]
impl Default for ProxyMode {
    fn default() -> Self {
        #[cfg(target_os = "android")]
        {
            Self::Tun
        }
        #[cfg(not(target_os = "android"))]
        {
            Self::SystemProxy
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RoutingMode {
    #[default]
    BypassCn,
    ProxyForeign,
    Global,
    BypassCnIp,
    Custom,
    Direct,
}

impl RoutingMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::BypassCn => "bypass-cn",
            Self::ProxyForeign => "proxy-foreign",
            Self::Global => "global",
            Self::BypassCnIp => "bypass-cn-ip",
            Self::Custom => "custom",
            Self::Direct => "direct",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s {
            "proxy-foreign" => Self::ProxyForeign,
            "global" => Self::Global,
            "bypass-cn-ip" => Self::BypassCnIp,
            "custom" => Self::Custom,
            "direct" => Self::Direct,
            _ => Self::BypassCn,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DnsMode {
    #[default]
    Realip,
    Fakeip,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum PerAppMode {
    #[default]
    AllApps,
    BypassSelected,
    ProxyOnlySelected,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    pub id: String,
    pub remark: String,
    #[serde(default = "default_https")]
    pub protocol: String, // "https" or "quic"
    pub server: String,
    #[serde(default = "default_port")]
    pub port: u16,
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub password: String,
    #[serde(default = "default_true")]
    pub padding: bool,
    #[serde(default = "default_uot_v2")]
    pub uot_version: u8, // 2, 1, or 0
    #[serde(default = "default_conc")]
    pub insecure_concurrency: u16,
    #[serde(default)]
    pub extra_headers: String,
    #[serde(default)]
    pub host_resolver_ip: String,
    #[serde(default)]
    pub no_post_quantum: bool,
}

impl NodeConfig {
    pub fn display_label(&self) -> String {
        if self.remark.trim().is_empty() {
            format!("{}:{}", self.server, self.port)
        } else {
            self.remark.clone()
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub mode: DnsMode,
    #[serde(default = "default_fakeip_v4")]
    pub fakeip_v4: String,
    #[serde(default = "default_fakeip_v6")]
    pub fakeip_v6: String,
    #[serde(default = "default_cn_dns")]
    pub cn_servers: Vec<String>,
    #[serde(default = "default_remote_dns")]
    pub remote_servers: Vec<String>,
    #[serde(default)]
    pub filter_proxy_aaaa: bool,
    #[serde(default = "default_true")]
    pub adblock_enabled: bool,
    #[serde(default = "default_dns_cache")]
    pub cache_size: usize,
}

impl Default for DnsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: DnsMode::Realip,
            fakeip_v4: default_fakeip_v4(),
            fakeip_v6: default_fakeip_v6(),
            cn_servers: default_cn_dns(),
            remote_servers: default_remote_dns(),
            filter_proxy_aaaa: false,
            adblock_enabled: true,
            cache_size: default_dns_cache(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulesConfig {
    #[serde(default = "default_true")]
    pub enable_chinalist: bool,
    #[serde(default = "default_url_chinalist")]
    pub url_chinalist: String,
    #[serde(default = "default_true")]
    pub enable_chnroute: bool,
    #[serde(default = "default_url_chnroute")]
    pub url_chnroute: String,
    #[serde(default = "default_url_chnroute6")]
    pub url_chnroute6: String,
    #[serde(default = "default_true")]
    pub enable_gfwlist: bool,
    #[serde(default = "default_url_gfwlist")]
    pub url_gfwlist: String,
    #[serde(default = "default_true")]
    pub enable_adblock: bool,
    #[serde(default = "default_url_adblock")]
    pub url_adblock: String,
    #[serde(default)]
    pub enable_remote_whitelist: bool,
    #[serde(default)]
    pub url_remote_whitelist: String,
    #[serde(default)]
    pub enable_remote_blacklist: bool,
    #[serde(default)]
    pub url_remote_blacklist: String,
    #[serde(default)]
    pub enable_remote_blocklist: bool,
    #[serde(default)]
    pub url_remote_blocklist: String,
}

impl Default for RulesConfig {
    fn default() -> Self {
        Self {
            enable_chinalist: true,
            url_chinalist: default_url_chinalist(),
            enable_chnroute: true,
            url_chnroute: default_url_chnroute(),
            url_chnroute6: default_url_chnroute6(),
            enable_gfwlist: true,
            url_gfwlist: default_url_gfwlist(),
            enable_adblock: true,
            url_adblock: default_url_adblock(),
            enable_remote_whitelist: false,
            url_remote_whitelist: String::new(),
            enable_remote_blacklist: false,
            url_remote_blacklist: String::new(),
            enable_remote_blocklist: false,
            url_remote_blocklist: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AndroidPerAppConfig {
    #[serde(default)]
    pub mode: PerAppMode,
    #[serde(default)]
    pub packages: Vec<String>,
}

impl Default for AndroidPerAppConfig {
    fn default() -> Self {
        Self {
            mode: PerAppMode::AllApps,
            packages: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfig {
    #[serde(default = "default_github_repo")]
    pub github_repo: String,
    #[serde(default)]
    pub github_proxy: String,
    #[serde(default = "default_true")]
    pub use_local_proxy: bool,
    #[serde(default = "default_true")]
    pub auto_update_rules: bool,
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            github_repo: default_github_repo(),
            github_proxy: String::new(),
            use_local_proxy: true,
            auto_update_rules: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default)]
    pub nodes: Vec<NodeConfig>,
    #[serde(default)]
    pub active_node_id: String,
    #[serde(default)]
    pub backup_node_id: String,
    #[serde(default)]
    pub failover_enabled: bool,
    #[serde(default)]
    pub proxy_mode: ProxyMode,
    #[serde(default)]
    pub routing_mode: RoutingMode,
    #[serde(default = "default_true")]
    pub ipv6: bool,
    #[serde(default = "default_true")]
    pub udp_enabled: bool,
    #[serde(default = "default_uot_v2")]
    pub uot_version: u8,
    #[serde(default = "default_true")]
    pub block_quic_udp443: bool,
    #[serde(default = "default_mixed_port")]
    pub mixed_port: u16,
    #[serde(default)]
    pub allow_lan: bool,
    #[serde(default = "default_primary_socks_port")]
    pub primary_socks_port: u16,
    #[serde(default = "default_backup_socks_port")]
    pub backup_socks_port: u16,
    #[serde(default = "default_tun_mtu")]
    pub tun_mtu: usize,
    #[serde(default)]
    pub naive_bin_path: String,
    #[serde(default = "default_true")]
    pub close_to_tray: bool,
    #[serde(default = "default_true")]
    pub show_tray_speed: bool,
    #[serde(default)]
    pub dark_theme: bool,
    #[serde(default)]
    pub dns: DnsConfig,
    #[serde(default)]
    pub rules: RulesConfig,
    #[serde(default)]
    pub android_per_app: AndroidPerAppConfig,
    #[serde(default)]
    pub update: UpdateConfig,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            nodes: Vec::new(),
            active_node_id: String::new(),
            backup_node_id: String::new(),
            failover_enabled: false,
            proxy_mode: ProxyMode::default(),
            routing_mode: RoutingMode::BypassCn,
            ipv6: true,
            udp_enabled: true,
            uot_version: 2,
            block_quic_udp443: true,
            mixed_port: default_mixed_port(),
            allow_lan: false,
            primary_socks_port: default_primary_socks_port(),
            backup_socks_port: default_backup_socks_port(),
            tun_mtu: default_tun_mtu(),
            naive_bin_path: String::new(),
            close_to_tray: true,
            show_tray_speed: true,
            dark_theme: false,
            dns: DnsConfig::default(),
            rules: RulesConfig::default(),
            android_per_app: AndroidPerAppConfig::default(),
            update: UpdateConfig::default(),
        }
    }
}

/// Unified cross-platform JSON backup bundle (compatible across Android, macOS, Windows, Linux).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupBundle {
    pub schema_version: u32,
    pub config: AppConfig,
    #[serde(default)]
    pub custom_direct: String,
    #[serde(default)]
    pub custom_proxy: String,
    #[serde(default)]
    pub custom_block: String,
}

impl AppConfig {
    /// Rewrite known-dead legacy default URLs in-place so existing saved configs heal automatically.
    /// Returns `true` if any field was migrated.
    pub fn migrate_legacy_defaults(&mut self) -> bool {
        let mut migrated = false;
        if self.rules.url_chnroute6.trim() == LEGACY_DEAD_CHNROUTE6_URL {
            self.rules.url_chnroute6 = DEFAULT_CHNROUTE6_URL.to_string();
            migrated = true;
        }
        migrated
    }

    pub fn load_or_default(data_dir: &Path) -> Self {
        let p = data_dir.join("config.json");
        if let Ok(raw) = fs::read_to_string(&p) {
            if let Ok(mut cfg) = serde_json::from_str::<Self>(&raw) {
                if cfg.migrate_legacy_defaults() {
                    let _ = cfg.save(data_dir);
                }
                return cfg;
            }
        }
        Self::default()
    }

    pub fn save(&self, data_dir: &Path) -> Result<(), String> {
        fs::create_dir_all(data_dir).map_err(|e| format!("create data dir failed: {e}"))?;
        let p = data_dir.join("config.json");
        let tmp = data_dir.join(format!("config.json.tmp.{}", std::process::id()));
        let text = serde_json::to_string_pretty(self).map_err(|e| e.to_string())?;
        write_private_file(&tmp, text.as_bytes())?;
        if let Err(e) = fs::rename(&tmp, &p) {
            let _ = fs::remove_file(&tmp);
            return Err(e.to_string());
        }
        Ok(())
    }

    pub fn active_node(&self) -> Option<&NodeConfig> {
        self.nodes
            .iter()
            .find(|n| n.id == self.active_node_id)
            .or_else(|| self.nodes.first())
    }

    pub fn backup_node(&self) -> Option<&NodeConfig> {
        if !self.failover_enabled || self.backup_node_id.is_empty() {
            return None;
        }
        self.nodes
            .iter()
            .find(|n| n.id == self.backup_node_id && n.id != self.active_node_id)
    }

    pub fn export_backup_json(&self, rules_dir: &Path) -> Result<String, String> {
        let bundle = BackupBundle {
            schema_version: 1,
            config: self.clone(),
            custom_direct: fs::read_to_string(rules_dir.join("custom_direct.txt")).unwrap_or_default(),
            custom_proxy: fs::read_to_string(rules_dir.join("custom_proxy.txt")).unwrap_or_default(),
            custom_block: fs::read_to_string(rules_dir.join("custom_block.txt")).unwrap_or_default(),
        };
        serde_json::to_string_pretty(&bundle).map_err(|e| e.to_string())
    }

    pub fn import_backup_json(json_text: &str, data_dir: &Path, rules_dir: &Path) -> Result<Self, String> {
        let mut bundle: BackupBundle =
            serde_json::from_str(json_text).map_err(|e| format!("invalid backup JSON: {e}"))?;
        if bundle.schema_version == 0 || bundle.schema_version > 1 {
            return Err(format!(
                "unsupported backup schema_version: {}",
                bundle.schema_version
            ));
        }
        for node in &mut bundle.config.nodes {
            if node.port == 0 {
                node.port = 443;
            }
        }
        if bundle.config.mixed_port == 0 {
            bundle.config.mixed_port = default_mixed_port();
        }
        bundle.config.migrate_legacy_defaults();
        fs::create_dir_all(rules_dir).map_err(|e| e.to_string())?;
        fs::write(rules_dir.join("custom_direct.txt"), &bundle.custom_direct)
            .map_err(|e| e.to_string())?;
        fs::write(rules_dir.join("custom_proxy.txt"), &bundle.custom_proxy)
            .map_err(|e| e.to_string())?;
        fs::write(rules_dir.join("custom_block.txt"), &bundle.custom_block)
            .map_err(|e| e.to_string())?;
        bundle.config.save(data_dir)?;
        Ok(bundle.config)
    }
}

fn write_private_file(path: &Path, content: &[u8]) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| e.to_string())?;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
        f.write_all(content).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::write(path, content).map_err(|e| e.to_string())
    }
}

pub fn default_data_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join("Library/Application Support/naive-uot-client");
    }
    #[cfg(target_os = "windows")]
    if let Ok(appdata) = std::env::var("APPDATA") {
        return PathBuf::from(appdata).join("naive-uot-client");
    }
    #[cfg(target_os = "linux")]
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.is_empty() {
            return PathBuf::from(xdg).join("naive-uot-client");
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        return PathBuf::from(home).join(".config/naive-uot-client");
    }
    PathBuf::from("./naive-uot-data")
}

fn default_true() -> bool {
    true
}
fn default_https() -> String {
    "https".to_string()
}
fn default_port() -> u16 {
    443
}
fn default_uot_v2() -> u8 {
    2
}
fn default_conc() -> u16 {
    1
}
fn default_mixed_port() -> u16 {
    1088
}
fn default_primary_socks_port() -> u16 {
    10808
}
fn default_backup_socks_port() -> u16 {
    10809
}
fn default_tun_mtu() -> usize {
    1500
}
fn default_fakeip_v4() -> String {
    "198.18.0.0/15".to_string()
}
fn default_fakeip_v6() -> String {
    "fc00::/18".to_string()
}
fn default_cn_dns() -> Vec<String> {
    vec!["223.5.5.5:53".to_string(), "119.29.29.29:53".to_string()]
}
fn default_remote_dns() -> Vec<String> {
    vec!["1.1.1.1:53".to_string(), "8.8.8.8:53".to_string()]
}
fn default_dns_cache() -> usize {
    4096
}
fn default_github_repo() -> String {
    "PixelCatICU/naive-uot-client".to_string()
}
fn default_url_chinalist() -> String {
    "https://raw.githubusercontent.com/felixonmars/dnsmasq-china-list/master/accelerated-domains.china.conf".to_string()
}
fn default_url_chnroute() -> String {
    "https://raw.githubusercontent.com/misakaio/chnroutes2/master/chnroutes.txt".to_string()
}
fn default_url_chnroute6() -> String {
    DEFAULT_CHNROUTE6_URL.to_string()
}
fn default_url_gfwlist() -> String {
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/proxy-list.txt".to_string()
}
fn default_url_adblock() -> String {
    "https://raw.githubusercontent.com/Loyalsoldier/v2ray-rules-dat/release/reject-list.txt".to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_test_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "naive_cfg_{tag}_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn default_chnroute6_and_show_tray_speed_are_valid() {
        let cfg = AppConfig::default();
        assert_eq!(cfg.rules.url_chnroute6, DEFAULT_CHNROUTE6_URL);
        assert_eq!(
            default_url_chnroute6(),
            "https://raw.githubusercontent.com/gaoyifan/china-operator-ip/ip-lists/china6.txt"
        );
        assert!(cfg.show_tray_speed);

        // Deserializing legacy JSON without `show_tray_speed` defaults to `true`.
        let parsed: AppConfig = serde_json::from_str("{}").unwrap();
        assert!(parsed.show_tray_speed);
        assert_eq!(parsed.rules.url_chnroute6, DEFAULT_CHNROUTE6_URL);
    }

    #[test]
    fn load_or_default_auto_migrates_legacy_dead_chnroute6_url() {
        let dir = temp_test_dir("migrate_chnroute6");
        let legacy_json = serde_json::json!({
            "rules": {
                "url_chnroute6": LEGACY_DEAD_CHNROUTE6_URL
            }
        });
        fs::write(
            dir.join("config.json"),
            serde_json::to_string_pretty(&legacy_json).unwrap(),
        )
        .unwrap();

        let loaded = AppConfig::load_or_default(&dir);
        assert_eq!(loaded.rules.url_chnroute6, DEFAULT_CHNROUTE6_URL);
        assert!(loaded.show_tray_speed);

        // Verify migrated URL was persisted back to config.json on disk.
        let persisted: AppConfig =
            serde_json::from_str(&fs::read_to_string(dir.join("config.json")).unwrap()).unwrap();
        assert_eq!(persisted.rules.url_chnroute6, DEFAULT_CHNROUTE6_URL);

        // Custom user URLs must NOT be overwritten.
        let custom_url = "https://example.com/custom-china6.txt";
        let custom_json = serde_json::json!({
            "rules": {
                "url_chnroute6": custom_url
            }
        });
        fs::write(
            dir.join("config.json"),
            serde_json::to_string_pretty(&custom_json).unwrap(),
        )
        .unwrap();
        let loaded_custom = AppConfig::load_or_default(&dir);
        assert_eq!(loaded_custom.rules.url_chnroute6, custom_url);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn import_backup_auto_migrates_legacy_dead_chnroute6_url() {
        let dir = temp_test_dir("import_migrate_chnroute6");
        let rules_dir = dir.join("rules");
        let mut old_cfg = AppConfig::default();
        old_cfg.rules.url_chnroute6 = LEGACY_DEAD_CHNROUTE6_URL.to_string();
        let bundle = BackupBundle {
            schema_version: 1,
            config: old_cfg,
            custom_direct: String::new(),
            custom_proxy: String::new(),
            custom_block: String::new(),
        };
        let imported = AppConfig::import_backup_json(
            &serde_json::to_string(&bundle).unwrap(),
            &dir,
            &rules_dir,
        )
        .unwrap();
        assert_eq!(imported.rules.url_chnroute6, DEFAULT_CHNROUTE6_URL);

        let _ = fs::remove_dir_all(&dir);
    }
}
