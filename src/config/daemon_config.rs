use anyhow::Context;
use serde::Deserialize;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct DaemonConfig {
    #[serde(rename = "path.settings")]
    pub path_settings: Option<String>,
    #[serde(rename = "pipelines.yml")]
    pub pipelines_yml: Option<String>,
    #[serde(rename = "ipc.socket")]
    pub ipc_socket: Option<String>,
    /// host:port of the read-only HTTP status endpoint (GET /v1/status); not started without it
    #[serde(rename = "status.http")]
    pub status_http: Option<String>,
    #[serde(rename = "redis.url")]
    pub redis_url: Option<String>,
    #[serde(rename = "redis.password")]
    pub redis_password: Option<String>,
    #[serde(rename = "redis.sentinel.nodes")]
    pub redis_sentinel_nodes: Option<Vec<String>>,
    #[serde(rename = "redis.sentinel.master")]
    pub redis_sentinel_master: Option<String>,
    #[serde(rename = "redis.sentinel.password")]
    pub redis_sentinel_password: Option<String>,
    #[serde(rename = "plugins.dir")]
    pub plugins_dir: Option<String>,

    #[serde(rename = "postgres.host")]
    pub postgres_host: Option<String>,
    #[serde(rename = "postgres.port")]
    pub postgres_port: Option<u16>,
    #[serde(rename = "postgres.database")]
    pub postgres_database: Option<String>,
    #[serde(rename = "postgres.user")]
    pub postgres_user: Option<String>,
    #[serde(rename = "postgres.password")]
    pub postgres_password: Option<String>,

    #[serde(rename = "kafka.auto_key_mac_topics")]
    pub kafka_auto_key_mac_topics: Option<Vec<String>>,
    #[serde(rename = "kafka.message_timeout_ms")]
    pub kafka_message_timeout_ms: Option<u64>,

    #[serde(rename = "nmsp.triangulation")]
    pub nmsp_triangulation: Option<bool>,
    #[serde(rename = "nmsp.triangulation_min_aps")]
    pub nmsp_triangulation_min_aps: Option<usize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedisConnectionTarget {
    Standalone {
        url: String,
    },
    Sentinel {
        nodes: Vec<String>,
        master_name: String,
        password: Option<String>,
        sentinel_password: Option<String>,
        fallback_url: Option<String>,
    },
}

impl DaemonConfig {
    pub fn load_from_file(path: &Path) -> anyhow::Result<Self> {
        let content = fs::read_to_string(path)
            .with_context(|| format!("Failed to read daemon config from {:?}", path))?;
        if path.extension().is_some_and(|ext| ext == "json") {
            let cfg: Self = serde_json::from_str(&content)
                .with_context(|| format!("Failed to parse JSON config from {:?}", path))?;
            Ok(cfg)
        } else {
            let cfg: Self = serde_yaml::from_str(&content)
                .with_context(|| format!("Failed to parse YAML config from {:?}", path))?;
            Ok(cfg)
        }
    }

    fn resolved_redis_password(&self) -> Option<String> {
        self.redis_password
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(|s| s.to_string())
            .or_else(|| std::env::var("REDIS_PASSWORD").ok().filter(|p| !p.is_empty()))
    }

    pub fn full_redis_url(&self) -> Option<String> {
        let raw_url = self.redis_url.as_ref()?;
        if let Some(ref pass) = self.resolved_redis_password() {
            return Some(inject_redis_password(raw_url, pass));
        }
        Some(raw_url.clone())
    }

    pub fn redis_connection_target(&self) -> Option<RedisConnectionTarget> {
        let sentinel_password = self
            .redis_sentinel_password
            .as_deref()
            .filter(|p| !p.is_empty())
            .map(|s| s.to_string());

        if let Some(raw_nodes) = &self.redis_sentinel_nodes {
            let nodes: Vec<String> = raw_nodes
                .iter()
                .filter_map(|entry| {
                    let trimmed = entry.trim();
                    if trimmed.is_empty() {
                        return None;
                    }
                    let normalized = if trimmed.contains("://") {
                        trimmed.to_string()
                    } else {
                        format!("redis://{}", trimmed)
                    };
                    Some(match &sentinel_password {
                        Some(pw) => inject_redis_password(&normalized, pw),
                        None => normalized,
                    })
                })
                .collect();

            if !nodes.is_empty() {
                let master_name = self
                    .redis_sentinel_master
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or("mymaster")
                    .to_string();
                let password = self.resolved_redis_password();
                let fallback_url = self.full_redis_url();
                return Some(RedisConnectionTarget::Sentinel {
                    nodes,
                    master_name,
                    password,
                    sentinel_password,
                    fallback_url,
                });
            }
        }

        self.full_redis_url()
            .map(|url| RedisConnectionTarget::Standalone { url })
    }

    pub fn merge(&mut self, other: DaemonConfig) {
        if other.path_settings.is_some() {
            self.path_settings = other.path_settings;
        }
        if other.pipelines_yml.is_some() {
            self.pipelines_yml = other.pipelines_yml;
        }
        if other.ipc_socket.is_some() {
            self.ipc_socket = other.ipc_socket;
        }
        if other.status_http.is_some() {
            self.status_http = other.status_http;
        }
        let other_has_url = other.redis_url.is_some();
        let other_has_non_empty_sentinel = other
            .redis_sentinel_nodes
            .as_ref()
            .is_some_and(|nodes| nodes.iter().any(|n| !n.trim().is_empty()));

        if other_has_url {
            self.redis_url = other.redis_url;
            if other.redis_sentinel_nodes.is_none() {
                self.redis_sentinel_nodes = None;
                self.redis_sentinel_password = None;
            }
            if other.redis_password.is_none() {
                self.redis_password = None;
            }
        }
        if let Some(nodes) = other.redis_sentinel_nodes {
            self.redis_sentinel_nodes = Some(nodes);
            if other_has_non_empty_sentinel {
                if !other_has_url {
                    self.redis_url = None;
                }
                if other.redis_sentinel_password.is_none() {
                    self.redis_sentinel_password = None;
                }
                if other.redis_password.is_none() {
                    self.redis_password = None;
                }
            }
        }
        if other.redis_sentinel_master.is_some() {
            self.redis_sentinel_master = other.redis_sentinel_master;
        }
        if other.redis_sentinel_password.is_some() {
            self.redis_sentinel_password = other.redis_sentinel_password;
        }
        if other.redis_password.is_some() {
            self.redis_password = other.redis_password;
        }
        if other.plugins_dir.is_some() {
            self.plugins_dir = other.plugins_dir;
        }
        if other.postgres_host.is_some() {
            self.postgres_host = other.postgres_host;
            if other.postgres_password.is_none() {
                self.postgres_password = None;
            }
        }
        if other.postgres_port.is_some() {
            self.postgres_port = other.postgres_port;
        }
        if other.postgres_database.is_some() {
            self.postgres_database = other.postgres_database;
        }
        if other.postgres_user.is_some() {
            self.postgres_user = other.postgres_user;
        }
        if other.postgres_password.is_some() {
            self.postgres_password = other.postgres_password;
        }
        if other.kafka_auto_key_mac_topics.is_some() {
            self.kafka_auto_key_mac_topics = other.kafka_auto_key_mac_topics;
        }
        if other.kafka_message_timeout_ms.is_some() {
            self.kafka_message_timeout_ms = other.kafka_message_timeout_ms;
        }
        if other.nmsp_triangulation.is_some() {
            self.nmsp_triangulation = other.nmsp_triangulation;
        }
        if other.nmsp_triangulation_min_aps.is_some() {
            self.nmsp_triangulation_min_aps = other.nmsp_triangulation_min_aps;
        }
    }

    pub fn resolve(settings_dir: &Path, system_config_dir: &Path) -> Option<Self> {
        // If an explicit config file was passed (-c /path/to/custom.yml), use it directly
        // without inheriting or merging system cluster configuration.
        if settings_dir.is_file() {
            return DaemonConfig::load_from_file(settings_dir).ok();
        }

        let mut base_cfg = [
            system_config_dir.join("config.yml"),
            system_config_dir.join("vortex.yml"),
        ]
        .iter()
        .find_map(|p| {
            if p.exists() {
                DaemonConfig::load_from_file(p).ok()
            } else {
                None
            }
        });

        let custom_cfg = [
            settings_dir.join("vortex.yml"),
            settings_dir.join("config.yml"),
            settings_dir.join("logstash.yml"),
        ]
        .iter()
        .find_map(|p| {
            if p.exists() {
                DaemonConfig::load_from_file(p).ok()
            } else {
                None
            }
        });

        match (base_cfg.as_mut(), custom_cfg) {
            (Some(base), Some(custom)) => {
                base.merge(custom);
                base_cfg
            }
            (Some(_), None) => base_cfg,
            (None, Some(custom)) => Some(custom),
            (None, None) => None,
        }
    }
}

pub(crate) fn inject_redis_password(raw_url: &str, pass: &str) -> String {
    if !raw_url.contains('@') {
        let encoded_pass = percent_encode_password(pass);
        if let Some(stripped) = raw_url.strip_prefix("redis://") {
            return format!("redis://:{}@{}", encoded_pass, stripped);
        } else if let Some(stripped) = raw_url.strip_prefix("rediss://") {
            return format!("rediss://:{}@{}", encoded_pass, stripped);
        }
    }
    raw_url.to_string()
}

fn percent_encode_password(s: &str) -> String {
    let mut encoded = String::with_capacity(s.len());
    for b in s.bytes() {
        match b {
            b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                encoded.push(b as char);
            }
            _ => {
                encoded.push_str(&format!("%{:02X}", b));
            }
        }
    }
    encoded
}
