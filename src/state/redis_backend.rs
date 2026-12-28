use crate::config::daemon_config::{inject_redis_password, RedisConnectionTarget};
use dashmap::DashMap;
use redis::{Commands, FromRedisValue};
use serde_json::{json, Map, Value};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const REDIS_IO_TIMEOUT: Duration = Duration::from_secs(2);
const FAILOVER_COOLDOWN: Duration = Duration::from_millis(500);

struct ProbeGuard<'a> {
    flag: &'a AtomicBool,
}

impl<'a> Drop for ProbeGuard<'a> {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

pub const PUBSUB_CHANNEL: &str = "rb:pubsub:updates";

pub trait ClusterBackend: Send + Sync {
    fn hset_record(
        &self,
        store_name: &str,
        record_key: &str,
        value: &Map<String, Value>,
    ) -> anyhow::Result<()>;

    fn hset_record_with_ttl(
        &self,
        store_name: &str,
        record_key: &str,
        value: &Map<String, Value>,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<()>;

    fn evict_expired(&self, store_name: &str) -> anyhow::Result<Vec<String>>;

    /// Delete the given keys from the store (and from its TTL index, if any).
    fn hdel_records(&self, store_name: &str, keys: &[String]) -> anyhow::Result<()>;

    fn hgetall_store(
        &self,
        store_name: &str,
    ) -> anyhow::Result<HashMap<String, Map<String, Value>>>;

    fn replace_store(
        &self,
        store_name: &str,
        records: &HashMap<String, Map<String, Value>>,
    ) -> anyhow::Result<()>;

    fn hincrby_counter(
        &self,
        counter_store: &str,
        datasource: &str,
        delta: i64,
    ) -> anyhow::Result<i64>;

    fn hget_counters(&self, counter_store: &str) -> anyhow::Result<HashMap<String, i64>>;

    fn get_kv(&self, key: &str) -> anyhow::Result<Option<String>>;

    fn set_kv(&self, key: &str, value: &str, ttl_secs: Option<u64>) -> anyhow::Result<()>;

    fn set_kv_nx(&self, key: &str, value: &str, ttl_secs: u64) -> anyhow::Result<bool>;

    fn acquire_or_renew_leader_lock(
        &self,
        key: &str,
        node_name: &str,
        ttl_secs: u64,
    ) -> anyhow::Result<bool>;

    fn get_raw_kv(&self, key: &str) -> anyhow::Result<Option<String>>;

    fn set_raw_kv(&self, key: &str, value: &str, ttl_secs: Option<u64>) -> anyhow::Result<()>;

    /// HMGET of a hash, without prefix (keys shared with other services,
    /// such as the threat intelligence of the webui)
    fn hmget_raw(&self, key: &str, fields: &[&str]) -> anyhow::Result<Vec<Option<String>>>;

    fn hset_raw(&self, key: &str, field: &str, value: &str) -> anyhow::Result<()>;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RedisRole {
    Master { replica_count: usize },
    Replica { master_host: String, master_port: u16 },
    Other(String),
}

pub fn query_redis_role(conn: &mut redis::Connection) -> anyhow::Result<RedisRole> {
    let value: redis::Value = redis::cmd("ROLE").query(conn)?;
    let items = match value {
        redis::Value::Array(items) if !items.is_empty() => items,
        other => anyhow::bail!("Unexpected ROLE response format: {:?}", other),
    };

    let role_name = String::from_redis_value(&items[0])?.to_ascii_lowercase();
    match role_name.as_str() {
        "master" => {
            let replica_count = match items.get(2) {
                Some(redis::Value::Array(replicas)) => replicas.len(),
                _ => 0,
            };
            Ok(RedisRole::Master { replica_count })
        }
        "slave" | "replica" => {
            let host_val = items
                .get(1)
                .ok_or_else(|| anyhow::anyhow!("ROLE replica response missing master host"))?;
            let port_val = items
                .get(2)
                .ok_or_else(|| anyhow::anyhow!("ROLE replica response missing master port"))?;
            let master_host = String::from_redis_value(host_val)?;
            let master_port = u16::from_redis_value(port_val)?;
            Ok(RedisRole::Replica {
                master_host,
                master_port,
            })
        }
        other => Ok(RedisRole::Other(other.to_string())),
    }
}

fn redact_redis_url(url: &str) -> String {
    if let Some(scheme_idx) = url.find("://") {
        let scheme = &url[..scheme_idx + 3];
        let rest = &url[scheme_idx + 3..];
        let suffix_idx = rest.find(&['/', '?', '#'][..]).unwrap_or(rest.len());
        let authority = &rest[..suffix_idx];
        let suffix = &rest[suffix_idx..];
        if let Some(at_idx) = authority.rfind('@') {
            return format!("{}{}{}", scheme, &authority[at_idx + 1..], suffix);
        }
        return url.to_string();
    }
    if let Some(at_idx) = url.rfind('@') {
        return url[at_idx + 1..].to_string();
    }
    url.to_string()
}

fn rewrite_redis_url_host_port(
    url: &str,
    new_host: &str,
    new_port: u16,
) -> anyhow::Result<String> {
    let scheme_idx = url
        .find("://")
        .ok_or_else(|| anyhow::anyhow!("Invalid Redis URL (missing scheme)"))?;
    let scheme = &url[..scheme_idx + 3];
    let rest = &url[scheme_idx + 3..];
    let suffix_idx = rest.find(&['/', '?', '#'][..]).unwrap_or(rest.len());
    let authority = &rest[..suffix_idx];
    let suffix = &rest[suffix_idx..];

    let userinfo = match authority.rfind('@') {
        Some(at_idx) => &authority[..=at_idx],
        None => "",
    };

    let formatted_host = if new_host.contains(':') && !new_host.starts_with('[') {
        format!("[{}]", new_host)
    } else {
        new_host.to_string()
    };

    Ok(format!(
        "{}{}{}:{}{}",
        scheme, userinfo, formatted_host, new_port, suffix
    ))
}

fn normalize_sentinel_nodes(nodes: &[String], sentinel_password: Option<&str>) -> Vec<String> {
    let pw = sentinel_password.filter(|p| !p.is_empty());
    nodes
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
            Some(match pw {
                Some(pass) => inject_redis_password(&normalized, pass),
                None => normalized,
            })
        })
        .collect()
}

fn apply_conn_timeouts(conn: &redis::Connection) {
    let _ = conn.set_read_timeout(Some(REDIS_IO_TIMEOUT));
    let _ = conn.set_write_timeout(Some(REDIS_IO_TIMEOUT));
}

fn open_redis_connection_with_timeouts(
    client: &redis::Client,
) -> anyhow::Result<redis::Connection> {
    let orig_info = client.get_connection_info().clone();
    // Connect with an empty setup pipeline (requires redis feature `disable-client-setinfo`)
    // so `redis-rs` never performs unbounded blocking reads during AUTH/SELECT/CLIENT SETINFO
    // before socket read/write timeouts are applied.
    let mut bare_info = orig_info.clone();
    bare_info.redis.username = None;
    bare_info.redis.password = None;
    bare_info.redis.db = 0;
    bare_info.redis.protocol = redis::ProtocolVersion::RESP2;

    let bare_client = redis::Client::open(bare_info)?;
    let mut conn = bare_client.get_connection_with_timeout(REDIS_IO_TIMEOUT)?;
    apply_conn_timeouts(&conn);

    if let Some(ref password) = orig_info.redis.password {
        let mut auth_cmd = redis::cmd("AUTH");
        if let Some(ref username) = orig_info.redis.username {
            auth_cmd.arg(username);
        }
        auth_cmd.arg(password);
        match auth_cmd.query::<()>(&mut conn) {
            Ok(()) => {}
            Err(e)
                if orig_info.redis.username.is_some()
                    && e.to_string()
                        .to_ascii_lowercase()
                        .contains("wrong number of arguments for 'auth' command") =>
            {
                // Fallback to legacy password-only AUTH only when Redis <6.0 rejects 2-arg ACL AUTH
                let () = redis::cmd("AUTH")
                    .arg(password)
                    .query(&mut conn)
                    .map_err(|_| e)?;
            }
            Err(e) => return Err(e.into()),
        }
    }

    if orig_info.redis.db != 0 {
        let () = redis::cmd("SELECT")
            .arg(orig_info.redis.db)
            .query(&mut conn)?;
    }

    Ok(conn)
}

fn is_failover_error(err: &redis::RedisError) -> bool {
    if matches!(
        err.kind(),
        redis::ErrorKind::ReadOnly
            | redis::ErrorKind::BusyLoadingError
            | redis::ErrorKind::MasterDown
            | redis::ErrorKind::TryAgain
    ) {
        return true;
    }
    if err.is_io_error() || err.is_connection_dropped() {
        return true;
    }
    let upper = err.to_string().to_ascii_uppercase();
    upper.contains("READONLY") || upper.contains("LOADING") || upper.contains("MASTERDOWN")
}

pub struct SentinelResolver {
    nodes: Vec<String>,
    master_name: String,
    password: Option<String>,
    preferred_idx: AtomicUsize,
    active_master: Mutex<Option<redis::Client>>,
    epoch: AtomicU64,
}

impl SentinelResolver {
    fn new(
        nodes: Vec<String>,
        master_name: String,
        password: Option<String>,
    ) -> anyhow::Result<Self> {
        if nodes.is_empty() {
            anyhow::bail!("At least one Redis Sentinel node is required");
        }
        for node in &nodes {
            redis::Client::open(node.as_str()).map_err(|e| {
                anyhow::anyhow!("Invalid Redis Sentinel URL {}: {}", redact_redis_url(node), e)
            })?;
        }
        Ok(Self {
            nodes,
            master_name,
            password,
            preferred_idx: AtomicUsize::new(0),
            active_master: Mutex::new(None),
            epoch: AtomicU64::new(0),
        })
    }

    fn build_master_url(&self, ip: &str, port: u16) -> String {
        let formatted_host = if ip.contains(':') && !ip.starts_with('[') {
            format!("[{}]", ip)
        } else {
            ip.to_string()
        };
        let base = format!("redis://{}:{}", formatted_host, port);
        match self.password.as_deref().filter(|p| !p.is_empty()) {
            Some(pw) => inject_redis_password(&base, pw),
            None => base,
        }
    }

    fn resolve_master_and_conn(&self) -> anyhow::Result<(redis::Client, redis::Connection)> {
        let len = self.nodes.len();
        let start = self.preferred_idx.load(Ordering::Relaxed) % len;
        let mut last_err: Option<anyhow::Error> = None;

        for offset in 0..len {
            let idx = (start + offset) % len;
            let node_url = &self.nodes[idx];

            let sentinel_client = match redis::Client::open(node_url.as_str()) {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(anyhow::anyhow!(
                        "Sentinel {} open failed: {}",
                        redact_redis_url(node_url),
                        e
                    ));
                    continue;
                }
            };

            let mut sentinel_conn = match open_redis_connection_with_timeouts(&sentinel_client) {
                Ok(c) => c,
                Err(e) => {
                    last_err = Some(anyhow::anyhow!(
                        "Sentinel {} connect failed: {}",
                        redact_redis_url(node_url),
                        e
                    ));
                    continue;
                }
            };

            let masters: Vec<HashMap<String, String>> =
                match redis::cmd("SENTINEL").arg("MASTERS").query(&mut sentinel_conn) {
                    Ok(m) => m,
                    Err(e) => {
                        last_err = Some(anyhow::anyhow!(
                            "Sentinel {} SENTINEL MASTERS failed: {}",
                            redact_redis_url(node_url),
                            e
                        ));
                        continue;
                    }
                };

            let mut candidate_err: Option<anyhow::Error> = None;
            for info in masters {
                let name_matches = info
                    .get("name")
                    .map(|s| s == &self.master_name)
                    .unwrap_or(false);
                let flags_ok = info
                    .get("flags")
                    .map(|f| f.contains("master") && !f.contains("s_down") && !f.contains("o_down"))
                    .unwrap_or(false);
                if !name_matches || !flags_ok {
                    continue;
                }
                let (Some(ip), Some(port)) = (
                    info.get("ip").filter(|s| !s.is_empty()),
                    info.get("port").and_then(|p| p.parse::<u16>().ok()),
                ) else {
                    continue;
                };

                let master_url = self.build_master_url(ip, port);
                let master_client = match redis::Client::open(master_url.as_str()) {
                    Ok(c) => c,
                    Err(e) => {
                        candidate_err = Some(e.into());
                        continue;
                    }
                };
                let mut master_conn = match open_redis_connection_with_timeouts(&master_client) {
                    Ok(c) => c,
                    Err(e) => {
                        candidate_err = Some(anyhow::anyhow!(
                            "Master {}:{} connect failed: {}",
                            ip,
                            port,
                            e
                        ));
                        continue;
                    }
                };

                match query_redis_role(&mut master_conn) {
                    Ok(RedisRole::Master { .. }) => {
                        self.preferred_idx.store(idx, Ordering::Relaxed);
                        if let Ok(mut guard) = self.active_master.lock() {
                            *guard = Some(master_client.clone());
                        }
                        self.epoch.fetch_add(1, Ordering::Release);
                        return Ok((master_client, master_conn));
                    }
                    Ok(other) => {
                        candidate_err = Some(anyhow::anyhow!(
                            "Sentinel candidate {}:{} is not master (role: {:?})",
                            ip,
                            port,
                            other
                        ));
                    }
                    Err(e) => {
                        candidate_err = Some(e);
                    }
                }
            }

            last_err = Some(candidate_err.unwrap_or_else(|| {
                anyhow::anyhow!(
                    "Master '{}' not found or down on Sentinel {}",
                    self.master_name,
                    redact_redis_url(node_url)
                )
            }));
        }

        // Preserve the last known `active_master` on failure so a failing background refresh
        // (e.g. pub/sub reconnect) never wipes a healthy master or forces concurrent workers
        // in `with_conn` to bypass `probe_in_flight` and stampede Sentinel discovery.
        Err(last_err.unwrap_or_else(|| {
            anyhow::anyhow!("Failed to resolve Redis master '{}' via Sentinel", self.master_name)
        }))
    }

    fn epoch(&self) -> u64 {
        self.epoch.load(Ordering::Acquire)
    }

    fn get_connection(&self) -> anyhow::Result<redis::Connection> {
        let cached = {
            let guard = self
                .active_master
                .lock()
                .map_err(|e| anyhow::anyhow!("Redis sentinel master mutex poisoned: {}", e))?;
            guard.clone()
        };
        if let Some(client) = cached {
            return open_redis_connection_with_timeouts(&client);
        }
        let (_, conn) = self.resolve_master_and_conn()?;
        Ok(conn)
    }

    fn refresh_master_and_get_connection(&self) -> anyhow::Result<redis::Connection> {
        let (_, conn) = self.resolve_master_and_conn()?;
        Ok(conn)
    }
}

pub enum RedisConnector {
    Standalone {
        original_url: String,
        active_client: Mutex<redis::Client>,
        epoch: AtomicU64,
        description: String,
    },
    Sentinel {
        resolver: SentinelResolver,
        description: String,
    },
}

impl RedisConnector {
    pub fn standalone(url: &str) -> anyhow::Result<Self> {
        let client = redis::Client::open(url)?;
        let description = format!("Standalone({})", redact_redis_url(url));
        Ok(Self::Standalone {
            original_url: url.to_string(),
            active_client: Mutex::new(client),
            epoch: AtomicU64::new(0),
            description,
        })
    }

    pub fn sentinel(
        nodes: &[String],
        master_name: &str,
        password: Option<String>,
    ) -> anyhow::Result<Self> {
        let normalized_nodes = normalize_sentinel_nodes(nodes, None);
        let redacted_nodes: Vec<String> = normalized_nodes
            .iter()
            .map(|n| redact_redis_url(n))
            .collect();
        let description = format!(
            "Sentinel(master={}, nodes=[{}])",
            master_name,
            redacted_nodes.join(", ")
        );
        let resolver = SentinelResolver::new(normalized_nodes, master_name.to_string(), password)?;
        Ok(Self::Sentinel {
            resolver,
            description,
        })
    }

    pub fn epoch(&self) -> u64 {
        match self {
            Self::Standalone { epoch, .. } => epoch.load(Ordering::Acquire),
            Self::Sentinel { resolver, .. } => resolver.epoch(),
        }
    }

    pub fn get_connection(&self) -> anyhow::Result<redis::Connection> {
        match self {
            Self::Standalone { active_client, .. } => {
                let client = {
                    let guard = active_client
                        .lock()
                        .map_err(|e| anyhow::anyhow!("Redis client mutex poisoned: {}", e))?;
                    guard.clone()
                };
                open_redis_connection_with_timeouts(&client)
            }
            Self::Sentinel { resolver, .. } => resolver.get_connection(),
        }
    }

    fn set_standalone_client(&self, new_client: redis::Client) -> anyhow::Result<()> {
        if let Self::Standalone {
            active_client,
            epoch,
            ..
        } = self
        {
            let mut guard = active_client
                .lock()
                .map_err(|e| anyhow::anyhow!("Redis client mutex poisoned: {}", e))?;
            *guard = new_client;
            epoch.fetch_add(1, Ordering::Release);
        }
        Ok(())
    }

    pub fn refresh_master_and_get_connection(&self) -> anyhow::Result<redis::Connection> {
        match self {
            Self::Standalone {
                original_url,
                active_client,
                epoch,
                ..
            } => {
                let orig_client = redis::Client::open(original_url.as_str())?;
                let mut conn = open_redis_connection_with_timeouts(&orig_client)?;
                let () = redis::cmd("PING").query(&mut conn)?;
                match query_redis_role(&mut conn)? {
                    RedisRole::Master { .. } => {
                        let mut guard = active_client
                            .lock()
                            .map_err(|e| anyhow::anyhow!("Redis client mutex poisoned: {}", e))?;
                        *guard = orig_client;
                        epoch.fetch_add(1, Ordering::Release);
                        Ok(conn)
                    }
                    RedisRole::Replica {
                        master_host,
                        master_port,
                    } => {
                        let redirected_url =
                            rewrite_redis_url_host_port(original_url, &master_host, master_port)?;
                        let master_client = redis::Client::open(redirected_url.as_str())?;
                        let mut master_conn =
                            open_redis_connection_with_timeouts(&master_client)?;
                        let () = redis::cmd("PING").query(&mut master_conn)?;
                        match query_redis_role(&mut master_conn)? {
                            RedisRole::Master { .. } => {
                                let mut guard = active_client.lock().map_err(|e| {
                                    anyhow::anyhow!("Redis client mutex poisoned: {}", e)
                                })?;
                                *guard = master_client;
                                epoch.fetch_add(1, Ordering::Release);
                                Ok(master_conn)
                            }
                            other => anyhow::bail!(
                                "Redirected Redis node {} is not master (role: {:?})",
                                redact_redis_url(&redirected_url),
                                other
                            ),
                        }
                    }
                    RedisRole::Other(role) => anyhow::bail!(
                        "Unexpected Redis role '{}' at {}",
                        role,
                        redact_redis_url(original_url)
                    ),
                }
            }
            Self::Sentinel { resolver, .. } => resolver.refresh_master_and_get_connection(),
        }
    }

    pub fn refresh_master(&self) -> anyhow::Result<()> {
        let _ = self.refresh_master_and_get_connection()?;
        Ok(())
    }

    pub fn describe(&self) -> String {
        match self {
            Self::Standalone { description, .. } => description.clone(),
            Self::Sentinel { description, .. } => description.clone(),
        }
    }

    pub fn is_sentinel(&self) -> bool {
        matches!(self, Self::Sentinel { .. })
    }
}

struct RedisConnectionPool {
    connector: Arc<RedisConnector>,
    conns: Mutex<Vec<redis::Connection>>,
    max_size: usize,
}

impl RedisConnectionPool {
    fn new(connector: Arc<RedisConnector>, max_size: usize) -> Self {
        Self {
            connector,
            conns: Mutex::new(Vec::with_capacity(max_size)),
            max_size,
        }
    }

    fn acquire(&self) -> anyhow::Result<redis::Connection> {
        let conn_opt = {
            let mut guard = self
                .conns
                .lock()
                .map_err(|e| anyhow::anyhow!("Redis pool mutex poisoned: {}", e))?;
            guard.pop()
        };
        match conn_opt {
            Some(c) => Ok(c),
            None => self.connector.get_connection(),
        }
    }

    fn release(&self, conn: redis::Connection) {
        if let Ok(mut guard) = self.conns.lock() {
            if guard.len() < self.max_size {
                guard.push(conn);
            }
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.conns.lock() {
            guard.clear();
        }
    }
}

pub struct RedisClusterBackend {
    connector: Arc<RedisConnector>,
    pool: RedisConnectionPool,
    created_at: Instant,
    failover_cooldown_until_ms: AtomicU64,
    probe_in_flight: AtomicBool,
}

impl RedisClusterBackend {
    fn from_connector_and_conn(connector: Arc<RedisConnector>, conn: redis::Connection) -> Self {
        let pool = RedisConnectionPool::new(Arc::clone(&connector), 32);
        pool.release(conn);
        Self {
            connector,
            pool,
            created_at: Instant::now(),
            failover_cooldown_until_ms: AtomicU64::new(0),
            probe_in_flight: AtomicBool::new(false),
        }
    }

    fn elapsed_ms(&self) -> u64 {
        self.created_at.elapsed().as_millis() as u64
    }
    pub fn new(redis_url: &str) -> anyhow::Result<Self> {
        Self::from_target(&RedisConnectionTarget::Standalone {
            url: redis_url.to_string(),
        })
    }

    pub fn from_target(target: &RedisConnectionTarget) -> anyhow::Result<Self> {
        match target {
            RedisConnectionTarget::Standalone { url } => Self::connect_standalone(url),
            RedisConnectionTarget::Sentinel {
                nodes,
                master_name,
                password,
                sentinel_password,
                fallback_url,
            } => {
                let effective_nodes =
                    normalize_sentinel_nodes(nodes, sentinel_password.as_deref());
                match Self::connect_sentinel(&effective_nodes, master_name, password.clone()) {
                    Ok(backend) => Ok(backend),
                    Err(sentinel_err) => {
                        if let Some(ref url) = fallback_url {
                            let connector = Arc::new(RedisConnector::standalone(url)?);
                            let mut conn = connector.get_connection().map_err(|fb_err| {
                                anyhow::anyhow!(
                                    "Redis Sentinel discovery failed ({}); fallback to {} also failed ({})",
                                    sentinel_err,
                                    redact_redis_url(url),
                                    fb_err
                                )
                            })?;
                            let () = redis::cmd("PING").query(&mut conn)?;
                            match query_redis_role(&mut conn)? {
                                RedisRole::Master { replica_count: 0 } => {
                                    println!(
                                        "Redis Sentinel unavailable ({}); verified standalone master (0 replicas) at {}, falling back to standalone mode",
                                        sentinel_err,
                                        redact_redis_url(url)
                                    );
                                    Ok(Self::from_connector_and_conn(connector, conn))
                                }
                                RedisRole::Master { replica_count } => {
                                    anyhow::bail!(
                                        "Redis Sentinel unavailable ({}); refusing standalone fallback to replicated master at {} ({} replicas)",
                                        sentinel_err,
                                        redact_redis_url(url),
                                        replica_count
                                    );
                                }
                                RedisRole::Replica {
                                    master_host,
                                    master_port,
                                } => {
                                    anyhow::bail!(
                                        "Redis Sentinel unavailable ({}); refusing standalone fallback to replica at {} (master {}:{})",
                                        sentinel_err,
                                        redact_redis_url(url),
                                        master_host,
                                        master_port
                                    );
                                }
                                RedisRole::Other(role) => {
                                    anyhow::bail!(
                                        "Redis Sentinel unavailable ({}); refusing standalone fallback to node with role '{}' at {}",
                                        sentinel_err,
                                        role,
                                        redact_redis_url(url)
                                    );
                                }
                            }
                        } else {
                            Err(sentinel_err)
                        }
                    }
                }
            }
        }
    }

    pub fn from_target_with_retries(
        target: &RedisConnectionTarget,
        max_attempts: usize,
        backoffs: &[Duration],
    ) -> anyhow::Result<Self> {
        let attempts = max_attempts.max(1);
        let mut last_err = None;
        for attempt in 0..attempts {
            match Self::from_target(target) {
                Ok(backend) => return Ok(backend),
                Err(e) => {
                    last_err = Some(e);
                    if attempt + 1 < attempts {
                        let delay = backoffs
                            .get(attempt)
                            .or_else(|| backoffs.last())
                            .copied()
                            .unwrap_or_else(|| Duration::from_secs(1));
                        std::thread::sleep(delay);
                    }
                }
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("Failed to connect to Redis")))
    }

    fn connect_standalone(url: &str) -> anyhow::Result<Self> {
        let connector = Arc::new(RedisConnector::standalone(url)?);
        let mut conn = connector.get_connection()?;
        let () = redis::cmd("PING").query(&mut conn)?;
        match query_redis_role(&mut conn)? {
            RedisRole::Master { .. } => Ok(Self::from_connector_and_conn(connector, conn)),
            RedisRole::Replica {
                master_host,
                master_port,
            } => {
                drop(conn);
                let redirected_url =
                    rewrite_redis_url_host_port(url, &master_host, master_port)?;
                let master_client = redis::Client::open(redirected_url.as_str())?;
                let mut master_conn = open_redis_connection_with_timeouts(&master_client)?;
                let () = redis::cmd("PING").query(&mut master_conn)?;
                match query_redis_role(&mut master_conn)? {
                    RedisRole::Master { .. } => {
                        connector.set_standalone_client(master_client)?;
                        Ok(Self::from_connector_and_conn(connector, master_conn))
                    }
                    other => anyhow::bail!(
                        "Redirected Redis node {} is not master (role: {:?})",
                        redact_redis_url(&redirected_url),
                        other
                    ),
                }
            }
            RedisRole::Other(role) => anyhow::bail!(
                "Unexpected Redis role '{}' at {}",
                role,
                redact_redis_url(url)
            ),
        }
    }

    fn connect_sentinel(
        nodes: &[String],
        master_name: &str,
        password: Option<String>,
    ) -> anyhow::Result<Self> {
        let connector = Arc::new(RedisConnector::sentinel(nodes, master_name, password)?);
        let mut conn = connector.get_connection()?;
        let () = redis::cmd("PING").query(&mut conn)?;
        match query_redis_role(&mut conn)? {
            RedisRole::Master { .. } => Ok(Self::from_connector_and_conn(connector, conn)),
            other => anyhow::bail!(
                "Redis Sentinel '{}' resolved non-master node (role: {:?})",
                master_name,
                other
            ),
        }
    }

    pub fn connector(&self) -> Arc<RedisConnector> {
        Arc::clone(&self.connector)
    }

    fn with_conn<T, F>(&self, mut f: F) -> anyhow::Result<T>
    where
        F: FnMut(&mut redis::Connection) -> redis::RedisResult<T>,
    {
        const RETRY_BACKOFFS: [Duration; 2] =
            [Duration::from_millis(50), Duration::from_millis(200)];

        if self.probe_in_flight.load(Ordering::Acquire) {
            anyhow::bail!("Redis backend failover probe in progress");
        }

        let mut _probe_guard: Option<ProbeGuard<'_>> = None;
        let cooldown_until = self.failover_cooldown_until_ms.load(Ordering::Acquire);
        if cooldown_until > 0 {
            if self.elapsed_ms() < cooldown_until {
                anyhow::bail!("Redis backend temporarily in failover cooldown");
            }
            // Cooldown expired: elect a single probe thread via CAS so concurrent workers
            // fast-fail to L1 instead of stampeding Sentinel discovery.
            if self
                .probe_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                anyhow::bail!("Redis backend failover probe in progress");
            }
            _probe_guard = Some(ProbeGuard {
                flag: &self.probe_in_flight,
            });
            // Re-check cooldown after winning CAS to close the TOCTOU window where another
            // probe finished and installed a new cooldown while we were preempted.
            let recheck_until = self.failover_cooldown_until_ms.load(Ordering::Acquire);
            if recheck_until > 0 && self.elapsed_ms() < recheck_until {
                anyhow::bail!("Redis backend temporarily in failover cooldown");
            }
        }

        let mut last_err = if _probe_guard.is_some() {
            // Post-cooldown recovery probe: skip dialing the stale cached master and go
            // straight to Sentinel/master refresh to avoid wasting 2s on a blackholed host.
            anyhow::anyhow!("Redis backend failover recovery probe failed")
        } else {
            let start_epoch = self.connector.epoch();
            let err: anyhow::Error = match self.pool.acquire() {
                Ok(mut conn) => match f(&mut conn) {
                    Ok(val) => {
                        self.failover_cooldown_until_ms.store(0, Ordering::Release);
                        self.pool.release(conn);
                        return Ok(val);
                    }
                    Err(e) if is_failover_error(&e) => {
                        drop(conn);
                        e.into()
                    }
                    Err(e) => {
                        // Non-failover server error means Redis is reachable; clear probe cooldown
                        // and drop potentially dirty connection without retrying.
                        self.failover_cooldown_until_ms.store(0, Ordering::Release);
                        return Err(e.into());
                    }
                },
                Err(e) => e,
            };

            // If another thread already switched the master while we were blocked on the old one,
            // do NOT wipe the healthy new pool or start a redundant failover probe.
            if self.connector.epoch() != start_epoch {
                return Err(err);
            }

            // Claim the single-probe slot BEFORE clearing the pool so concurrent workers
            // hitting the dead master fast-fail to L1 without wiping newly recovered connections.
            if self
                .probe_in_flight
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
            {
                return Err(err);
            }
            _probe_guard = Some(ProbeGuard {
                flag: &self.probe_in_flight,
            });

            // Re-check epoch and cooldown after winning CAS.
            if self.connector.epoch() != start_epoch {
                return Err(err);
            }
            let recheck_until = self.failover_cooldown_until_ms.load(Ordering::Acquire);
            if recheck_until > 0 && self.elapsed_ms() < recheck_until {
                return Err(err);
            }

            err
        };

        self.pool.clear();

        for backoff in RETRY_BACKOFFS {
            std::thread::sleep(backoff);
            match self.connector.refresh_master_and_get_connection() {
                Ok(mut fresh_conn) => match f(&mut fresh_conn) {
                    Ok(val) => {
                        self.failover_cooldown_until_ms.store(0, Ordering::Release);
                        self.pool.release(fresh_conn);
                        return Ok(val);
                    }
                    Err(e) if is_failover_error(&e) => {
                        drop(fresh_conn);
                        self.pool.clear();
                        last_err = e.into();
                    }
                    Err(e) => {
                        self.failover_cooldown_until_ms.store(0, Ordering::Release);
                        return Err(e.into());
                    }
                },
                Err(e) => {
                    last_err = e;
                }
            }
        }

        // Enter short cooldown BEFORE ProbeGuard drops so concurrent workers degrade fast
        // to L1 instead of stalling behind repeated Sentinel retries while failover finishes.
        let until_ms = self
            .elapsed_ms()
            .saturating_add(FAILOVER_COOLDOWN.as_millis() as u64)
            .max(1);
        self.failover_cooldown_until_ms
            .store(until_ms, Ordering::Release);

        Err(last_err)
    }

    fn store_key(store_name: &str) -> String {
        format!("rb:store:{}", store_name)
    }

    fn ttl_key(store_name: &str) -> String {
        format!("rb:ttl:{}", store_name)
    }

    fn counter_key(counter_store: &str) -> String {
        format!("rb:counters:{}", counter_store)
    }

    fn kv_key(key: &str) -> String {
        format!("rb:kv:{}", key)
    }
}

impl ClusterBackend for RedisClusterBackend {
    fn hset_record(
        &self,
        store_name: &str,
        record_key: &str,
        value: &Map<String, Value>,
    ) -> anyhow::Result<()> {
        self.hset_record_with_ttl(store_name, record_key, value, None)
    }

    fn hset_record_with_ttl(
        &self,
        store_name: &str,
        record_key: &str,
        value: &Map<String, Value>,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<()> {
        let rkey = Self::store_key(store_name);
        let serialized = serde_json::to_string(value)?;

        self.with_conn(|conn| {
            if let Some(ttl) = ttl_secs {
                let expire_at = chrono::Utc::now().timestamp() as f64 + ttl as f64;
                let ttl_k = Self::ttl_key(store_name);
                let mut pipe = redis::pipe();
                pipe.atomic();
                pipe.hset(&rkey, record_key, &serialized);
                pipe.zadd(&ttl_k, record_key, expire_at);
                let () = pipe.query(conn)?;
            } else {
                let _: () = conn.hset(&rkey, record_key, &serialized)?;
            }

            let notification = json!({
                "op": "hset",
                "store": store_name,
                "key": record_key,
                "data": value,
            })
            .to_string();
            let _: () = conn.publish(PUBSUB_CHANNEL, notification)?;
            Ok(())
        })
    }

    fn evict_expired(&self, store_name: &str) -> anyhow::Result<Vec<String>> {
        let now = chrono::Utc::now().timestamp() as f64;
        let ttl_k = Self::ttl_key(store_name);
        let store_k = Self::store_key(store_name);

        self.with_conn(|conn| {
            // Run atomic Lua eviction to prevent race conditions if a key's TTL was renewed concurrently
            let script = redis::Script::new(
                r#"
                local expired = redis.call('ZRANGEBYSCORE', KEYS[2], '-inf', ARGV[1], 'LIMIT', 0, 1000)
                local evicted = {}
                for _, key in ipairs(expired) do
                    local score = tonumber(redis.call('ZSCORE', KEYS[2], key))
                    if score and score <= tonumber(ARGV[1]) then
                        redis.call('HDEL', KEYS[1], key)
                        redis.call('ZREM', KEYS[2], key)
                        table.insert(evicted, key)
                    end
                end
                return evicted
                "#,
            );
            let expired: Vec<String> = script.key(&store_k).key(&ttl_k).arg(now).invoke(conn)?;

            if !expired.is_empty() {
                let notification = json!({
                    "op": "evict",
                    "store": store_name,
                    "keys": expired,
                })
                .to_string();
                let _: () = conn.publish(PUBSUB_CHANNEL, notification)?;
            }
            Ok(expired)
        })
    }

    fn hdel_records(&self, store_name: &str, keys: &[String]) -> anyhow::Result<()> {
        if keys.is_empty() {
            return Ok(());
        }
        let rkey = Self::store_key(store_name);
        let ttl_k = Self::ttl_key(store_name);
        self.with_conn(|conn| {
            let mut pipe = redis::pipe();
            pipe.atomic();
            pipe.hdel(&rkey, keys);
            pipe.zrem(&ttl_k, keys);
            let () = pipe.query(conn)?;
            // Same "evict" op peers already handle: they drop the keys locally.
            let notification = json!({
                "op": "evict",
                "store": store_name,
                "keys": keys,
            })
            .to_string();
            let _: () = conn.publish(PUBSUB_CHANNEL, notification)?;
            Ok(())
        })
    }

    fn hgetall_store(
        &self,
        store_name: &str,
    ) -> anyhow::Result<HashMap<String, Map<String, Value>>> {
        let rkey = Self::store_key(store_name);
        self.with_conn(|conn| {
            let raw: HashMap<String, String> = conn.hgetall(&rkey)?;
            let mut out = HashMap::with_capacity(raw.len());
            for (k, v) in raw {
                if let Ok(parsed) = serde_json::from_str::<Map<String, Value>>(&v) {
                    out.insert(k, parsed);
                }
            }
            Ok(out)
        })
    }

    fn replace_store(
        &self,
        store_name: &str,
        records: &HashMap<String, Map<String, Value>>,
    ) -> anyhow::Result<()> {
        let rkey = Self::store_key(store_name);
        let serialized_records: Vec<(&String, String)> = records
            .iter()
            .map(|(k, v)| Ok((k, serde_json::to_string(v)?)))
            .collect::<anyhow::Result<Vec<_>>>()?;
        let notification = json!({
            "op": "replace",
            "store": store_name,
        })
        .to_string();

        self.with_conn(|conn| {
            let mut pipe = redis::pipe();
            pipe.atomic();
            pipe.del(&rkey);
            for (k, serialized) in &serialized_records {
                pipe.hset(&rkey, *k, serialized);
            }
            let () = pipe.query(conn)?;
            let _: () = conn.publish(PUBSUB_CHANNEL, &notification)?;
            Ok(())
        })
    }

    fn hincrby_counter(
        &self,
        counter_store: &str,
        datasource: &str,
        delta: i64,
    ) -> anyhow::Result<i64> {
        let rkey = Self::counter_key(counter_store);
        self.with_conn(|conn| {
            let new_val: i64 = conn.hincr(&rkey, datasource, delta)?;
            Ok(new_val)
        })
    }

    fn hget_counters(&self, counter_store: &str) -> anyhow::Result<HashMap<String, i64>> {
        let rkey = Self::counter_key(counter_store);
        self.with_conn(|conn| {
            let raw: HashMap<String, i64> = conn.hgetall(&rkey)?;
            Ok(raw)
        })
    }

    fn get_kv(&self, key: &str) -> anyhow::Result<Option<String>> {
        let rkey = Self::kv_key(key);
        self.with_conn(|conn| {
            let val: Option<String> = conn.get(&rkey)?;
            Ok(val)
        })
    }

    fn set_kv(&self, key: &str, value: &str, ttl_secs: Option<u64>) -> anyhow::Result<()> {
        let rkey = Self::kv_key(key);
        self.with_conn(|conn| {
            if let Some(ttl) = ttl_secs {
                let _: () = conn.set_ex(&rkey, value, ttl)?;
            } else {
                let _: () = conn.set(&rkey, value)?;
            }
            Ok(())
        })
    }

    fn set_kv_nx(&self, key: &str, value: &str, ttl_secs: u64) -> anyhow::Result<bool> {
        let rkey = Self::kv_key(key);
        self.with_conn(|conn| {
            let res: Option<String> = redis::cmd("SET")
                .arg(&rkey)
                .arg(value)
                .arg("NX")
                .arg("EX")
                .arg(ttl_secs)
                .query(conn)?;
            Ok(res.is_some())
        })
    }

    fn acquire_or_renew_leader_lock(
        &self,
        key: &str,
        node_name: &str,
        ttl_secs: u64,
    ) -> anyhow::Result<bool> {
        let rkey = Self::kv_key(key);
        self.with_conn(|conn| {
            let script = redis::Script::new(
                r#"
                local current = redis.call('get', KEYS[1])
                if current == false or current == ARGV[1] then
                    redis.call('set', KEYS[1], ARGV[1], 'EX', ARGV[2])
                    return 1
                else
                    return 0
                end
                "#,
            );
            let res: i64 = script.key(&rkey).arg(node_name).arg(ttl_secs).invoke(conn)?;
            Ok(res == 1)
        })
    }

    fn get_raw_kv(&self, key: &str) -> anyhow::Result<Option<String>> {
        self.with_conn(|conn| {
            let val: Option<String> = conn.get(key)?;
            Ok(val)
        })
    }

    fn set_raw_kv(&self, key: &str, value: &str, ttl_secs: Option<u64>) -> anyhow::Result<()> {
        self.with_conn(|conn| {
            if let Some(ttl) = ttl_secs {
                let _: () = conn.set_ex(key, value, ttl)?;
            } else {
                let _: () = conn.set(key, value)?;
            }
            Ok(())
        })
    }

    fn hmget_raw(&self, key: &str, fields: &[&str]) -> anyhow::Result<Vec<Option<String>>> {
        if fields.is_empty() {
            return Ok(Vec::new());
        }
        self.with_conn(|conn| {
            let values: Vec<Option<String>> =
                redis::cmd("HMGET").arg(key).arg(fields).query(conn)?;
            Ok(values)
        })
    }

    fn hset_raw(&self, key: &str, field: &str, value: &str) -> anyhow::Result<()> {
        self.with_conn(|conn| {
            let _: () = redis::cmd("HSET").arg(key).arg(field).arg(value).query(conn)?;
            Ok(())
        })
    }
}

type StorePartition = DashMap<String, Map<String, Value>>;
type StoreCluster = Arc<DashMap<String, StorePartition>>;

#[derive(Clone, Default)]
pub struct InMemoryClusterBackend {
    stores: StoreCluster,
    ttls: Arc<DashMap<String, DashMap<String, f64>>>,
    counters: Arc<DashMap<String, DashMap<String, i64>>>,
    kv: Arc<DashMap<String, String>>,
    kv_ttls: Arc<DashMap<String, f64>>,
    hashes: Arc<DashMap<String, DashMap<String, String>>>,
}

impl InMemoryClusterBackend {
    pub fn new() -> Self {
        Self {
            stores: Arc::new(DashMap::new()),
            ttls: Arc::new(DashMap::new()),
            counters: Arc::new(DashMap::new()),
            kv: Arc::new(DashMap::new()),
            kv_ttls: Arc::new(DashMap::new()),
            hashes: Arc::new(DashMap::new()),
        }
    }
}

impl ClusterBackend for InMemoryClusterBackend {
    fn hset_record(
        &self,
        store_name: &str,
        record_key: &str,
        value: &Map<String, Value>,
    ) -> anyhow::Result<()> {
        self.hset_record_with_ttl(store_name, record_key, value, None)
    }

    fn hset_record_with_ttl(
        &self,
        store_name: &str,
        record_key: &str,
        value: &Map<String, Value>,
        ttl_secs: Option<u64>,
    ) -> anyhow::Result<()> {
        let store = self
            .stores
            .entry(store_name.to_string())
            .or_default();
        store.insert(record_key.to_string(), value.clone());
        if let Some(ttl) = ttl_secs {
            let expire_at = chrono::Utc::now().timestamp() as f64 + ttl as f64;
            let tstore = self.ttls.entry(store_name.to_string()).or_default();
            tstore.insert(record_key.to_string(), expire_at);
        }
        Ok(())
    }

    fn evict_expired(&self, store_name: &str) -> anyhow::Result<Vec<String>> {
        let now = chrono::Utc::now().timestamp() as f64;
        let mut expired = Vec::new();
        if let Some(tstore) = self.ttls.get(store_name) {
            let candidates: Vec<String> = tstore
                .iter()
                .filter(|entry| *entry.value() <= now)
                .map(|entry| entry.key().clone())
                .collect();

            for k in candidates {
                if tstore.remove_if(&k, |_k, exp| *exp <= now).is_some() {
                    expired.push(k);
                }
            }
        }
        if let Some(store) = self.stores.get(store_name) {
            for k in &expired {
                store.remove(k);
            }
        }
        Ok(expired)
    }

    fn hdel_records(&self, store_name: &str, keys: &[String]) -> anyhow::Result<()> {
        if let Some(store) = self.stores.get(store_name) {
            for k in keys {
                store.remove(k);
            }
        }
        if let Some(tstore) = self.ttls.get(store_name) {
            for k in keys {
                tstore.remove(k);
            }
        }
        Ok(())
    }

    fn hgetall_store(
        &self,
        store_name: &str,
    ) -> anyhow::Result<HashMap<String, Map<String, Value>>> {
        let mut out = HashMap::new();
        if let Some(store) = self.stores.get(store_name) {
            for entry in store.iter() {
                out.insert(entry.key().clone(), entry.value().clone());
            }
        }
        Ok(out)
    }

    fn replace_store(
        &self,
        store_name: &str,
        records: &HashMap<String, Map<String, Value>>,
    ) -> anyhow::Result<()> {
        let new_map = DashMap::new();
        for (k, v) in records {
            new_map.insert(k.clone(), v.clone());
        }
        self.stores.insert(store_name.to_string(), new_map);
        Ok(())
    }

    fn hincrby_counter(
        &self,
        counter_store: &str,
        datasource: &str,
        delta: i64,
    ) -> anyhow::Result<i64> {
        let cstore = self
            .counters
            .entry(counter_store.to_string())
            .or_default();
        let mut entry = cstore.entry(datasource.to_string()).or_insert(0);
        *entry += delta;
        Ok(*entry)
    }

    fn hget_counters(&self, counter_store: &str) -> anyhow::Result<HashMap<String, i64>> {
        let mut out = HashMap::new();
        if let Some(cstore) = self.counters.get(counter_store) {
            for entry in cstore.iter() {
                out.insert(entry.key().clone(), *entry.value());
            }
        }
        Ok(out)
    }

    fn get_kv(&self, key: &str) -> anyhow::Result<Option<String>> {
        let now = chrono::Utc::now().timestamp() as f64;
        if let Some(exp) = self.kv_ttls.get(key) {
            if *exp <= now {
                self.kv.remove(key);
                self.kv_ttls.remove(key);
                return Ok(None);
            }
        }
        Ok(self.kv.get(key).map(|v| v.value().clone()))
    }

    fn set_kv(&self, key: &str, value: &str, ttl_secs: Option<u64>) -> anyhow::Result<()> {
        self.kv.insert(key.to_string(), value.to_string());
        if let Some(ttl) = ttl_secs {
            let expire_at = chrono::Utc::now().timestamp() as f64 + ttl as f64;
            self.kv_ttls.insert(key.to_string(), expire_at);
        } else {
            self.kv_ttls.remove(key);
        }
        Ok(())
    }

    fn set_kv_nx(&self, key: &str, value: &str, ttl_secs: u64) -> anyhow::Result<bool> {
        let now = chrono::Utc::now().timestamp() as f64;
        let expire_at = now + ttl_secs as f64;
        use dashmap::mapref::entry::Entry;
        match self.kv.entry(key.to_string()) {
            Entry::Vacant(e) => {
                e.insert(value.to_string());
                self.kv_ttls.insert(key.to_string(), expire_at);
                Ok(true)
            }
            Entry::Occupied(mut e) => {
                let is_expired = self.kv_ttls.get(key).map(|exp| *exp <= now).unwrap_or(false);
                if is_expired {
                    e.insert(value.to_string());
                    self.kv_ttls.insert(key.to_string(), expire_at);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn acquire_or_renew_leader_lock(
        &self,
        key: &str,
        node_name: &str,
        ttl_secs: u64,
    ) -> anyhow::Result<bool> {
        let now = chrono::Utc::now().timestamp() as f64;
        let expire_at = now + ttl_secs as f64;
        use dashmap::mapref::entry::Entry;
        match self.kv.entry(key.to_string()) {
            Entry::Vacant(e) => {
                e.insert(node_name.to_string());
                self.kv_ttls.insert(key.to_string(), expire_at);
                Ok(true)
            }
            Entry::Occupied(mut e) => {
                let is_expired = self.kv_ttls.get(key).map(|exp| *exp <= now).unwrap_or(false);
                if e.get() == node_name || is_expired {
                    e.insert(node_name.to_string());
                    self.kv_ttls.insert(key.to_string(), expire_at);
                    Ok(true)
                } else {
                    Ok(false)
                }
            }
        }
    }

    fn get_raw_kv(&self, key: &str) -> anyhow::Result<Option<String>> {
        Ok(self.kv.get(key).map(|v| v.value().clone()))
    }

    fn set_raw_kv(&self, key: &str, value: &str, _ttl_secs: Option<u64>) -> anyhow::Result<()> {
        self.kv.insert(key.to_string(), value.to_string());
        Ok(())
    }

    fn hmget_raw(&self, key: &str, fields: &[&str]) -> anyhow::Result<Vec<Option<String>>> {
        let hash = self.hashes.get(key);
        Ok(fields
            .iter()
            .map(|f| hash.as_ref().and_then(|h| h.get(*f).map(|v| v.value().clone())))
            .collect())
    }

    fn hset_raw(&self, key: &str, field: &str, value: &str) -> anyhow::Result<()> {
        self.hashes
            .entry(key.to_string())
            .or_default()
            .insert(field.to_string(), value.to_string());
        Ok(())
    }
}

fn is_valid_store_name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
}

pub fn process_pubsub_payload(state: &crate::state::StateStore, payload: &str) {
    let val: Value = match serde_json::from_str(payload) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("Warning: invalid pubsub JSON payload: {} ({})", e, payload);
            return;
        }
    };
    let op = val.get("op").and_then(|v| v.as_str());
    let store = val.get("store").and_then(|v| v.as_str());
    match (op, store) {
        (Some("hset"), Some(s)) if is_valid_store_name(s) => {
            if let (Some(key), Some(data)) = (
                val.get("key").and_then(|v| v.as_str()),
                val.get("data").and_then(|v| v.as_object()),
            ) {
                state.put_record_local(s, key, data.clone());
            }
        }
        (Some("replace"), Some(s)) if is_valid_store_name(s) => {
            if let Err(e) = state.sync_store_from_backend(s) {
                eprintln!("Warning: failed to sync store '{}' from backend: {}", s, e);
            }
        }
        (Some("evict"), Some(s)) if is_valid_store_name(s) => {
            if let Some(keys) = val.get("keys").and_then(|v| v.as_array()) {
                for k in keys {
                    if let Some(key_str) = k.as_str() {
                        state.remove_record_local(s, key_str);
                    }
                }
            }
        }
        _ => {
            eprintln!(
                "Warning: ignored unrecognized or invalid pubsub message: {}",
                payload
            );
        }
    }
}

pub fn spawn_redis_pubsub_task(
    connector: Arc<RedisConnector>,
    state: Arc<crate::state::StateStore>,
    shutdown_rx: tokio::sync::watch::Receiver<bool>,
) {
    tokio::task::spawn_blocking(move || {
        while !*shutdown_rx.borrow() {
            let subscribed_epoch = connector.epoch();
            let mut conn = match connector.get_connection() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!(
                        "Failed to connect to Redis ({}) for pubsub sync: {}. Retrying in 2s...",
                        connector.describe(),
                        e
                    );
                    let _ = connector.refresh_master();
                    std::thread::sleep(std::time::Duration::from_secs(2));
                    continue;
                }
            };
            let _ = conn.set_read_timeout(Some(std::time::Duration::from_millis(500)));

            let mut pubsub = conn.as_pubsub();
            if let Err(e) = pubsub.subscribe(PUBSUB_CHANNEL) {
                eprintln!(
                    "Failed to subscribe to {} on {}: {}. Retrying in 2s...",
                    PUBSUB_CHANNEL,
                    connector.describe(),
                    e
                );
                let _ = connector.refresh_master();
                std::thread::sleep(std::time::Duration::from_secs(2));
                continue;
            }

            while !*shutdown_rx.borrow() {
                match pubsub.get_message() {
                    Ok(msg) => {
                        let payload: String = match msg.get_payload() {
                            Ok(p) => p,
                            Err(_) => continue,
                        };
                        process_pubsub_payload(&state, &payload);
                    }
                    Err(ref e) if e.is_timeout() => {
                        if connector.epoch() != subscribed_epoch {
                            eprintln!(
                                "Redis master changed on {}; reconnecting pubsub listener...",
                                connector.describe()
                            );
                            break;
                        }
                        continue;
                    }
                    Err(e) => {
                        eprintln!(
                            "Redis pubsub disconnected from {} ({}). Reconnecting...",
                            connector.describe(),
                            e
                        );
                        let _ = connector.refresh_master();
                        std::thread::sleep(std::time::Duration::from_secs(1));
                        break;
                    }
                }
            }
        }
    });
}
