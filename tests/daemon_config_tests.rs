use redborder_vortex::config::daemon_config::RedisConnectionTarget;
use redborder_vortex::config::DaemonConfig;
use std::fs;
use std::path::PathBuf;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn test_daemon_config_yaml_parsing_and_redis_url_auth() {
    let test_path = PathBuf::from("/tmp/test_vortex_cfg.yml");
    fs::write(
        &test_path,
        r#"
path.settings: "/etc/logstash"
pipelines.yml: "/etc/logstash/pipelines.yml"
ipc.socket: "/run/redborder-vortex/redborder-vortex.sock"
redis.url: "redis://redis.service:26379"
redis.password: "supersecretredis"
postgres.host: "master.postgresql.service"
postgres.port: 5432
postgres.database: "redborder"
postgres.user: "redborder"
postgres.password: "secretpg"
"#,
    )
    .unwrap();

    let cfg = DaemonConfig::load_from_file(&test_path).expect("Should parse YAML config");
    let _ = fs::remove_file(&test_path);

    assert_eq!(cfg.path_settings.as_deref(), Some("/etc/logstash"));
    assert_eq!(
        cfg.ipc_socket.as_deref(),
        Some("/run/redborder-vortex/redborder-vortex.sock")
    );
    assert_eq!(cfg.redis_url.as_deref(), Some("redis://redis.service:26379"));
    assert_eq!(cfg.redis_password.as_deref(), Some("supersecretredis"));
    assert_eq!(cfg.postgres_host.as_deref(), Some("master.postgresql.service"));
    assert_eq!(cfg.postgres_port, Some(5432));
    assert_eq!(cfg.postgres_database.as_deref(), Some("redborder"));
    assert_eq!(cfg.postgres_user.as_deref(), Some("redborder"));
    assert_eq!(cfg.postgres_password.as_deref(), Some("secretpg"));

    let full_url = cfg.full_redis_url().unwrap();
    assert_eq!(
        full_url,
        "redis://:supersecretredis@redis.service:26379"
    );
}

#[test]
fn test_daemon_config_already_embedded_password() {
    let test_path = PathBuf::from("/tmp/test_vortex_cfg2.yml");
    fs::write(
        &test_path,
        r#"
redis.url: "redis://:existingpass@redis.service:26379"
redis.password: "overrideignored"
"#,
    )
    .unwrap();

    let cfg = DaemonConfig::load_from_file(&test_path).expect("Should parse YAML config");
    let _ = fs::remove_file(&test_path);

    let full_url = cfg.full_redis_url().unwrap();
    assert_eq!(full_url, "redis://:existingpass@redis.service:26379");
}

#[test]
fn test_state_store_redis_eager_connection_failure() {
    // Attempting to connect to an unused port should fail eagerly
    let res = redborder_vortex::state::StateStore::new_with_redis("redis://127.0.0.1:1");
    assert!(res.is_err(), "Should eagerly fail connection to unreachable Redis");
}

#[test]
fn test_daemon_config_password_special_characters_encoded() {
    let test_path = PathBuf::from("/tmp/test_vortex_cfg3.yml");
    fs::write(
        &test_path,
        r#"
redis.url: "redis://redis.service:26379"
redis.password: "p@ss:w/rd%123"
"#,
    )
    .unwrap();

    let cfg = DaemonConfig::load_from_file(&test_path).expect("Should parse YAML config");
    let _ = fs::remove_file(&test_path);

    let full_url = cfg.full_redis_url().unwrap();
    assert_eq!(
        full_url,
        "redis://:p%40ss%3Aw%2Frd%25123@redis.service:26379"
    );
}

#[test]
fn test_daemon_config_nmsp_triangulation_parsing() {
    let test_path = PathBuf::from("/tmp/test_vortex_cfg_nmsp.yml");
    fs::write(
        &test_path,
        r#"
nmsp.triangulation: true
nmsp.triangulation_min_aps: 3
"#,
    )
    .unwrap();

    let cfg = DaemonConfig::load_from_file(&test_path).expect("Should parse YAML config");
    let _ = fs::remove_file(&test_path);

    assert_eq!(cfg.nmsp_triangulation, Some(true));
    assert_eq!(cfg.nmsp_triangulation_min_aps, Some(3));
}

#[test]
fn test_daemon_config_merge_preserves_base_credentials_when_overlay_lacks_them() {
    let mut base = DaemonConfig {
        redis_url: Some("redis://redis.cluster:26379".to_string()),
        redis_password: Some("secret123".to_string()),
        postgres_host: Some("master.postgresql.service".to_string()),
        postgres_port: Some(5432),
        postgres_database: Some("redborder".to_string()),
        postgres_user: Some("redborder".to_string()),
        postgres_password: Some("pgpass".to_string()),
        nmsp_triangulation: Some(true),
        nmsp_triangulation_min_aps: Some(2),
        ..Default::default()
    };

    let overlay = DaemonConfig {
        path_settings: Some("/etc/logstash".to_string()),
        pipelines_yml: Some("/etc/logstash/pipelines.yml".to_string()),
        nmsp_triangulation_min_aps: Some(4), // explicit override
        ..Default::default()
    };

    base.merge(overlay);

    // Overlay values applied
    assert_eq!(base.path_settings.as_deref(), Some("/etc/logstash"));
    assert_eq!(base.pipelines_yml.as_deref(), Some("/etc/logstash/pipelines.yml"));
    assert_eq!(base.nmsp_triangulation_min_aps, Some(4));

    // Base values preserved
    assert_eq!(base.redis_url.as_deref(), Some("redis://redis.cluster:26379"));
    assert_eq!(base.redis_password.as_deref(), Some("secret123"));
    assert_eq!(base.postgres_host.as_deref(), Some("master.postgresql.service"));
    assert_eq!(base.postgres_database.as_deref(), Some("redborder"));
    assert_eq!(base.postgres_user.as_deref(), Some("redborder"));
    assert_eq!(base.postgres_password.as_deref(), Some("pgpass"));
    assert_eq!(base.nmsp_triangulation, Some(true));
}

#[test]
fn test_daemon_config_resolve_merges_system_config_and_settings_dir() {
    use std::fs;
    let pid = std::process::id();
    let temp_base_dir = PathBuf::from(format!("/tmp/test_vortex_base_dir_{}", pid));
    let temp_settings_dir = PathBuf::from(format!("/tmp/test_vortex_settings_dir_{}", pid));

    let _ = fs::create_dir_all(&temp_base_dir);
    let _ = fs::create_dir_all(&temp_settings_dir);

    // Base system config has DB and redis
    fs::write(
        temp_base_dir.join("config.yml"),
        r#"
redis.url: "redis://cluster:26379"
redis.password: "clusterpass"
postgres.host: "pg.cluster"
postgres.database: "redborder"
nmsp.triangulation: true
"#,
    )
    .unwrap();

    // Logstash settings dir only has logstash pipelines
    fs::write(
        temp_settings_dir.join("logstash.yml"),
        r#"
pipeline.workers: 4
path.settings: "/etc/logstash"
"#,
    )
    .unwrap();

    let resolved = DaemonConfig::resolve(&temp_settings_dir, &temp_base_dir)
        .expect("Should resolve merged config");

    assert_eq!(resolved.redis_url.as_deref(), Some("redis://cluster:26379"));
    assert_eq!(resolved.redis_password.as_deref(), Some("clusterpass"));
    assert_eq!(resolved.postgres_host.as_deref(), Some("pg.cluster"));
    assert_eq!(resolved.postgres_database.as_deref(), Some("redborder"));
    assert_eq!(resolved.nmsp_triangulation, Some(true));
    assert_eq!(resolved.path_settings.as_deref(), Some("/etc/logstash"));

    // Explicit file should NOT inherit base system config
    let standalone_file = temp_settings_dir.join("standalone.yml");
    fs::write(
        &standalone_file,
        r#"
path.settings: "/opt/custom"
nmsp.triangulation: false
"#,
    )
    .unwrap();

    let resolved_standalone = DaemonConfig::resolve(&standalone_file, &temp_base_dir)
        .expect("Should resolve standalone config");
    assert_eq!(resolved_standalone.path_settings.as_deref(), Some("/opt/custom"));
    assert_eq!(resolved_standalone.redis_url, None, "Standalone file must not inherit base Redis");
    assert_eq!(resolved_standalone.postgres_host, None, "Standalone file must not inherit base PG");
    assert_eq!(resolved_standalone.nmsp_triangulation, Some(false));

    // Redis URL change in overlay without password drops base password
    let mut base_with_pass = DaemonConfig {
        redis_url: Some("redis://old.host:26379".to_string()),
        redis_password: Some("old_secret".to_string()),
        ..Default::default()
    };
    let overlay_new_host = DaemonConfig {
        redis_url: Some("redis://new.host:26379".to_string()),
        ..Default::default()
    };
    base_with_pass.merge(overlay_new_host);
    assert_eq!(base_with_pass.redis_url.as_deref(), Some("redis://new.host:26379"));
    assert_eq!(base_with_pass.redis_password, None, "Password must not leak to new endpoint");

    let _ = fs::remove_dir_all(&temp_base_dir);
    let _ = fs::remove_dir_all(&temp_settings_dir);
}

#[test]
fn test_daemon_config_redis_url_env_var_fallback() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let cfg = DaemonConfig {
        redis_url: Some("redis://redis.service:26379".to_string()),
        redis_password: None,
        ..Default::default()
    };

    // When no env var is set, plain URL is returned
    std::env::remove_var("REDIS_PASSWORD");
    assert_eq!(cfg.full_redis_url(), Some("redis://redis.service:26379".to_string()));

    // When REDIS_PASSWORD env var is set, it is injected into the URL
    std::env::set_var("REDIS_PASSWORD", "envsecret123");
    assert_eq!(
        cfg.full_redis_url(),
        Some("redis://:envsecret123@redis.service:26379".to_string())
    );
    std::env::remove_var("REDIS_PASSWORD");
}

#[test]
fn test_daemon_config_sentinel_yaml_parsing_and_env_password() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("REDIS_PASSWORD");

    let pid = std::process::id();
    let test_path = PathBuf::from(format!("/tmp/test_vortex_sentinel_cfg_{}.yml", pid));
    fs::write(
        &test_path,
        r#"
redis.sentinel.nodes:
  - "redis://sentinel1.service:26380"
  - "sentinel2.service:26380"
redis.sentinel.master: "rb-master"
redis.sentinel.password: "sent@pass:1"
redis.url: "redis://redis.service:26379"
redis.password: "datapass"
"#,
    )
    .unwrap();

    let cfg = DaemonConfig::load_from_file(&test_path).expect("Should parse Sentinel YAML config");
    let _ = fs::remove_file(&test_path);

    assert_eq!(
        cfg.redis_sentinel_nodes,
        Some(vec![
            "redis://sentinel1.service:26380".to_string(),
            "sentinel2.service:26380".to_string(),
        ])
    );
    assert_eq!(cfg.redis_sentinel_master.as_deref(), Some("rb-master"));
    assert_eq!(cfg.redis_sentinel_password.as_deref(), Some("sent@pass:1"));

    assert_eq!(
        cfg.redis_connection_target(),
        Some(RedisConnectionTarget::Sentinel {
            nodes: vec![
                "redis://:sent%40pass%3A1@sentinel1.service:26380".to_string(),
                "redis://:sent%40pass%3A1@sentinel2.service:26380".to_string(),
            ],
            master_name: "rb-master".to_string(),
            password: Some("datapass".to_string()),
            sentinel_password: Some("sent@pass:1".to_string()),
            fallback_url: Some("redis://:datapass@redis.service:26379".to_string()),
        })
    );

    // REDIS_PASSWORD env var fallback when redis.password is omitted
    let env_cfg = DaemonConfig {
        redis_sentinel_nodes: Some(vec!["sentinel1.service:26380".to_string()]),
        redis_url: Some("redis://redis.service:26379".to_string()),
        ..Default::default()
    };
    std::env::set_var("REDIS_PASSWORD", "envdatapass");
    let target = env_cfg.redis_connection_target();
    std::env::remove_var("REDIS_PASSWORD");

    assert_eq!(
        target,
        Some(RedisConnectionTarget::Sentinel {
            nodes: vec!["redis://sentinel1.service:26380".to_string()],
            master_name: "mymaster".to_string(),
            password: Some("envdatapass".to_string()),
            sentinel_password: None,
            fallback_url: Some("redis://:envdatapass@redis.service:26379".to_string()),
        })
    );
}

#[test]
fn test_daemon_config_sentinel_defaults_and_node_normalization() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("REDIS_PASSWORD");

    let cfg = DaemonConfig {
        redis_sentinel_nodes: Some(vec![
            "  10.0.0.1:26380  ".to_string(),
            "".to_string(),
            "   ".to_string(),
            "rediss://10.0.0.2:26380".to_string(),
            "redis://:already@10.0.0.3:26380".to_string(),
        ]),
        redis_sentinel_master: Some("   ".to_string()),
        redis_sentinel_password: Some("p/w%2".to_string()),
        ..Default::default()
    };

    assert_eq!(
        cfg.redis_connection_target(),
        Some(RedisConnectionTarget::Sentinel {
            nodes: vec![
                "redis://:p%2Fw%252@10.0.0.1:26380".to_string(),
                "rediss://:p%2Fw%252@10.0.0.2:26380".to_string(),
                "redis://:already@10.0.0.3:26380".to_string(),
            ],
            master_name: "mymaster".to_string(),
            password: None,
            sentinel_password: Some("p/w%2".to_string()),
            fallback_url: None,
        })
    );
}

#[test]
fn test_daemon_config_connection_target_modes() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("REDIS_PASSWORD");

    // Empty sentinel nodes falls back to Standalone
    let standalone_empty_sentinel = DaemonConfig {
        redis_sentinel_nodes: Some(vec![]),
        redis_url: Some("redis://127.0.0.1:26379".to_string()),
        ..Default::default()
    };
    assert_eq!(
        standalone_empty_sentinel.redis_connection_target(),
        Some(RedisConnectionTarget::Standalone {
            url: "redis://127.0.0.1:26379".to_string(),
        })
    );

    // Absent sentinel nodes with redis.url -> Standalone
    let standalone = DaemonConfig {
        redis_url: Some("redis://127.0.0.1:26379".to_string()),
        redis_password: Some("pw".to_string()),
        ..Default::default()
    };
    assert_eq!(
        standalone.redis_connection_target(),
        Some(RedisConnectionTarget::Standalone {
            url: "redis://:pw@127.0.0.1:26379".to_string(),
        })
    );

    // Neither set -> None
    let empty = DaemonConfig::default();
    assert_eq!(empty.redis_connection_target(), None);
}

#[test]
fn test_daemon_config_merge_sentinel_fields() {
    let mut base = DaemonConfig {
        redis_sentinel_nodes: Some(vec!["redis://s1:26380".to_string()]),
        redis_sentinel_master: Some("mymaster".to_string()),
        redis_sentinel_password: Some("sentpw".to_string()),
        redis_url: Some("redis://redis.service:26379".to_string()),
        redis_password: Some("datapw".to_string()),
        ..Default::default()
    };

    // Overlay without Redis endpoint overrides preserves passwords & sentinel config
    let overlay_non_redis = DaemonConfig {
        path_settings: Some("/etc/logstash".to_string()),
        redis_sentinel_master: Some("custom-master".to_string()),
        ..Default::default()
    };
    base.merge(overlay_non_redis);
    assert_eq!(
        base.redis_sentinel_nodes,
        Some(vec!["redis://s1:26380".to_string()])
    );
    assert_eq!(base.redis_sentinel_master.as_deref(), Some("custom-master"));
    assert_eq!(base.redis_sentinel_password.as_deref(), Some("sentpw"));
    assert_eq!(base.redis_password.as_deref(), Some("datapw"));

    // Overlay overriding sentinel nodes and sentinel password updates them
    let overlay_sentinel = DaemonConfig {
        redis_sentinel_nodes: Some(vec!["redis://s2:26380".to_string()]),
        redis_sentinel_password: Some("newsentpw".to_string()),
        redis_password: Some("newdatapw".to_string()),
        ..Default::default()
    };
    base.merge(overlay_sentinel);
    assert_eq!(
        base.redis_sentinel_nodes,
        Some(vec!["redis://s2:26380".to_string()])
    );
    assert_eq!(base.redis_sentinel_password.as_deref(), Some("newsentpw"));
    assert_eq!(base.redis_password.as_deref(), Some("newdatapw"));
    assert_eq!(
        base.redis_url, None,
        "Overriding sentinel nodes without redis.url must clear stale base redis.url"
    );
}

#[test]
fn test_daemon_config_merge_redis_endpoint_switching_and_blank_sentinel_nodes() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    std::env::remove_var("REDIS_PASSWORD");

    // (a) Overlay with only redis.url clears base Sentinel nodes and resolves to Standalone
    let mut base_sentinel = DaemonConfig {
        redis_sentinel_nodes: Some(vec!["redis://redis.service:26380".to_string()]),
        redis_sentinel_master: Some("mymaster".to_string()),
        redis_sentinel_password: Some("sentpw".to_string()),
        redis_url: Some("redis://redis.service:26379".to_string()),
        redis_password: Some("datapw".to_string()),
        ..Default::default()
    };
    base_sentinel.merge(DaemonConfig {
        redis_url: Some("redis://standalone.local:6379".to_string()),
        ..Default::default()
    });
    assert_eq!(base_sentinel.redis_sentinel_nodes, None);
    assert_eq!(base_sentinel.redis_sentinel_password, None);
    assert_eq!(base_sentinel.redis_password, None);
    assert_eq!(
        base_sentinel.redis_connection_target(),
        Some(RedisConnectionTarget::Standalone {
            url: "redis://standalone.local:6379".to_string(),
        })
    );

    // (b) Overlay with only non-empty redis.sentinel.nodes clears base redis.url (fallback_url == None)
    let mut base_url = DaemonConfig {
        redis_url: Some("redis://old-standalone:26379".to_string()),
        redis_password: Some("oldpw".to_string()),
        ..Default::default()
    };
    base_url.merge(DaemonConfig {
        redis_sentinel_nodes: Some(vec!["sentinel-new:26380".to_string()]),
        ..Default::default()
    });
    assert_eq!(base_url.redis_url, None);
    assert_eq!(base_url.redis_password, None);
    assert_eq!(
        base_url.redis_connection_target(),
        Some(RedisConnectionTarget::Sentinel {
            nodes: vec!["redis://sentinel-new:26380".to_string()],
            master_name: "mymaster".to_string(),
            password: None,
            sentinel_password: None,
            fallback_url: None,
        })
    );

    // (c) Overlay with blank-only redis.sentinel.nodes preserves base redis_url and redis_password
    let mut base_with_creds = DaemonConfig {
        redis_sentinel_nodes: Some(vec!["redis://s1:26380".to_string()]),
        redis_sentinel_password: Some("sentpw".to_string()),
        redis_url: Some("redis://redis.service:26379".to_string()),
        redis_password: Some("keeppw".to_string()),
        ..Default::default()
    };
    base_with_creds.merge(DaemonConfig {
        redis_sentinel_nodes: Some(vec!["  ".to_string(), "".to_string()]),
        ..Default::default()
    });
    assert_eq!(
        base_with_creds.redis_url.as_deref(),
        Some("redis://redis.service:26379")
    );
    assert_eq!(base_with_creds.redis_password.as_deref(), Some("keeppw"));
    assert_eq!(
        base_with_creds.redis_sentinel_password.as_deref(),
        Some("sentpw")
    );
    assert_eq!(
        base_with_creds.redis_connection_target(),
        Some(RedisConnectionTarget::Standalone {
            url: "redis://:keeppw@redis.service:26379".to_string(),
        })
    );
}

#[test]
fn test_daemon_config_kafka_message_timeout_ms_parsing_and_merge() {
    let dir = std::env::temp_dir().join(format!(
        "vortex_kafka_timeout_test_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let cfg_path = dir.join("vortex.yml");
    fs::write(
        &cfg_path,
        r#"
kafka.message_timeout_ms: 120000
kafka.auto_key_mac_topics:
  - rb_location
"#,
    )
    .unwrap();

    let loaded = DaemonConfig::load_from_file(&cfg_path).unwrap();
    assert_eq!(loaded.kafka_message_timeout_ms, Some(120_000));

    let mut base = DaemonConfig {
        kafka_message_timeout_ms: Some(60_000),
        ..Default::default()
    };
    base.merge(DaemonConfig::default());
    assert_eq!(
        base.kafka_message_timeout_ms,
        Some(60_000),
        "Merge with None must preserve base kafka.message_timeout_ms"
    );

    base.merge(DaemonConfig {
        kafka_message_timeout_ms: Some(90_000),
        ..Default::default()
    });
    assert_eq!(base.kafka_message_timeout_ms, Some(90_000));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn test_daemon_config_status_http() {
    let cfg: DaemonConfig = serde_yaml::from_str("status.http: \"0.0.0.0:8479\"\n").unwrap();
    assert_eq!(cfg.status_http.as_deref(), Some("0.0.0.0:8479"));
    let cfg: DaemonConfig = serde_yaml::from_str("ipc.socket: \"/run/x.sock\"\n").unwrap();
    assert_eq!(cfg.status_http, None);

    let mut base: DaemonConfig = serde_yaml::from_str("status.http: \"0.0.0.0:8479\"\n").unwrap();
    base.merge(serde_yaml::from_str("ipc.socket: \"/run/x.sock\"\n").unwrap());
    assert_eq!(base.status_http.as_deref(), Some("0.0.0.0:8479"));
}
