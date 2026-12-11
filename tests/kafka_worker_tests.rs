use redborder_vortex::config::ast::{ConfigValue, PluginBlock};
use redborder_vortex::inputs::kafka::KafkaConsumerConfig;
use redborder_vortex::outputs::kafka::{
    KafkaProducerConfig, DEFAULT_KAFKA_MESSAGE_TIMEOUT_MS, MAX_KAFKA_MESSAGE_TIMEOUT_MS,
};
use redborder_vortex::outputs::KafkaOutput;
use std::sync::Mutex;

static ENV_LOCK: Mutex<()> = Mutex::new(());

struct EnvReset(&'static str);
impl Drop for EnvReset {
    fn drop(&mut self) {
        std::env::remove_var(self.0);
    }
}

#[test]
fn test_kafka_consumer_config_from_ast() {
    let block = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            (
                "topics".to_string(),
                ConfigValue::Array(vec![
                    ConfigValue::String("rb_flow".to_string()),
                    ConfigValue::String("rb_sflow".to_string()),
                ]),
            ),
            (
                "bootstrap_servers".to_string(),
                ConfigValue::String("10.1.33.160:9092".to_string()),
            ),
            (
                "group_id".to_string(),
                ConfigValue::String("vortex-netflow-group".to_string()),
            ),
            (
                "decorate_events".to_string(),
                ConfigValue::Bool(true),
            ),
        ],
    };

    let consumer_cfg = KafkaConsumerConfig::from_plugin_block(&block, "netflow");
    assert_eq!(consumer_cfg.topics, vec!["rb_flow", "rb_sflow"]);
    assert_eq!(consumer_cfg.bootstrap_servers, "10.1.33.160:9092");
    assert_eq!(consumer_cfg.group_id, "vortex-netflow-group");
    assert!(consumer_cfg.decorate_events);

    let client_config = consumer_cfg.to_client_config();
    assert_eq!(
        client_config.get("bootstrap.servers"),
        Some("10.1.33.160:9092")
    );
    assert_eq!(
        client_config.get("group.id"),
        Some("vortex-netflow-group")
    );
    assert_eq!(client_config.get("enable.auto.commit"), Some("true"));
}

#[test]
fn test_kafka_producer_config_from_ast() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _reset_timeout = EnvReset("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS");
    let _reset_topics = EnvReset("VORTEX_KAFKA_AUTO_KEY_MAC_TOPICS");
    std::env::remove_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS");
    std::env::remove_var("VORTEX_KAFKA_AUTO_KEY_MAC_TOPICS");
    let block = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            (
                "topic_id".to_string(),
                ConfigValue::String("rb_flow_post".to_string()),
            ),
            (
                "bootstrap_servers".to_string(),
                ConfigValue::String("10.1.33.160:9092".to_string()),
            ),
            (
                "client_id".to_string(),
                ConfigValue::String("vortex-producer-01".to_string()),
            ),
        ],
    };

    let prod_cfg = KafkaProducerConfig::from_plugin_block(&block);
    assert_eq!(prod_cfg.topic_id, "rb_flow_post");
    assert_eq!(prod_cfg.bootstrap_servers, "10.1.33.160:9092");
    assert_eq!(prod_cfg.client_id, Some("vortex-producer-01".to_string()));

    let client_config = prod_cfg.to_client_config();
    assert_eq!(
        client_config.get("bootstrap.servers"),
        Some("10.1.33.160:9092")
    );
    assert_eq!(client_config.get("client.id"), Some("vortex-producer-01"));
    assert_eq!(client_config.get("compression.type"), Some("lz4"));
    assert_eq!(client_config.get("message.timeout.ms"), Some("60000"));
}

#[test]
fn test_kafka_producer_message_key_and_auto_partitioning() {
    use redborder_vortex::event::Event;

    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _reset_topics = EnvReset("VORTEX_KAFKA_AUTO_KEY_MAC_TOPICS");
    let _reset_timeout = EnvReset("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS");
    std::env::remove_var("VORTEX_KAFKA_AUTO_KEY_MAC_TOPICS");
    std::env::remove_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS");

    // 1. Explicit message_key interpolation
    let block_explicit = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            ("topic_id".to_string(), ConfigValue::String("rb_custom".to_string())),
            ("message_key".to_string(), ConfigValue::String("%{client_mac}".to_string())),
        ],
    };
    let cfg_explicit = KafkaProducerConfig::from_plugin_block(&block_explicit);
    assert_eq!(cfg_explicit.message_key, Some("%{client_mac}".to_string()));

    let mut ev1 = Event::new();
    ev1.set("client_mac", "aa:bb:cc:11:22:33");
    assert_eq!(
        cfg_explicit.determine_message_key(&ev1),
        Some("aa:bb:cc:11:22:33".to_string())
    );

    // 2. Auto-keying for rb_location intermediate topic (zero-config Chef support)
    let block_location = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            ("topic_id".to_string(), ConfigValue::String("rb_location".to_string())),
        ],
    };
    let cfg_location = KafkaProducerConfig::from_plugin_block(&block_location);
    assert_eq!(cfg_location.message_key, None);

    let mut ev_loc = Event::new();
    ev_loc.set("client_mac", "de:ad:be:ef:00:01");
    ev_loc.set("sensor_name", "ap-floor-1");
    assert_eq!(
        cfg_location.determine_message_key(&ev_loc),
        Some("de:ad:be:ef:00:01".to_string())
    );

    // 3. Auto-keying for rb_mobility intermediate topic
    let block_mobility = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            ("topic_id".to_string(), ConfigValue::String("rb_mobility".to_string())),
        ],
    };
    let cfg_mobility = KafkaProducerConfig::from_plugin_block(&block_mobility);
    assert_eq!(
        cfg_mobility.determine_message_key(&ev_loc),
        Some("de:ad:be:ef:00:01".to_string())
    );

    // 4. Other topics without message_key do NOT auto-key unless metadata present
    let block_flow = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            ("topic_id".to_string(), ConfigValue::String("rb_flow".to_string())),
        ],
    };
    let cfg_flow = KafkaProducerConfig::from_plugin_block(&block_flow);
    assert_eq!(cfg_flow.determine_message_key(&ev_loc), None);

    // 5. Metadata key override
    let mut ev_meta = Event::new();
    ev_meta.set("[@metadata][kafka_key]", "meta-key-123");
    assert_eq!(
        cfg_flow.determine_message_key(&ev_meta),
        Some("meta-key-123".to_string())
    );

    // 6. Configurable auto_key_topics and auto_key_field in plugin block (no hardcoding)
    let block_custom = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            ("topic_id".to_string(), ConfigValue::String("tenant_loc_stream".to_string())),
            (
                "auto_key_topics".to_string(),
                ConfigValue::Array(vec![
                    ConfigValue::String("tenant_loc_stream".to_string()),
                    ConfigValue::String("tenant_mob_stream".to_string()),
                ]),
            ),
            ("auto_key_field".to_string(), ConfigValue::String("device_mac".to_string())),
        ],
    };
    let cfg_custom = KafkaProducerConfig::from_plugin_block(&block_custom);
    assert_eq!(
        cfg_custom.auto_key_topics,
        vec!["tenant_loc_stream", "tenant_mob_stream"]
    );
    assert_eq!(cfg_custom.auto_key_field, Some("device_mac".to_string()));

    let mut ev_custom = Event::new();
    ev_custom.set("device_mac", "11:22:33:44:55:66");
    assert_eq!(
        cfg_custom.determine_message_key(&ev_custom),
        Some("11:22:33:44:55:66".to_string())
    );

    // 7. Environment variable override
    std::env::set_var("VORTEX_KAFKA_AUTO_KEY_MAC_TOPICS", "env_topic_1,env_topic_2");
    let block_env = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            ("topic_id".to_string(), ConfigValue::String("env_topic_1".to_string())),
        ],
    };
    let cfg_env = KafkaProducerConfig::from_plugin_block(&block_env);
    assert_eq!(cfg_env.auto_key_topics, vec!["env_topic_1", "env_topic_2"]);
    let mut ev_env = Event::new();
    ev_env.set("client_mac", "ff:ee:dd:cc:bb:aa");
    assert_eq!(
        cfg_env.determine_message_key(&ev_env),
        Some("ff:ee:dd:cc:bb:aa".to_string())
    );
}

#[test]
fn test_kafka_producer_message_timeout_config_and_env() {
    let _guard = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let _reset = EnvReset("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS");
    let _reset_topics = EnvReset("VORTEX_KAFKA_AUTO_KEY_MAC_TOPICS");
    std::env::remove_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS");
    std::env::remove_var("VORTEX_KAFKA_AUTO_KEY_MAC_TOPICS");

    // 1. Default is 60000 ms
    let block_default = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![(
            "topic_id".to_string(),
            ConfigValue::String("rb_flow_post".to_string()),
        )],
    };
    let cfg_default = KafkaProducerConfig::from_plugin_block(&block_default);
    assert_eq!(cfg_default.message_timeout_ms, DEFAULT_KAFKA_MESSAGE_TIMEOUT_MS);
    assert_eq!(cfg_default.message_timeout_ms, 60_000);
    assert_eq!(
        cfg_default.to_client_config().get("message.timeout.ms"),
        Some("60000")
    );
    let out_default = KafkaOutput::from_plugin_block(&block_default).unwrap();
    assert_eq!(out_default.message_timeout_ms, 60_000);

    // 2. Environment variable override (from vortex.yml kafka.message_timeout_ms)
    std::env::set_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS", "90000");
    let cfg_env = KafkaProducerConfig::from_plugin_block(&block_default);
    assert_eq!(cfg_env.message_timeout_ms, 90_000);
    assert_eq!(
        cfg_env.to_client_config().get("message.timeout.ms"),
        Some("90000")
    );
    let out_env = KafkaOutput::from_plugin_block(&block_default).unwrap();
    assert_eq!(out_env.message_timeout_ms, 90_000);

    // 3. Per-block integer setting overrides env var
    let block_int = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            (
                "topic_id".to_string(),
                ConfigValue::String("rb_flow_post".to_string()),
            ),
            ("message_timeout_ms".to_string(), ConfigValue::Integer(120_000)),
        ],
    };
    let cfg_int = KafkaProducerConfig::from_plugin_block(&block_int);
    assert_eq!(cfg_int.message_timeout_ms, 120_000);
    assert_eq!(
        cfg_int.to_client_config().get("message.timeout.ms"),
        Some("120000")
    );
    let out_int = KafkaOutput::from_plugin_block(&block_int).unwrap();
    assert_eq!(out_int.message_timeout_ms, 120_000);

    // 4. Per-block string setting also parses cleanly
    let block_str = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            (
                "topic_id".to_string(),
                ConfigValue::String("rb_flow_post".to_string()),
            ),
            (
                "message_timeout_ms".to_string(),
                ConfigValue::String("45000".to_string()),
            ),
        ],
    };
    let cfg_str = KafkaProducerConfig::from_plugin_block(&block_str);
    assert_eq!(cfg_str.message_timeout_ms, 45_000);

    // 5. Invalid / zero / negative values fall back cleanly to env/default
    let block_zero = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            (
                "topic_id".to_string(),
                ConfigValue::String("rb_flow_post".to_string()),
            ),
            ("message_timeout_ms".to_string(), ConfigValue::Integer(0)),
        ],
    };
    assert_eq!(
        KafkaProducerConfig::from_plugin_block(&block_zero).message_timeout_ms,
        90_000
    );

    let block_neg = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            (
                "topic_id".to_string(),
                ConfigValue::String("rb_flow_post".to_string()),
            ),
            ("message_timeout_ms".to_string(), ConfigValue::Integer(-5_000)),
        ],
    };
    assert_eq!(
        KafkaProducerConfig::from_plugin_block(&block_neg).message_timeout_ms,
        90_000
    );

    let block_bad_str = PluginBlock {
        name: "kafka".to_string(),
        settings: vec![
            (
                "topic_id".to_string(),
                ConfigValue::String("rb_flow_post".to_string()),
            ),
            (
                "message_timeout_ms".to_string(),
                ConfigValue::String("bad".to_string()),
            ),
        ],
    };
    assert_eq!(
        KafkaProducerConfig::from_plugin_block(&block_bad_str).message_timeout_ms,
        90_000
    );

    std::env::set_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS", "0");
    assert_eq!(
        KafkaProducerConfig::from_plugin_block(&block_default).message_timeout_ms,
        60_000
    );

    std::env::set_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS", "-5000");
    assert_eq!(
        KafkaProducerConfig::from_plugin_block(&block_default).message_timeout_ms,
        60_000
    );

    std::env::set_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS", "not_a_number");
    assert_eq!(
        KafkaProducerConfig::from_plugin_block(&block_default).message_timeout_ms,
        60_000
    );

    // 6. Values exceeding librdkafka's i32::MAX limit clamp safely and create a valid producer
    for huge in [3_000_000_000_i64, 4_294_967_296_i64] {
        let block_huge = PluginBlock {
            name: "kafka".to_string(),
            settings: vec![
                (
                    "topic_id".to_string(),
                    ConfigValue::String("rb_flow_post".to_string()),
                ),
                ("message_timeout_ms".to_string(), ConfigValue::Integer(huge)),
            ],
        };
        let cfg_huge = KafkaProducerConfig::from_plugin_block(&block_huge);
        assert_eq!(cfg_huge.message_timeout_ms, MAX_KAFKA_MESSAGE_TIMEOUT_MS);
        assert_eq!(
            cfg_huge.to_client_config().get("message.timeout.ms"),
            Some("2147483647")
        );
        let _producer = cfg_huge
            .create_producer()
            .expect("clamped timeout must be accepted by librdkafka");
    }

    std::env::set_var("VORTEX_KAFKA_MESSAGE_TIMEOUT_MS", u64::MAX.to_string());
    let cfg_env_huge = KafkaProducerConfig::from_plugin_block(&block_default);
    assert_eq!(cfg_env_huge.message_timeout_ms, MAX_KAFKA_MESSAGE_TIMEOUT_MS);
    let _producer = cfg_env_huge
        .create_producer()
        .expect("clamped env timeout must be accepted by librdkafka");

    // 7. Struct constructed directly with message_timeout_ms = 0 resolves consistently to default
    let mut cfg_zero_direct = cfg_default;
    cfg_zero_direct.message_timeout_ms = 0;
    assert_eq!(cfg_zero_direct.effective_message_timeout_ms(), 60_000);
    assert_eq!(
        cfg_zero_direct.to_client_config().get("message.timeout.ms"),
        Some("60000")
    );
}
