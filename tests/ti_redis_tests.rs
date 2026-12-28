use redborder_vortex::event::Event;
use redborder_vortex::filters::redborder::{ThreatIntelligenceFilter, TiLookup};
use redborder_vortex::filters::Filter;
use redborder_vortex::state::redis_backend::{ClusterBackend, InMemoryClusterBackend};
use redborder_vortex::state::StateStore;
use std::sync::Arc;

fn store() -> (StateStore, Arc<InMemoryClusterBackend>) {
    let backend = Arc::new(InMemoryClusterBackend::new());
    (StateStore::with_backend(backend.clone()), backend)
}

fn load_policy(backend: &InMemoryClusterBackend) {
    backend.hset_raw("rbti:1:ip", "_v", "1766923200").unwrap();
    backend.hset_raw("rbti:1:ip", "c:1.1.1.1", "1").unwrap();
    backend.hset_raw("rbti:1:ip", "m:185.220.101.1", "0.9|Feodo,Tor").unwrap();
    let long_url = format!("http://evil.example.com/{}", "a".repeat(400));
    backend.hset_raw("rbti:1:url", "_v", "1766923200").unwrap();
    backend.hset_raw("rbti:1:url", &format!("m:{}", long_url), "0.7|URLhaus").unwrap();
}

#[test]
fn test_ti_lookup_in_redis() {
    let (state, backend) = store();
    load_policy(&backend);
    let f = ThreatIntelligenceFilter::new("1", "default", "reputation");

    assert_eq!(f.lookup_indicator("1", "ip", "1.1.1.1", &state), TiLookup::Clean);
    assert_eq!(
        f.lookup_indicator("1", "ip", "185.220.101.1", &state),
        TiLookup::Malicious("0.9|Feodo,Tor".to_string())
    );
    assert_eq!(f.lookup_indicator("1", "ip", "8.8.8.8", &state), TiLookup::Unknown);
    // No 250 bytes limit as in memcached
    let long_url = format!("http://evil.example.com/{}", "a".repeat(400));
    assert_eq!(
        f.lookup_indicator("1", "url", &long_url, &state),
        TiLookup::Malicious("0.7|URLhaus".to_string())
    );
}

#[test]
fn test_ti_lookup_without_the_policy_in_redis_uses_the_old_keys() {
    let (state, backend) = store();
    // Webui before Redis: the keys of memcached (here the kv of the store)
    state.set_kv("rbti:2:ip:m:185.220.101.1", "0.5|Old", None).unwrap();
    let f = ThreatIntelligenceFilter::new("2", "old", "reputation");
    assert_eq!(
        f.lookup_indicator("2", "ip", "185.220.101.1", &state),
        TiLookup::Malicious("0.5|Old".to_string())
    );

    // Once the policy is in Redis (_v) the old keys do not count anymore
    backend.hset_raw("rbti:2:ip", "_v", "1").unwrap();
    let f = ThreatIntelligenceFilter::new("2", "old", "reputation");
    assert_eq!(f.lookup_indicator("2", "ip", "185.220.101.1", &state), TiLookup::Unknown);
}

#[test]
fn test_ti_filter_detects_from_redis() {
    let (state, backend) = store();
    load_policy(&backend);
    let f = ThreatIntelligenceFilter::new("1", "default", "reputation");
    let mut event = Event::new();
    event.set("src", "1.1.1.1");
    event.set("dst", "185.220.101.1");
    let out = f.process(event, &state).unwrap();
    assert_eq!(out.len(), 1);
    assert!(out[0].get("ti_indicators").is_some());
    let text = serde_json::to_string(&out[0].get("ti_indicators")).unwrap();
    assert!(text.contains("185.220.101.1"));
    assert!(!text.contains("1.1.1.1"));
}

#[test]
fn test_ti_lookup_is_cached() {
    let (state, backend) = store();
    load_policy(&backend);
    let f = ThreatIntelligenceFilter::new("1", "default", "reputation");
    assert_eq!(f.lookup_indicator("1", "ip", "8.8.8.8", &state), TiLookup::Unknown);
    backend.hset_raw("rbti:1:ip", "m:8.8.8.8", "1|Late").unwrap();
    // Within the 30 seconds of the cache the answer does not change
    assert_eq!(f.lookup_indicator("1", "ip", "8.8.8.8", &state), TiLookup::Unknown);
    let fresh = ThreatIntelligenceFilter::new("1", "default", "reputation");
    assert_eq!(
        fresh.lookup_indicator("1", "ip", "8.8.8.8", &state),
        TiLookup::Malicious("1|Late".to_string())
    );
}
