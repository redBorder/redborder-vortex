"""
Mail gateway pipeline (redborder-mailgateway), the Vortex port of the legacy
logstash-filter-mailgw.

The gateways post their events to http2k (topic rb_mail). The fan-out that the
logstash filter did (one event per recipient and file or url) is done by the
gateway, because a Vortex filter returns a single event, so every event has an
event_type:

- "file" and "url": one per recipient and object. They are enriched with the
  hashScores, urlScores and ipScores of Aerospike, as ips.py does with the IPS
  files, and go to rb_malware_post (druid rb_malware). The first and last time
  of each object are kept in the hashTimes, urlTimes and ipTimes sets.
- "mail": one per mail, and one per release or drop of the quarantine. It keeps
  the malware.mailQuarantine set of the webui and is dropped.
"""

import importlib.util
import os
import socket
import struct
import time

_CONFIG = {}
_HELPERS = {}
_LAST_FAILURE = {}
_CIRCUIT_BREAKER_SECS = 30.0

QUARANTINE_SET = "mailQuarantine"
OBJECT_SETS = {"file": ("hashScores", "hash", "hash"), "url": ("urlScores", "url", "url")}

# message and priority of the file and url events, from the status that the
# gateway gives each object (object_status). The message is the signature of
# the event in the incidents, so it names the reason, never the object.
OBJECT_MESSAGES = {
    "file": {
        "FILETYPE_FILTER": ("Mail attachment of a blocked file type", "medium"),
        "SIZE_FILTER": ("Mail attachment over the size limit", "low"),
        "SIZE_S3_FILTER": ("Mail attachment too big for analysis", "info"),
        "DIRTY": ("Malicious mail attachment", "high"),
        "UNKNOWN": ("Mail attachment without reputation", "info"),
        "CLEAN": ("Clean mail attachment", "info"),
    },
    "url": {
        "DIRTY": ("Malicious url in a mail", "high"),
        "UNKNOWN": ("Url in a mail without reputation", "info"),
        "CLEAN": ("Clean url in a mail", "info"),
    },
}
LISTED_MESSAGES = {
    ("file", "DIRTY", "black"): "Blacklisted mail attachment",
    ("file", "CLEAN", "white"): "Whitelisted mail attachment",
    ("url", "DIRTY", "black"): "Blacklisted url in a mail",
    ("url", "CLEAN", "white"): "Whitelisted url in a mail",
}


def register(config):
    global _CONFIG
    if isinstance(config, dict):
        _CONFIG.update(config)


def _sibling(name):
    """Loads another plugin of this directory (ips.py, malware.py) to reuse its
    Aerospike client. Vortex loads each plugin on its own, without sys.path."""
    if name not in _HELPERS:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), name + ".py")
        spec = importlib.util.spec_from_file_location("mailgw_helper_" + name, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        _HELPERS[name] = module
    return _HELPERS[name]


def _as_delete(sock, namespace, set_name, key_val, timeout_ms=1000):
    m = _sibling("malware")
    digest = m._as_key_digest(set_name, key_val)
    body = (
        m._as_field(0, namespace.encode("utf-8"))
        + m._as_field(1, set_name.encode("utf-8"))
        + m._as_field(4, digest)
    )
    proto = (2 << 56) | (3 << 48) | (22 + len(body))
    # info2 = INFO2_WRITE | INFO2_DELETE
    hdr = struct.pack(">QBBBBBBIIIHH", proto, 22, 0, 0x01 | 0x02, 0, 0, 0, 0, 0, timeout_ms, 3, 0)
    sock.sendall(hdr + body)
    resp_size = struct.unpack(">Q", m._recv_exact(sock, 8))[0] & 0xFFFFFFFFFFFF
    payload = m._recv_exact(sock, resp_size)
    # 2: KEY_NOT_FOUND, already released or dropped
    if payload[5] not in (0, 2):
        raise RuntimeError(f"Aerospike DELETE error code {payload[5]}")
    return payload[5] == 0


def _connect(cfg):
    """Socket to Aerospike, or None while the circuit breaker is open."""
    host_port = _sibling("ips")._get_aerospike_host(cfg.get("aerospike_server"))
    if (time.time() - _LAST_FAILURE.get(host_port, 0)) < _CIRCUIT_BREAKER_SECS:
        return None, host_port
    host, _, port = str(host_port).partition(":")
    try:
        sock = socket.create_connection((host or "127.0.0.1", int(port or 3000)), timeout=1.5)
        sock.settimeout(1.5)
        return sock, host_port
    except Exception:
        _LAST_FAILURE[host_port] = time.time()
        return None, host_port


def _score(data, default=-1):
    """score and list_type of a reputation record, as ips.py reads them."""
    if not data:
        return default, "none"
    list_type = data.get("list_type")
    if list_type == "black":
        return 100, "black"
    if list_type == "white":
        return 0, "white"
    score = data.get("score")
    return (score if score is not None else default), (list_type or "none")


def _update_times(sock, ns, kind, key, timestamp):
    m = _sibling("malware")
    set_name = kind + "Times"
    record = m._as_get_record(sock, ns, set_name, key) or {}
    bins = {"time_end": timestamp}
    if not record.get("time_start"):
        bins["time_start"] = timestamp
    m._as_put_bins(sock, ns, set_name, key, bins)


def _describe(event, event_type, list_type):
    """Sets message and priority from object_status. Events of older gateways,
    without it, or that already carry a message are left as they are."""
    status = str(event.get("object_status") or "").upper()
    known = OBJECT_MESSAGES.get(event_type, {}).get(status)
    if not known or event.get("message"):
        return
    message, priority = known
    event.set("message", LISTED_MESSAGES.get((event_type, status, list_type), message))
    event.set("priority", priority)


def _object_event(event, cfg):
    event_type = event.get("event_type")
    score_set, key_field, kind = OBJECT_SETS[event_type]
    key = event.get(key_field)
    if not key:
        event.cancel()
        return event

    ns = cfg.get("aerospike_namespace", "malware")
    src = event.get("src")
    queries = [(score_set, key)] + ([("ipScores", src)] if src else [])
    results = _sibling("ips")._batch_query_aerospike(queries, namespace=ns,
                                                     server_override=cfg.get("aerospike_server"))

    score, list_type = _score(results.get((score_set, str(key)), {}))
    event.set(kind + "_score", score)
    event.set(kind + "_list_type", list_type)
    _describe(event, event_type, list_type)

    if src:
        ip_score, ip_list_type = _score(results.get(("ipScores", str(src)), {}))
        event.set("ip_score", ip_score)
        event.set("ip_list_type", ip_list_type)
        event.set("ip_direction", "source" if ip_score > 0 else "none")

    timestamp = event.get("timestamp") or int(time.time())
    sock, host_port = _connect(cfg)
    if sock is not None:
        try:
            with sock:
                _update_times(sock, ns, kind, str(key), timestamp)
                if src:
                    _update_times(sock, ns, "ip", str(src), timestamp)
        except Exception:
            _LAST_FAILURE[host_port] = time.time()

    event.set("type", "mail-gw")
    event.set("application_id_name", "smtp")
    event.remove("event_type")
    event.remove("object_status")
    return event


def _mail_event(event, cfg):
    """Keeps malware.mailQuarantine, which the webui lists, and drops the event."""
    action = event.get("action")
    email_id = event.get("email_id")
    if email_id and action in ("QUARANTINE", "QUARANTINE_RELEASE", "QUARANTINE_DROP"):
        ns = cfg.get("aerospike_namespace", "malware")
        sock, host_port = _connect(cfg)
        if sock is not None:
            try:
                with sock:
                    if action == "QUARANTINE":
                        bins = {
                            "timestamp": event.get("timestamp") or int(time.time()),
                            "email_id": email_id,
                            "email_src": event.get("email_sender") or "",
                            "email_dsts": ",".join(event.get("email_destinations") or []),
                            "files": int(event.get("files") or 0),
                            "urls": int(event.get("urls") or 0),
                        }
                        for field in ("sensor_uuid", "sensor_name", "subject"):
                            if event.get(field):
                                bins[field] = event.get(field)
                        _sibling("malware")._as_put_bins(sock, ns, QUARANTINE_SET, email_id, bins)
                    else:
                        _as_delete(sock, ns, QUARANTINE_SET, email_id)
            except Exception:
                _LAST_FAILURE[host_port] = time.time()
    event.cancel()
    return event


def mailgw_filter(event, config=None):
    cfg = config if isinstance(config, dict) else _CONFIG
    event_type = event.get("event_type")
    if event_type in OBJECT_SETS:
        return _object_event(event, cfg)
    if event_type == "mail":
        return _mail_event(event, cfg)
    event.cancel()
    return event


def filter(event, state=None):
    return mailgw_filter(event, _CONFIG)
