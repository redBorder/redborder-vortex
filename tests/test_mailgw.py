"""
message and priority of the mail events of plugins/mailgw.py.
Run: python3 -m unittest tests/test_mailgw.py
"""
import importlib.util
import os
import unittest

PLUGIN = os.path.join(os.path.dirname(__file__), "..", "plugins", "mailgw.py")


def load_plugin():
    spec = importlib.util.spec_from_file_location("mailgw_under_test", PLUGIN)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class FakeEvent:
    def __init__(self, data):
        self.data = dict(data)
        self.cancelled = False

    def get(self, key):
        return self.data.get(key)

    def set(self, key, value):
        self.data[key] = value

    def remove(self, key):
        self.data.pop(key, None)

    def cancel(self):
        self.cancelled = True


class FakeIps:
    """Reputation of Aerospike for _object_event: {(set, key): record}."""

    def __init__(self, records):
        self.records = records

    def _batch_query_aerospike(self, queries, namespace=None, server_override=None):
        return {(s, str(k)): self.records.get((s, str(k)), {}) for s, k in queries}


def object_event(m, data, records=None):
    m._HELPERS["ips"] = FakeIps(records or {})
    m._connect = lambda cfg: (None, "127.0.0.1:3000")  # no Aerospike writes
    event = FakeEvent(data)
    m._object_event(event, {})
    return event


class TestMessage(unittest.TestCase):
    def test_file_reasons(self):
        m = load_plugin()
        cases = {
            "FILETYPE_FILTER": ("Mail attachment of a blocked file type", "medium"),
            "SIZE_FILTER": ("Mail attachment over the size limit", "low"),
            "DIRTY": ("Malicious mail attachment", "high"),
            "UNKNOWN": ("Mail attachment without reputation", "info"),
            "CLEAN": ("Clean mail attachment", "info"),
        }
        for status, (message, priority) in cases.items():
            ev = object_event(m, {"event_type": "file", "hash": "h1", "object_status": status, "action": "QUARANTINE"})
            self.assertEqual((ev.get("message"), ev.get("priority")), (message, priority), status)
            # the status is not stored in Druid, as before
            self.assertIsNone(ev.get("object_status"))
            self.assertIsNone(ev.get("event_type"))
            self.assertFalse(ev.cancelled)

    def test_listed_objects(self):
        m = load_plugin()
        ev = object_event(m, {"event_type": "file", "hash": "h2", "object_status": "DIRTY"},
                          {("hashScores", "h2"): {"list_type": "black"}})
        self.assertEqual((ev.get("message"), ev.get("priority")), ("Blacklisted mail attachment", "high"))
        ev = object_event(m, {"event_type": "url", "url": "http://ok.example", "object_status": "CLEAN"},
                          {("urlScores", "http://ok.example"): {"list_type": "white"}})
        self.assertEqual((ev.get("message"), ev.get("priority")), ("Whitelisted url in a mail", "info"))
        # a list that contradicts the gateway does not change the wording
        ev = object_event(m, {"event_type": "url", "url": "http://bad.example", "object_status": "DIRTY"},
                          {("urlScores", "http://bad.example"): {"list_type": "white"}})
        self.assertEqual(ev.get("message"), "Malicious url in a mail")

    def test_older_gateways_and_own_message(self):
        m = load_plugin()
        ev = object_event(m, {"event_type": "file", "hash": "h3"})
        self.assertIsNone(ev.get("message"))
        self.assertIsNone(ev.get("priority"))
        ev = object_event(m, {"event_type": "url", "url": "http://x.example", "object_status": "FILETYPE_FILTER"})
        self.assertIsNone(ev.get("message"))
        ev = object_event(m, {"event_type": "file", "hash": "h4", "object_status": "DIRTY", "message": "own"})
        self.assertEqual(ev.get("message"), "own")


if __name__ == "__main__":
    unittest.main()
