"""Regression tests for the default proxy-table ordering."""
import unittest
from types import SimpleNamespace

from app.models import ALIVE, DEAD, Proxy
from app.ui.table import ProxyTable


class TestDefaultProxyOrdering(unittest.TestCase):
    def test_working_proxies_are_sorted_by_latency_before_quality(self):
        slow_high_quality = Proxy("192.0.2.10", 8080)
        slow_high_quality.status = ALIVE
        slow_high_quality.latency_ms = 420
        slow_high_quality.speed_kbps = 100000
        slow_high_quality.https_ok = True
        slow_high_quality.post_ok = True

        fast_lower_quality = Proxy("192.0.2.11", 8080)
        fast_lower_quality.status = ALIVE
        fast_lower_quality.latency_ms = 85
        fast_lower_quality.speed_kbps = 1

        unmeasured = Proxy("192.0.2.12", 8080)
        unmeasured.status = ALIVE
        unmeasured.latency_ms = None

        dead = Proxy("192.0.2.13", 8080)
        dead.status = DEAD
        dead.latency_ms = 12

        table = SimpleNamespace(
            _data=[slow_high_quality, dead, unmeasured, fast_lower_quality],
            sort_col="status",
            sort_desc=False,
        )
        ProxyTable._sort_data(table)

        self.assertEqual(
            table._data,
            [fast_lower_quality, slow_high_quality, unmeasured, dead],
        )


if __name__ == "__main__":
    unittest.main()


class TestLiveLatencyResort(unittest.TestCase):
    def test_visible_rows_are_reordered_when_ping_changes(self):
        slow = Proxy("192.0.2.31", 8080)
        slow.latency_ms = 500
        fast = Proxy("192.0.2.32", 8080)
        fast.latency_ms = 100

        class FakeTree:
            def __init__(self):
                self.order = [slow.key, fast.key]
            def exists(self, key):
                return key in self.order
            def move(self, key, _parent, index):
                self.order.remove(key)
                self.order.insert(index, key)

        table = SimpleNamespace(
            _data=[slow, fast], sort_col="latency", sort_desc=False,
            tree=FakeTree(), _update_headings=lambda: None,
        )
        table._sort_data = lambda: ProxyTable._sort_data(table)
        ProxyTable.resort(table)
        self.assertEqual(table.tree.order, [fast.key, slow.key])
