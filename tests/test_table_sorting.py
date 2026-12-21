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
                self.move_calls = 0
            def exists(self, key):
                return key in self.order
            def move(self, key, _parent, index):
                self.move_calls += 1
                self.order.remove(key)
                self.order.insert(index, key)

        table = SimpleNamespace(
            _data=[slow, fast], sort_col="latency", sort_desc=False,
            tree=FakeTree(), _update_headings=lambda: None,
        )
        table._sort_data = lambda: ProxyTable._sort_data(table)
        ProxyTable.resort(table)
        self.assertEqual(table.tree.order, [fast.key, slow.key])


class TestSortClickDoesNotRebuildRows(unittest.TestCase):
    def test_latency_header_sorts_existing_rows_without_rebuilding_tree(self):
        slow = Proxy("192.0.2.41", 8080)
        slow.latency_ms = 700
        fast = Proxy("192.0.2.42", 8080)
        fast.latency_ms = 90

        class FakeTree:
            def __init__(self): self.order = [slow.key, fast.key]
            def exists(self, key): return key in self.order
            def move(self, key, _parent, index):
                self.order.remove(key)
                self.order.insert(index, key)

        table = SimpleNamespace(
            sort_col="status", sort_desc=False, _data=[slow, fast], tree=FakeTree(),
            _sort_data=lambda: ProxyTable._sort_data(table),
            _update_headings=lambda: None,
            resort=lambda: ProxyTable.resort(table),
            set_data=lambda *args, **kwargs: self.fail("sorting must not rebuild all rows"),
        )
        ProxyTable.sort_by(table, "latency")
        self.assertEqual(table.tree.order, [fast.key, slow.key])


class TestIncrementalTableRefresh(unittest.TestCase):
    def test_sync_data_updates_existing_rows_without_clearing_tree(self):
        from unittest.mock import patch

        first = Proxy("192.0.2.51", 8080)
        first.latency_ms = 300
        stale = Proxy("192.0.2.52", 8080)
        stale.latency_ms = 700
        newcomer = Proxy("192.0.2.53", 8080)
        newcomer.latency_ms = 100

        class FakeTree:
            def __init__(self):
                self.items = {first.key: {}, stale.key: {}}
                self.order = [first.key, stale.key]
                self.selected = [first.key]
                self.full_clears = 0
                self.batch_reorders = 0
                self.move_calls = 0
            def exists(self, key):
                return key in self.items
            def delete(self, *keys):
                if not keys:
                    self.full_clears += 1
                for key in keys:
                    self.items.pop(key, None)
                    if key in self.order:
                        self.order.remove(key)
            def insert(self, _parent, _where, iid, values, tags):
                self.items[iid] = {"values": values, "tags": tags}
                self.order.append(iid)
            def item(self, key, values=None, tags=None):
                self.items[key] = {"values": values, "tags": tags}
            def move(self, key, _parent, index):
                self.move_calls += 1
                self.order.remove(key)
                self.order.insert(index, key)
            def get_children(self, _parent):
                return list(self.order)
            def set_children(self, _parent, *keys):
                self.batch_reorders += 1
                self.order = list(keys)
            def selection(self):
                return self.selected
            def selection_set(self, keys):
                self.selected = list(keys)

        tree = FakeTree()
        table = SimpleNamespace(
            _data=[first, stale], rows={first.key: first, stale.key: stale},
            tree=tree, sort_col="latency", sort_desc=False, cap_notice="",
            selected_keys=lambda: tree.selection(),
            _sort_data=lambda: ProxyTable._sort_data(table),
            _values=lambda p: (p.address,), _tags=lambda p: (),
            _update_headings=lambda: None,
        )
        table._insert = lambda p: (
            tree.insert("", "end", iid=p.key, values=(p.address,), tags=()),
            table.rows.__setitem__(p.key, p),
        )

        with patch("app.ui.table.MAX_ROWS", 2):
            ProxyTable.sync_data(table, [first, newcomer])

        self.assertEqual(tree.full_clears, 0)
        self.assertEqual(tree.batch_reorders, 0)
        self.assertEqual(tree.move_calls, 1)
        self.assertEqual(tree.order, [newcomer.key, first.key])
        self.assertNotIn(stale.key, tree.items)
        self.assertIn(newcomer.key, tree.items)
        self.assertEqual(tree.selected, [first.key])
        self.assertEqual(table.cap_notice, "")
