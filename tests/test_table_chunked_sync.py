import unittest
from types import SimpleNamespace

from app.ui.table import ProxyTable


class FakeTree:
    def __init__(self):
        self.items = {}
        self.order = []
        self.selected = []

    def selection(self):
        return list(self.selected)

    def exists(self, key):
        return key in self.items

    def insert(self, _parent, _index, iid, values, tags):
        self.items[iid] = (values, tags)
        self.order.append(iid)

    def delete(self, key):
        self.items.pop(key, None)
        if key in self.order:
            self.order.remove(key)

    def item(self, key, values=None, tags=None):
        self.items[key] = (values, tags)

    def get_children(self, _parent):
        return tuple(self.order)

    def move(self, key, _parent, index):
        if key in self.order:
            self.order.remove(key)
        self.order.insert(index, key)

    def selection_set(self, keys):
        self.selected = list(keys)


class ProxyTableChunkedSyncTests(unittest.TestCase):
    def make_table(self):
        table = object.__new__(ProxyTable)
        table.tree = FakeTree()
        table.rows = {}
        table._data = []
        table.sort_col = "status"
        table.sort_desc = False
        table.cap_notice = ""
        table._sync_generation = 0
        table._sort_data = lambda: None
        table._values = lambda proxy: (proxy.key,)
        table._tags = lambda proxy: ()
        table._update_headings = lambda: None
        callbacks = []
        table.after = lambda _delay, callback: callbacks.append(callback)
        return table, callbacks

    def test_sync_data_yields_between_batches_for_large_import(self):
        table, callbacks = self.make_table()
        proxies = [SimpleNamespace(key=f"proxy-{i:04d}") for i in range(125)]

        table.sync_data(proxies)

        self.assertEqual(len(table.tree.items), 60)
        self.assertEqual(len(callbacks), 1)
        while callbacks:
            callbacks.pop(0)()

        self.assertEqual(len(table.tree.items), 125)
        self.assertEqual(table.tree.order, [proxy.key for proxy in proxies])

    def test_newer_sync_cancels_stale_pending_batches(self):
        table, callbacks = self.make_table()
        old = [SimpleNamespace(key=f"old-{i}") for i in range(90)]
        new = [SimpleNamespace(key=f"new-{i}") for i in range(3)]

        table.sync_data(old)
        stale_callback = callbacks.pop(0)
        table.sync_data(new)
        while callbacks:
            callbacks.pop(0)()
        stale_callback()

        self.assertEqual(table.tree.order, [proxy.key for proxy in new])
        self.assertEqual(set(table.rows), {proxy.key for proxy in new})


if __name__ == "__main__":
    unittest.main()
