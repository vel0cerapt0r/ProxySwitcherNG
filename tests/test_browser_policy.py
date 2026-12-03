import json
import json
import unittest

from app.browser_policy import CHROMIUM_PROXY, FIREFOX_VALUES, TARGETS


class TestBrowserProxyPolicyDefinitions(unittest.TestCase):
    def test_chromium_policy_points_to_local_http_gateway(self):
        self.assertEqual(CHROMIUM_PROXY["ProxyMode"], "fixed_servers")
        self.assertEqual(CHROMIUM_PROXY["ProxyServer"], "127.0.0.1:17890")
        self.assertEqual(CHROMIUM_PROXY["ProxyBypassList"], "<local>")
        self.assertEqual(json.loads(json.dumps(CHROMIUM_PROXY)), CHROMIUM_PROXY)

    def test_firefox_policy_uses_http_proxy_for_http_and_https(self):
        self.assertEqual(FIREFOX_VALUES["Mode"], "manual")
        self.assertEqual(FIREFOX_VALUES["HTTPProxy"], "127.0.0.1:17890")
        self.assertEqual(FIREFOX_VALUES["UseHTTPProxyForAllProtocols"], 1)
        self.assertEqual(FIREFOX_VALUES["Locked"], 1)

    def test_registry_paths_are_user_scoped(self):
        self.assertEqual(TARGETS["Chrome"][0], r"Software\Policies\Google\Chrome")
        self.assertEqual(TARGETS["Edge"][0], r"Software\Policies\Microsoft\Edge")
        self.assertEqual(TARGETS["Firefox"][0], r"Software\Policies\Mozilla\Firefox\Proxy")


if __name__ == "__main__":
    unittest.main()
