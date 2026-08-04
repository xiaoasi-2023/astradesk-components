import os
import unittest
from unittest.mock import patch

from common.browser import browser_kwargs


class BrowserKwargsTest(unittest.TestCase):
    def test_hidden_headed_mode_uses_offscreen_window(self):
        with patch.dict(
            os.environ,
            {"TURNSTILE_HEADLESS": "0", "TURNSTILE_HIDE_WINDOW": "1"},
            clear=False,
        ):
            kwargs = browser_kwargs("TURNSTILE")

        self.assertFalse(kwargs["headless"])
        self.assertIn("--window-position=-32000,-32000", kwargs["args"])
        self.assertIn("--window-size=1280,900", kwargs["args"])
        self.assertTrue(kwargs["_suppress_maximize"])

    def test_headless_mode_does_not_add_window_args(self):
        with patch.dict(
            os.environ,
            {"TURNSTILE_HEADLESS": "1", "TURNSTILE_HIDE_WINDOW": "1"},
            clear=False,
        ):
            kwargs = browser_kwargs("TURNSTILE")

        self.assertTrue(kwargs["headless"])
        self.assertNotIn("args", kwargs)
        self.assertNotIn("_suppress_maximize", kwargs)

    def test_request_mode_hidden_overrides_env_visible(self):
        with patch.dict(
            os.environ,
            {"XAI_HEADLESS": "0", "XAI_HIDE_WINDOW": "0"},
            clear=False,
        ):
            kwargs = browser_kwargs("XAI", mode="hidden")

        self.assertFalse(kwargs["headless"])
        self.assertIn("--window-position=-32000,-32000", kwargs["args"])
        self.assertTrue(kwargs["_suppress_maximize"])

    def test_request_mode_visible_clears_hide_window(self):
        with patch.dict(
            os.environ,
            {"XAI_HEADLESS": "0", "XAI_HIDE_WINDOW": "1"},
            clear=False,
        ):
            kwargs = browser_kwargs("XAI", mode="visible")

        self.assertFalse(kwargs["headless"])
        self.assertNotIn("--window-position=-32000,-32000", kwargs["args"])
        self.assertIn("--disable-webgpu", kwargs["args"])

    def test_request_mode_headless(self):
        kwargs = browser_kwargs("XAI", mode="headless")
        self.assertTrue(kwargs["headless"])
        self.assertIn("--disable-webgpu", kwargs["args"])

    def test_xai_disables_webgpu_by_default(self):
        with patch.dict(os.environ, {}, clear=True):
            kwargs = browser_kwargs("XAI", mode="visible")

        self.assertIn("--disable-webgpu", kwargs["args"])
        self.assertIn(
            "--disable-features=WebGPU,WebGPUService,Vulkan",
            kwargs["args"],
        )

    def test_xai_webgpu_can_be_restored_explicitly(self):
        with patch.dict(os.environ, {"XAI_DISABLE_WEBGPU": "0"}, clear=True):
            kwargs = browser_kwargs("XAI", mode="visible")

        self.assertNotIn("args", kwargs)

    def test_docker_rewrites_loopback_proxy_to_host_gateway(self):
        with (
            patch.dict(
                os.environ,
                {"SOLVER_LOOPBACK_PROXY_HOST": "host.docker.internal"},
                clear=False,
            ),
        ):
            kwargs = browser_kwargs("TURNSTILE", "http://user:pass@127.0.0.1:40080")

        self.assertEqual(
            kwargs["proxy"],
            "http://user:pass@host.docker.internal:40080",
        )

    def test_docker_keeps_non_loopback_proxy_unchanged(self):
        with patch.dict(
            os.environ,
            {"SOLVER_LOOPBACK_PROXY_HOST": "host.docker.internal"},
            clear=False,
        ):
            kwargs = browser_kwargs("TURNSTILE", "http://10.0.0.8:8080")

        self.assertEqual(kwargs["proxy"], "http://10.0.0.8:8080")

    def test_playwright_uses_supported_socks5_scheme_for_socks5h_proxy(self):
        kwargs = browser_kwargs(
            "XAI",
            "socks5h://proxy-user:proxy-password@proxy.example.test:5000",
        )

        self.assertEqual(
            kwargs["proxy"],
            "socks5://proxy-user:proxy-password@proxy.example.test:5000",
        )

    def test_xai_proxy_keeps_geoip_disabled_by_default(self):
        with patch.dict(os.environ, {}, clear=True):
            kwargs = browser_kwargs("XAI", "http://proxy.example.test:8080")

        self.assertNotIn("geoip", kwargs)

    def test_xai_geoip_alignment_can_be_enabled_explicitly(self):
        with patch.dict(os.environ, {"XAI_GEOIP": "1"}, clear=True):
            kwargs = browser_kwargs("XAI", "http://proxy.example.test:8080")

        self.assertTrue(kwargs["geoip"])

    def test_other_solvers_keep_geoip_opt_in(self):
        with patch.dict(os.environ, {}, clear=True):
            kwargs = browser_kwargs("TURNSTILE", "http://proxy.example.test:8080")

        self.assertNotIn("geoip", kwargs)

    def test_attempt_fingerprint_uses_native_cloak_parameters(self):
        kwargs = browser_kwargs(
            "XAI",
            mode="hidden",
            fingerprint_seed=12345,
            locale="en-US",
            timezone="America/Los_Angeles",
        )

        self.assertIn("--fingerprint=12345", kwargs["args"])
        self.assertFalse(any(arg.startswith("--user-agent=") for arg in kwargs["args"]))
        self.assertEqual(kwargs["locale"], "en-US")
        self.assertEqual(kwargs["timezone"], "America/Los_Angeles")

    def test_attempt_fingerprint_rejects_invalid_seed(self):
        with self.assertRaises(ValueError):
            browser_kwargs("XAI", fingerprint_seed=7)


if __name__ == "__main__":
    unittest.main()
