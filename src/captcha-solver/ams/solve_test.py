import unittest
from unittest.mock import AsyncMock, patch

from ams.solve import _public_state, solve_ams


class _FakeContext:
    async def add_cookies(self, _cookies):
        return None

    async def cookies(self):
        return [{"name": "session", "value": "updated"}]


class _FakePage:
    def __init__(self, states):
        self.context = _FakeContext()
        self._states = iter(states)
        self.install_args = None
        self.install_script = ""
        self.install_count = 0
        self.url = "https://signin.example/signup"
        self.front_calls = 0
        self.closed = False
        self.exposed = {}
        self.route_pattern = None
        self.route_handler = None
        self.events = []
        self.submit_result = None
        self.verify_visible = False

    async def goto(self, *_args, **_kwargs):
        self.events.append("goto")
        return None

    async def route(self, pattern, handler):
        self.route_pattern = pattern
        self.route_handler = handler
        self.events.append("route")

    async def evaluate(self, script, args=None):
        if args is not None:
            if "fetch(endpoint" in script:
                self.events.append("password_submit")
                return self.submit_result
            self.install_args = args
            self.install_script = script
            self.install_count += 1
            return None
        state = next(self._states)
        if isinstance(state, Exception):
            raise state
        return state

    async def expose_function(self, name, callback):
        self.exposed[name] = callback

    async def bring_to_front(self):
        self.front_calls += 1

    async def wait_for_selector(self, selector, **_kwargs):
        if not self.verify_visible or "Verify" not in selector:
            raise TimeoutError("not visible")

    async def click(self, selector):
        self.events.append(f"click:{selector}")

    async def close(self):
        self.closed = True


class _FakeBrowser:
    def __init__(self, page):
        self.page = page

    async def __aenter__(self):
        return self

    async def __aexit__(self, *_args):
        return None

    async def new_page(self):
        return self.page


class AMSSolverTest(unittest.IsolatedAsyncioTestCase):
    async def test_navigation_during_verify_does_not_abort_solver(self):
        page = _FakePage([
            {"displayed": True, "phase": "challenge_displayed"},
            RuntimeError(
                "Page.evaluate: Execution context was destroyed, most likely because of a navigation"
            ),
            {"displayed": True, "phase": "challenge_running"},
        ])
        browser = _FakeBrowser(page)

        async def sleep(_seconds):
            if page.front_calls:
                page.exposed["__kiroAMSReport"]({
                    "phase": "challenge_completed",
                    "completed": True,
                    "callbackCount": 1,
                    "accessCode": "bridged-access-code",
                })

        with (
            patch("ams.solve.cloakbrowser.launch_async", new=AsyncMock(return_value=browser)),
            patch("ams.solve.asyncio.sleep", side_effect=sleep),
        ):
            result = await solve_ams(
                "https://signin.example/signup",
                "redemption-token",
                "https://captcha.example/client.js",
                timeout_s=30,
                browser_mode="visible",
            )

        self.assertTrue(result["solved"])
        self.assertEqual(result["accessCode"], "bridged-access-code")
        self.assertTrue(page.closed)

    async def test_displayed_challenge_is_brought_forward_then_completes(self):
        page = _FakePage([
            {"displayed": True, "phase": "challenge_displayed"},
            {
                "displayed": True,
                "completed": True,
                "callbackCount": 1,
                "accessCode": "access-code",
            },
        ])
        browser = _FakeBrowser(page)

        with (
            patch("ams.solve.cloakbrowser.launch_async", new=AsyncMock(return_value=browser)),
            patch("ams.solve.asyncio.sleep", new=AsyncMock()),
        ):
            result = await solve_ams(
                "https://signin.example/signup",
                "redemption-token",
                "https://captcha.example/client.js",
                timeout_s=30,
                browser_mode="visible",
            )

        self.assertTrue(result["solved"])
        self.assertEqual(result["accessCode"], "access-code")
        self.assertEqual(page.front_calls, 1)
        self.assertEqual(page.install_args["token"], "redemption-token")
        self.assertEqual(page.events[:2], ["route", "goto"])
        self.assertTrue(page.route_pattern.fullmatch("https://signin.example/signup"))
        self.assertTrue(page.install_args["showChallengeOnLoad"])
        self.assertIn("showChallengeOnLoad", page.install_script)
        self.assertIn("host.replaceChildren(wrapper)", page.install_script)
        self.assertNotIn("script.dataset.callback", page.install_script)
        self.assertNotIn("position: fixed", page.install_script)
        self.assertTrue(page.closed)

    async def test_document_route_serves_local_shell_without_replaying_signup(self):
        page = _FakePage([])

        class Route:
            def __init__(self):
                self.options = None

            async def fulfill(self, **options):
                self.options = options

        from ams.solve import _install_document_route
        await _install_document_route(page, "https://signin.example/signup?code=one-time")
        route = Route()
        await page.route_handler(route)

        self.assertEqual(route.options["status"], 200)
        self.assertIn('id="main-container"', route.options["body"])
        self.assertTrue(page.route_pattern.fullmatch(
            "https://signin.example/signup?code=one-time"
        ))
        self.assertFalse(page.route_pattern.fullmatch(
            "https://signin.example/signup?code=other"
        ))

    async def test_timeout_reports_interactive_phase(self):
        page = _FakePage([{
            "loaded": True,
            "initialized": True,
            "displayed": True,
            "completed": False,
            "callbackCount": 0,
            "phase": "challenge_displayed",
        }])
        browser = _FakeBrowser(page)

        with (
            patch("ams.solve.cloakbrowser.launch_async", new=AsyncMock(return_value=browser)),
            patch("ams.solve.asyncio.sleep", new=AsyncMock()),
            patch("ams.solve.time.monotonic", side_effect=[0, 0, 1, 16, 16]),
        ):
            result = await solve_ams(
                "https://signin.example/signup",
                "redemption-token",
                "https://captcha.example/client.js",
                timeout_s=15,
            )

        self.assertFalse(result["solved"])
        self.assertIn("displayed", result["error"])
        self.assertEqual(result["ams_state"]["phase"], "challenge_displayed")
        self.assertEqual(result["ams_state"]["callback_count"], 0)

    async def test_refresh_reinstalls_client_on_original_document_url(self):
        page = _FakePage([
            None,
            {
                "displayed": True,
                "completed": True,
                "callbackCount": 1,
                "accessCode": "access-after-refresh",
            },
        ])
        browser = _FakeBrowser(page)

        with (
            patch("ams.solve.cloakbrowser.launch_async", new=AsyncMock(return_value=browser)),
            patch("ams.solve.asyncio.sleep", new=AsyncMock()),
        ):
            result = await solve_ams(
                page.url,
                "redemption-token",
                "https://captcha.example/client.js",
                timeout_s=30,
                browser_mode="visible",
            )

        self.assertTrue(result["solved"])
        self.assertEqual(result["accessCode"], "access-after-refresh")
        self.assertEqual(page.install_count, 2)

    def test_public_state_does_not_include_access_code(self):
        state = _public_state({
            "accessCode": "secret",
            "loaded": True,
            "resultShape": "accessCode,metadata",
            "phase": "challenge_completed",
        })
        self.assertNotIn("accessCode", state)
        self.assertEqual(state["result_shape"], "accessCode,metadata")

    def test_public_state_includes_click_and_frame_diagnostics(self):
        state = _public_state({
            "clickCount": 2,
            "trustedClickCount": 1,
            "pointerDownCount": 2,
            "lastTarget": "button.verify",
            "topTarget": "button.verify",
            "iframeCount": 1,
            "iframeSrcs": ["https://captcha.example/challenge"],
            "visibleButtonCount": 1,
            "console_errors": ["client error"],
            "page_errors": ["page error"],
            "request_failures": ["GET challenge: net::ERR_FAILED"],
        })
        self.assertEqual(state["click_count"], 2)
        self.assertEqual(state["trusted_click_count"], 1)
        self.assertEqual(state["last_target"], "button.verify")
        self.assertEqual(state["iframe_count"], 1)
        self.assertEqual(state["request_failures"], ["GET challenge: net::ERR_FAILED"])

    async def test_challenge_completion_submits_password_in_same_browser(self):
        page = _FakePage([{
            "displayed": True,
            "completed": True,
            "accessCode": "access-code",
        }])
        page.submit_result = {
            "attempted": True,
            "status": 200,
            "ok": True,
            "data": {"redirect": {"url": "https://signin.example/complete"}},
        }
        browser = _FakeBrowser(page)

        with patch(
            "ams.solve.cloakbrowser.launch_async",
            new=AsyncMock(return_value=browser),
        ):
            result = await solve_ams(
                page.url,
                "redemption-token",
                "https://captcha.example/client.js",
                submit_password=True,
                password_payload={"stepId": "password", "inputs": []},
                password_api_url="https://signin.example/api/execute",
                password_headers={"x-amzn-requestid": "request-id"},
                password_referer=page.url,
            )

        self.assertTrue(result["solved"])
        self.assertTrue(result["passwordSubmitted"])
        self.assertEqual(result["passwordSubmitResult"]["status"], 200)
        self.assertEqual(result["cookies"][0]["value"], "updated")
        self.assertIn("password_submit", page.events)

    async def test_outer_verify_is_clicked_once_with_browser_input(self):
        page = _FakePage([{"accessCode": "access-code"}])
        page.verify_visible = True
        browser = _FakeBrowser(page)

        with patch(
            "ams.solve.cloakbrowser.launch_async",
            new=AsyncMock(return_value=browser),
        ):
            result = await solve_ams(
                page.url,
                "redemption-token",
                "https://captcha.example/client.js",
            )

        self.assertTrue(result["solved"])
        self.assertEqual(
            [event for event in page.events if event.startswith("click:")],
            ['click:button:has-text("Verify")'],
        )


if __name__ == "__main__":
    unittest.main()
