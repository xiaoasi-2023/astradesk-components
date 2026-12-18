import asyncio
import sys
import unittest
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from kiro_browser import flow


class FakeElement:
    def __init__(self, *, text="", value="", visible=True, enabled=True, on_click=None, rect=None):
        self.text = text
        self.value = value
        self.visible = visible
        self.enabled = enabled
        self.on_click = on_click
        self.filled = []
        self.clicks = 0
        self.presses = []
        self.rect = rect or {"left": 120, "top": 200, "width": 320, "height": 40}

    async def is_visible(self):
        return self.visible

    async def is_enabled(self):
        return self.enabled

    async def element_handle(self, **_kwargs):
        return self

    async def dispose(self):
        pass

    async def fill(self, value):
        self.filled.append(value)

    async def click(self, **_kwargs):
        self.clicks += 1
        if self.on_click:
            self.on_click()

    async def press(self, key):
        self.presses.append(key)

    async def press_sequentially(self, value, delay=0):
        self.filled.append(value)

    async def inner_text(self, timeout=None):
        return self.text

    async def get_attribute(self, name):
        return self.value if name == "value" else None

    async def evaluate(self, _script):
        return dict(self.rect)


class FakeLocator:
    def __init__(self, elements=None):
        self.elements = list(elements or [])

    async def count(self):
        return len(self.elements)

    def nth(self, index):
        return self.elements[index]

    async def inner_text(self, timeout=None):
        if not self.elements:
            return ""
        return await self.elements[0].inner_text(timeout=timeout)


class FakePage:
    def __init__(self, url="https://view.awsapps.com/start/#/device"):
        self.url = url
        self.body = FakeElement()
        self.selectors = {}
        self.handlers = {}
        self.goto_request_url = ""

    def locator(self, selector):
        if selector == "body":
            return FakeLocator([self.body])
        return FakeLocator(self.selectors.get(selector, []))

    def get_by_role(self, _role, name=None):
        if _role == "button" and name is not None:
            return FakeLocator([
                element for element in self.selectors.get("button, input[type='submit']", [])
                if name.search(element.text or element.value)
            ])
        return FakeLocator([])

    async def goto(self, url, **_kwargs):
        self.url = url
        request_url = self.goto_request_url or url
        for callback in list(self.handlers.get("request", [])):
            callback(SimpleNamespace(url=request_url))

    async def title(self):
        return "Kiro"

    async def evaluate(self, _script):
        return {"user_agent": "CloakBrowser", "language": "en-US"}

    def on(self, event, callback):
        self.handlers.setdefault(event, []).append(callback)

    def remove_listener(self, event, callback):
        self.handlers.get(event, []).remove(callback)


class FakeBrowser:
    def __init__(self, page):
        self.page = page
        self.closed = False

    async def new_page(self):
        return self.page

    async def close(self):
        self.closed = True


class KiroBrowserFlowTest(unittest.IsolatedAsyncioTestCase):
    async def test_load_diagnostics_are_bounded_and_redacted(self):
        page = FakePage()
        page.main_frame = object()
        current = await self._add_session(page)
        flow._attach_load_diagnostics(current)

        def emit(event, value):
            for callback in page.handlers[event]:
                callback(value)

        request = SimpleNamespace(resource_type="document", frame=page.main_frame,
                                  is_navigation_request=lambda: True, url="https://secret.test/TOKEN")
        emit("response", SimpleNamespace(request=request, status=200))
        self.assertEqual(current.document_status, 200)
        child = SimpleNamespace(resource_type="document", frame=object(), is_navigation_request=lambda: True)
        emit("response", SimpleNamespace(request=child, status=403))
        self.assertEqual(current.document_status, 200)
        emit("requestfailed", SimpleNamespace(resource_type="script", failure="net::ERR_CONNECTION_RESET"))
        emit("requestfailed", SimpleNamespace(resource_type="script", failure="secret TOKEN"))
        emit("requestfailed", SimpleNamespace(resource_type="image", failure="net::ERR_FAILED"))
        emit("response", SimpleNamespace(request=SimpleNamespace(resource_type="script"), status=503))
        emit("pageerror", SimpleNamespace(name="TypeError", message="secret TOKEN"))
        emit("pageerror", SimpleNamespace(name="secret TOKEN"))
        emit("console", SimpleNamespace(type="error", text="secret TOKEN"))
        emit("console", SimpleNamespace(type="log", text="secret TOKEN"))
        self.assertEqual(current.console_errors, 1)
        self.assertEqual(current.page_errors, 2)
        self.assertEqual(len(current.load_events), 6)
        self.assertEqual(current.load_events[1]["code"], "ERR_CONNECTION_RESET")
        self.assertEqual(current.load_events[2]["code"], "other")
        self.assertNotIn("secret", repr(current.load_events))
        for _ in range(25):
            emit("pageerror", SimpleNamespace(name="Error"))
        self.assertEqual(len(current.load_events), 16)
        current.console_errors = current.page_errors = 10000
        emit("console", SimpleNamespace(type="error"))
        emit("pageerror", SimpleNamespace(name="Error"))
        self.assertEqual(current.console_errors, 10000)
        self.assertEqual(current.page_errors, 10000)
        emit("response", object())
        emit("requestfailed", object())

    async def test_load_diagnostics_attached_before_navigation(self):
        page = FakePage()
        browser = FakeBrowser(page)

        async def navigate(*_args, **_kwargs):
            for name in ("response", "requestfailed", "pageerror", "console"):
                self.assertIn(name, page.handlers)
            page.handlers["pageerror"][0](SimpleNamespace(name="SyntaxError"))

        page.goto = navigate
        with (
            patch.dict(sys.modules, {"cloakbrowser": SimpleNamespace(launch_async=AsyncMock(return_value=browser))}),
            patch("kiro_browser.flow.browser_kwargs", return_value={}),
        ):
            result = await flow.start_session(verification_url="https://view.awsapps.com/start/#/device")
        current = flow._sessions[result["session_id"]]
        self.assertEqual(current.page_errors, 1)

    async def asyncTearDown(self):
        await flow.close_all_sessions()

    async def _add_session(self, page):
        browser = FakeBrowser(page)
        current = flow.BrowserSession("kiro-test", browser, page, page.url)
        flow._sessions[current.session_id] = current
        return current

    async def test_start_uses_cloakbrowser_launcher_and_kiro_profile(self):
        page = FakePage()
        browser = FakeBrowser(page)
        launch = AsyncMock(return_value=browser)
        module = SimpleNamespace(launch_async=launch)
        kwargs = {"humanize": True, "headless": False, "proxy": "http://proxy.test:8080"}

        with (
            patch.dict(sys.modules, {"cloakbrowser": module}),
            patch("kiro_browser.flow.browser_kwargs", return_value=kwargs) as make_kwargs,
        ):
            result = await flow.start_session(
                verification_url="https://view.awsapps.com/start/#/device?user_code=ABCD-EFGH",
                proxy="http://proxy.test:8080",
                browser_mode="hidden",
                locale="en-US",
                timezone="Asia/Shanghai",
                fingerprint_seed=12345,
            )

        self.assertEqual(result["engine"], "cloakbrowser")
        self.assertTrue(result["session_reuse"])
        self.assertTrue(result["session_id"].startswith("kiro-"))
        launch.assert_awaited_once_with(**kwargs)
        make_kwargs.assert_called_once_with(
            "KIRO",
            "http://proxy.test:8080",
            mode="hidden",
            fingerprint_seed=12345,
            locale="en-US",
            timezone="Asia/Shanghai",
        )

    def test_navigation_allowlist_rejects_non_kiro_target(self):
        with self.assertRaises(flow.KiroBrowserFlowError):
            flow._allowed_navigation_url("https://example.com/form", stage="browser_start")
        with self.assertRaises(flow.KiroBrowserFlowError):
            flow._validated_callback_url("https://127.0.0.1:49152/oauth/callback")

    async def test_password_fills_both_fields_and_reuses_session(self):
        page = FakePage("https://us-east-1.sso.signin.aws/platform/d/signup")
        first = FakeElement()
        second = FakeElement()

        def advance():
            page.url = "https://view.awsapps.com/start/#/device"
            page.selectors.clear()
            page.selectors["button, input[type='submit']"] = [FakeElement(text="Allow access")]

        submit = FakeElement(on_click=advance)
        page.selectors["input[type='password']"] = [first, second]
        page.selectors["button[data-testid='test-primary-button']"] = [submit]
        await self._add_session(page)

        result = await flow.submit_password("kiro-test", "Secret-123", timeout_s=1)

        self.assertEqual(first.filled, ["Secret-123"])
        self.assertEqual(second.filled, ["Secret-123"])
        self.assertEqual(submit.clicks, 1)
        self.assertEqual(result["stage"], "device_consent")
        self.assertTrue(result["session_reuse"])
        self.assertEqual(result["telemetry_source"], "cloakbrowser_page_native")
        self.assertEqual(result["interaction"]["input_methods"], ["keyboard_events", "keyboard_events"])
        self.assertEqual(len(result["interaction"]["field_geometry"]), 2)
        self.assertIsNotNone(result["interaction"]["submit_geometry"])

    async def test_password_waits_for_both_visible_fields(self):
        page = FakePage("https://us-east-1.sso.signin.aws/platform/d/signup")
        first = FakeElement()
        second = FakeElement()
        submit = FakeElement()
        await self._add_session(page)

        async def finish_render():
            await asyncio.sleep(0.05)
            page.selectors["input[type='password']"] = [first, second]
            page.selectors["button[data-testid='test-primary-button']"] = [submit]

        def advance():
            page.url = "https://view.awsapps.com/start/#/device"
            page.selectors.clear()
            page.selectors["button, input[type='submit']"] = [FakeElement(text="Allow access")]

        submit.on_click = advance
        render = asyncio.create_task(finish_render())
        result = await flow.submit_password("kiro-test", "Secret-123", timeout_s=1)
        await render

        self.assertEqual(result["stage"], "device_consent")
        self.assertEqual(first.filled, ["Secret-123"])
        self.assertEqual(second.filled, ["Secret-123"])

    async def test_login_password_requires_rendered_login_evidence(self):
        for text, count, host, expected in (
            ("Sign in with your AWS Builder ID Forgot password", 1, "us-east-1.sso.signin.aws", "signin_password"),
            ("登录 AWS Builder ID 忘记密码", 1, "us-east-1.sso.signin.aws", "signin_password"),
            ("Create password Confirm password", 2, "us-east-1.sso.signin.aws", "password"),
            ("Sign in Forgot password", 2, "us-east-1.sso.signin.aws", "password"),
            ("Password", 1, "us-east-1.sso.signin.aws", "password"),
            ("Sign in Forgot password", 1, "example.test", "password"),
            ("Sign in Forgot password", 0, "us-east-1.sso.signin.aws", "unknown"),
        ):
            with self.subTest(text=text, count=count, host=host):
                page = FakePage(f"https://{host}/platform/d/login")
                page.body.text = text
                page.selectors["input[type='password']"] = [FakeElement() for _ in range(count)]
                self.assertEqual(await flow._classify_page(page), expected)

    async def test_email_login_branch_matches_displayed_account_without_password_input(self):
        for displayed, matches in (("Person@Example.com", True), ("other@example.com", False),
                                   ("notperson@example.com", False), ("", False)):
            with self.subTest(displayed=displayed):
                page = FakePage("https://us-east-1.sso.signin.aws/platform/d/login")
                page.selectors["input[type='email']"] = [FakeElement()]
                password = FakeElement()

                def show_login():
                    page.selectors["input[type='password']"] = [password]
                    page.body.text = f"Sign in with your AWS Builder ID Email {displayed} Change Forgot password"

                page.selectors["button[data-testid='test-primary-button']"] = [FakeElement(on_click=show_login)]
                await self._add_session(page)
                result = await flow.submit_email("kiro-test", "person@example.com", timeout_s=1)
                self.assertEqual(result["stage"], "signin_password")
                self.assertEqual(result["email_matches"], matches)
                self.assertFalse(result["otp_triggered"])
                self.assertEqual(password.filled, [])

    async def test_email_profile_and_otp_actions_follow_page_transitions(self):
        page = FakePage("https://us-east-1.sso.signin.aws/platform/d/login")
        email = FakeElement()
        signin_submit = FakeElement()
        page.selectors["input[type='email']"] = [email]
        page.selectors["button[data-testid='test-primary-button']"] = [signin_submit]
        await self._add_session(page)

        def show_profile():
            page.url = "https://profile.aws.amazon.com/?workflowID=id#/signup/enter-email"

        signin_submit.on_click = show_profile
        result = await flow.submit_email("kiro-test", "person@example.com", timeout_s=1)
        self.assertEqual(result["stage"], "profile")
        self.assertFalse(result["otp_triggered"])
        self.assertEqual(email.filled, ["person@example.com"])
        self.assertEqual(email.presses, ["Control+A", "Backspace"])
        self.assertEqual(result["interaction"]["source"], "cloakbrowser_page_native")
        self.assertIsNotNone(result["interaction"]["field_geometry"][0])
        self.assertIsNotNone(result["interaction"]["submit_geometry"])

        name = FakeElement()
        profile_submit = FakeElement()
        page.selectors.clear()
        page.selectors["input[autocomplete='name']"] = [name]
        page.selectors["button[data-testid='signup-next-button']"] = [profile_submit]

        def show_otp():
            page.url = "https://profile.aws.amazon.com/?workflowID=id#/signup/verify-otp"

        profile_submit.on_click = show_otp
        result = await flow.submit_profile("kiro-test", "Test User", timeout_s=1)
        self.assertEqual(result["stage"], "otp")
        self.assertTrue(result["otp_triggered"])
        self.assertEqual(name.filled, ["Test User"])
        self.assertEqual(result["interaction"]["input_methods"], ["keyboard_events"])

        otp = FakeElement()
        otp_submit = FakeElement()
        page.selectors.clear()
        page.selectors["input[autocomplete='one-time-code']"] = [otp]
        page.selectors["button[data-testid='email-verification-verify-button']"] = [otp_submit]

        def show_password():
            page.url = "https://us-east-1.sso.signin.aws/platform/d/signup"
            page.selectors.clear()
            page.selectors["input[type='password']"] = [FakeElement()]

        otp_submit.on_click = show_password
        result = await flow.submit_otp("kiro-test", "123456", timeout_s=1)
        self.assertEqual(result["stage"], "password")
        self.assertEqual(otp.filled, ["123456"])
        self.assertEqual(result["interaction"]["input_methods"], ["keyboard_events"])

    async def test_signin_routes_require_visible_form_evidence(self):
        for route in ("login", "signup"):
            page = FakePage("https://us-east-1.sso.signin.aws/platform/d/" + route)
            self.assertEqual(await flow._classify_page(page), "unknown")
            page.selectors["input[type='password']"] = [FakeElement(visible=False)]
            self.assertEqual(await flow._classify_page(page), "unknown")
            page.selectors["input[type='email']"] = [FakeElement()]
            self.assertEqual(await flow._classify_page(page), "signin_email")
            page.selectors.clear()
            page.selectors["input[type='password']"] = [FakeElement()]
            self.assertEqual(await flow._classify_page(page), "password")

    async def test_signup_route_does_not_override_visible_profile_or_otp(self):
        for selector, expected in (
            ("button[data-testid='signup-next-button']", "profile"),
            ("button[data-testid='email-verification-verify-button']", "otp"),
        ):
            page = FakePage("https://us-east-1.sso.signin.aws/platform/d/signup")
            page.selectors[selector] = [FakeElement()]
            self.assertEqual(await flow._classify_page(page), expected)

    async def test_wait_stage_ignores_signup_route_until_form_is_visible(self):
        page = FakePage("https://us-east-1.sso.signin.aws/platform/d/signup")
        current = await self._add_session(page)
        async def render_form():
            await asyncio.sleep(0.03)
            page.selectors["button[data-testid='signup-next-button']"] = [FakeElement()]
        render = asyncio.create_task(render_form())
        try:
            result = await flow._await_stage(current, {"password", "profile"}, 1)
        finally:
            await render
        self.assertEqual(result["stage"], "profile")

    async def test_email_waits_for_device_redirect_and_visible_signin_form(self):
        page = FakePage("https://view.awsapps.com/start/#/device")
        email = FakeElement()
        submit = FakeElement()
        await self._add_session(page)

        async def finish_redirect():
            await asyncio.sleep(0.05)
            page.url = "https://us-east-1.signin.aws/platform/d/login"
            page.selectors["input[type='email']"] = [email]
            page.selectors["button[data-testid='test-primary-button']"] = [submit]

        def show_profile():
            page.url = "https://profile.aws.amazon.com/?workflowID=id#/signup/enter-email"

        submit.on_click = show_profile
        redirect = asyncio.create_task(finish_redirect())
        result = await flow.submit_email("kiro-test", "person@example.com", timeout_s=1)
        await redirect

        self.assertEqual(result["stage"], "profile")
        self.assertEqual(email.filled, ["person@example.com"])

    async def test_device_consent_never_clicks_deny(self):
        page = FakePage()
        deny = FakeElement(text="Deny")

        def approve():
            page.body.text = "Request approved. You may close this window."

        allow = FakeElement(text="Allow", on_click=approve)
        page.selectors["button, input[type='submit']"] = [deny, allow]
        await self._add_session(page)

        result = await flow.complete_device("kiro-test", timeout_s=1)

        self.assertEqual(result["stage"], "complete")
        self.assertEqual(deny.clicks, 0)
        self.assertEqual(allow.clicks, 1)

    async def test_consent_access_buttons_in_either_order(self):
        for reverse in (False, True):
            page = FakePage()
            deny = FakeElement(text="Deny access")
            allow = FakeElement(text="Allow access")
            buttons = [deny, allow]
            page.selectors["button, input[type='submit']"] = buttons[::-1] if reverse else buttons
            self.assertTrue(await flow._click_consent(page))
            self.assertEqual((deny.clicks, allow.clicks), (0, 1))

    async def test_consent_waits_for_disabled_confirm(self):
        page = FakePage()
        cancel = FakeElement(text="Cancel")
        confirm = FakeElement(text="Confirm and continue", enabled=False)
        page.selectors["button, input[type='submit']"] = [confirm, cancel]
        self.assertFalse(await flow._click_consent(page))
        self.assertEqual((confirm.clicks, cancel.clicks), (0, 0))
        confirm.enabled = True
        self.assertTrue(await flow._click_consent(page))
        self.assertEqual((confirm.clicks, cancel.clicks), (1, 0))

    async def test_consent_does_not_guess_unknown_or_negative_action(self):
        for label in ("Deny access", "Cancel", "Do not allow", "Allow no thanks", "Show details", ""):
            page = FakePage()
            button = FakeElement(text=label)
            page.selectors["button, input[type='submit']"] = [button]
            self.assertFalse(await flow._click_consent(page))
            self.assertEqual(button.clicks, 0)

    async def test_consent_detached_allow_rechecks_page_without_clicking_deny(self):
        page = FakePage()
        deny = FakeElement(text="Deny access")
        allow = FakeElement(text="Allow access")

        async def detach(**_kwargs):
            page.selectors["button, input[type='submit']"] = [deny]
            raise RuntimeError("Element is not attached to the DOM")

        allow.click = detach
        page.selectors["button, input[type='submit']"] = [allow, deny]
        self.assertFalse(await flow._click_consent(page))
        self.assertFalse(await flow._click_consent(page))
        self.assertEqual(deny.clicks, 0)

    async def test_consent_uses_pinned_node_after_button_order_changes(self):
        page = FakePage()
        deny = FakeElement(text="Deny access")
        allow = FakeElement(text="Allow access")

        async def reorder():
            page.selectors["button, input[type='submit']"] = [deny, allow]
            return allow

        async def pin(**_kwargs):
            return await reorder()
        allow.element_handle = pin
        page.selectors["button, input[type='submit']"] = [allow, deny]
        self.assertTrue(await flow._click_consent(page))
        self.assertEqual((allow.clicks, deny.clicks), (1, 0))

    async def test_actual_aws_consent_outcomes(self):
        for text, expected in (
            ("You have denied the request for access. You have not allowed Amazon Q Developer for command line to access your data in Kiro. You can close this window.", "error"),
            ("You have allowed Amazon Q Developer for command line to access your data in Kiro. You can close this window.", "complete"),
        ):
            page = FakePage()
            page.body.text = text
            self.assertEqual(await flow._classify_page(page), expected)

    async def test_runtime_authorize_captures_loopback_callback(self):
        page = FakePage()
        page.goto_request_url = "http://127.0.0.1:49152/oauth/callback?code=auth-code&state=expected"
        await self._add_session(page)

        result = await flow.runtime_authorize(
            "kiro-test",
            authorization_url="https://oidc.us-east-1.amazonaws.com/authorize?client_id=client",
            callback_url="http://127.0.0.1:49152/oauth/callback",
            expected_state="expected",
            timeout_s=1,
        )

        self.assertEqual(result["code"], "auth-code")
        self.assertEqual(result["state"], "expected")
        self.assertEqual(result["engine"], "cloakbrowser")

    async def test_runtime_authorize_rejects_state_mismatch(self):
        page = FakePage()
        page.goto_request_url = "http://127.0.0.1:49152/oauth/callback?code=auth-code&state=wrong"
        await self._add_session(page)

        with self.assertRaisesRegex(flow.KiroBrowserFlowError, "state mismatch"):
            await flow.runtime_authorize(
                "kiro-test",
                authorization_url="https://oidc.us-east-1.amazonaws.com/authorize",
                callback_url="http://127.0.0.1:49152/oauth/callback",
                expected_state="expected",
                timeout_s=1,
            )

    async def test_blank_awsapps_page_is_unknown_not_consent(self):
        page = FakePage()
        self.assertEqual(await flow._classify_page(page), "unknown")
        page.selectors["button, input[type='submit']"] = [FakeElement(text="Allow access")]
        self.assertEqual(await flow._classify_page(page), "device_consent")

    async def test_wrong_page_stops_before_filling_any_control(self):
        page = FakePage()
        deny = FakeElement(text="Deny access")
        allow = FakeElement(text="Allow access")
        page.selectors["button, input[type='submit']"] = [deny, allow]
        await self._add_session(page)
        with self.assertRaisesRegex(flow.KiroBrowserFlowError, "current=device_consent"):
            await flow.submit_email("kiro-test", "person@example.com", timeout_s=1)
        self.assertEqual((deny.clicks, allow.clicks), (0, 0))

    async def test_profile_does_not_fill_email_on_wrong_page(self):
        page = FakePage("https://profile.aws.amazon.com/#/signup/verify-otp")
        email = FakeElement()
        page.selectors["input[type='email']"] = [email]
        await self._add_session(page)
        with self.assertRaisesRegex(flow.KiroBrowserFlowError, "current=otp"):
            await flow.submit_profile("kiro-test", "Test User", email="person@example.com", timeout_s=1)
        self.assertEqual(email.filled, [])

    async def test_unknown_page_wait_is_bounded_and_redacted(self):
        page = FakePage("https://profile.aws.amazon.com/?token=private#loading")
        await self._add_session(page)
        with self.assertRaises(flow.KiroBrowserFlowError) as raised:
            await flow.submit_profile("kiro-test", "Secret Name", timeout_s=0.1)
        self.assertIn("current=unknown", str(raised.exception))
        self.assertNotIn("private", str(raised.exception))
        self.assertNotIn("Secret Name", str(raised.exception))
        self.assertTrue(raised.exception.input_not_started)

    async def test_post_submit_timeout_never_claims_input_not_started(self):
        page = FakePage("https://us-east-1.signin.aws/platform/d/login")
        field = FakeElement()
        page.selectors["input[type='email']"] = [field]
        page.selectors["button[data-testid='test-primary-button']"] = [FakeElement()]
        await self._add_session(page)
        with self.assertRaises(flow.KiroBrowserFlowError) as raised:
            await flow.submit_email("kiro-test", "person@example.com", timeout_s=0.1)
        self.assertFalse(raised.exception.input_not_started)
        self.assertEqual(field.filled, ["person@example.com"])

    async def test_snapshot_diagnostics_only_include_counts_and_readiness(self):
        page = FakePage()
        current = await self._add_session(page)
        page.evaluate = AsyncMock(return_value={"document_ready": "complete", "body_text_length": 0,
            "visible_inputs": 0, "visible_buttons": 0, "secret": "private", "body": "private"})
        result = await flow._snapshot(current)
        self.assertEqual(result["page_diagnostics"], {"document_ready": "complete", "body_text_length": 0,
            "visible_inputs": 0, "visible_buttons": 0})

    async def test_close_removes_only_requested_session(self):
        first = await self._add_session(FakePage())
        second = flow.BrowserSession("kiro-other", FakeBrowser(FakePage()), FakePage(), "https://view.awsapps.com/start")
        flow._sessions[second.session_id] = second

        self.assertTrue(await flow.close_session(first.session_id))
        self.assertNotIn(first.session_id, flow._sessions)
        self.assertIn(second.session_id, flow._sessions)


if __name__ == "__main__":
    unittest.main()
