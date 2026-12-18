import unittest
from unittest.mock import AsyncMock, patch

from ams.solve import (
    _NetworkObserver,
    _observation_kind,
    _public_state,
    _sanitize_password_cookies,
    _sanitize_password_submit_result,
    solve_ams,
    submit_password_diagnostic,
)


class _FakeContext:
    def __init__(self):
        self.added_cookies = []
        self.cookie_queries = []
        self.cookies_result = [{
            "name": "session",
            "value": "updated",
            "domain": "signin.example",
            "path": "/",
            "expires": -1,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
        }]

    async def add_cookies(self, _cookies):
        self.added_cookies.extend(_cookies)
        return None

    async def cookies(self, urls=None):
        self.cookie_queries.append(urls)
        return self.cookies_result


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
        self.goto_url = None
        self.submit_result = None
        self.verify_visible = False
        self.handlers = {}
        self.listeners_before_goto = False
        self.frames = []

    async def goto(self, url=None, *_args, **_kwargs):
        self.goto_url = url
        self.listeners_before_goto = all(
            event in self.handlers for event in ("request", "response", "framenavigated")
        )
        self.events.append("goto")
        return None

    def on(self, event, callback):
        self.handlers.setdefault(event, []).append(callback)

    def emit(self, event, payload):
        for callback in self.handlers.get(event, []):
            callback(payload)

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


class _FakeFrame:
    def __init__(self, url, parent_frame=None):
        self.url = url
        self.parent_frame = parent_frame


class _FakeRequest:
    def __init__(
        self, url, *, method="GET", resource_type="xhr", headers=None,
        post_data=None, frame=None, redirected_from=None,
    ):
        self.url = url
        self.method = method
        self.resource_type = resource_type
        self.headers = headers or {}
        self.post_data = post_data
        self.frame = frame
        self.redirected_from = redirected_from

    async def all_headers(self):
        return self.headers


class _FakeResponse:
    def __init__(self, request, status=200, headers=None):
        self.request = request
        self.status = status
        self.headers = headers or {}

    async def all_headers(self):
        return self.headers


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
        self.assertEqual(result["network_observations"], [])
        self.assertEqual(result["frame_origin_summary"], {
            "initial_page_url": "https://signin.example/signup",
            "initial_page_origin": "https://signin.example",
            "final_page_url": "https://signin.example/signup",
            "final_page_origin": "https://signin.example",
            "frame_urls": [],
            "frame_origins": [],
            "redirects": [],
        })
        self.assertEqual(page.front_calls, 1)
        self.assertTrue(page.listeners_before_goto)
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
        self.assertTrue(page.route_pattern.fullmatch("https://signin.example/"))
        self.assertFalse(page.route_pattern.fullmatch(
            "https://signin.example/signup?code=other"
        ))
        self.assertFalse(page.route_pattern.fullmatch(
            "https://signin.example/signup/api/execute"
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
        self.assertIn("frame_origin_summary", result)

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
            "iframeSrcs": ["https://captcha.example/challenge?token=frame-secret#guess"],
            "visibleButtonCount": 1,
            "console_errors": ["client error"],
            "page_errors": ["page error"],
            "request_failures": ["GET challenge: net::ERR_FAILED"],
        })
        self.assertEqual(state["click_count"], 2)
        self.assertEqual(state["trusted_click_count"], 1)
        self.assertEqual(state["last_target"], "button.verify")
        self.assertEqual(state["iframe_count"], 1)
        self.assertEqual(state["iframe_srcs"], ["https://captcha.example/challenge"])
        self.assertEqual(state["request_failures"], ["GET challenge: net::ERR_FAILED"])

    async def test_network_observer_allowlists_and_sanitizes_widget_traffic(self):
        page = _FakePage([])
        observer = _NetworkObserver("https://images.example/assets/client.js")
        observer.install(page)
        parent = _FakeFrame("https://signin.example/signup?one-time=page-secret")
        frame = _FakeFrame(
            "https://widget.example/frame?sessionId=frame-secret#accessCode",
            parent_frame=parent,
        )
        redirected_from = _FakeRequest(
            "https://captcha.example/submit?redemptionToken=redirect-secret"
        )
        request = _FakeRequest(
            "https://captcha.example/submit?guess=image-secret#token",
            method="POST",
            headers={
                "Origin": "https://signin.example?token=origin-secret",
                "Referer": "https://signin.example/signup?sessionId=referer-secret",
                "Sec-Fetch-Dest": "empty",
                "Sec-Fetch-Mode": "cors",
                "Sec-Fetch-Site": "cross-site",
                "Accept": "application/json",
                "Content-Type": "application/json",
                "Accept-Language": "en-US",
                "User-Agent": "Diagnostic UA",
                "Sec-CH-UA": '"Chromium";v="126"',
                "Sec-CH-UA-Mobile": "?0",
                "Sec-CH-UA-Platform": '"Windows"',
                "Cookie": "session=cookie-secret",
                "Authorization": "Bearer authorization-secret",
                "X-Unknown": "unknown-secret",
            },
            post_data=(
                '{"guess":"guess-secret","accessCode":"access-secret",'
                '"sessionId":"session-secret","redemptionToken":"token-secret"}'
            ),
            frame=frame,
            redirected_from=redirected_from,
        )
        response = _FakeResponse(
            request,
            status=200,
            headers={
                "Content-Type": "application/json",
                "Set-Cookie": "session=response-cookie-secret",
                "X-Amzn-RequestId": "response-id-secret",
            },
        )
        ignored = _FakeRequest(
            "https://captcha.example/telemetry?token=ignored-secret",
            headers={"Cookie": "ignored-cookie-secret"},
            frame=frame,
        )
        image = _FakeRequest(
            "https://images.example/puzzle.png?guess=image-query-secret",
            resource_type="image",
            headers={"Referer": "https://widget.example/frame?token=image-referer-secret"},
            frame=frame,
        )
        outside_image = _FakeRequest(
            "https://unrelated.example/banner.png?token=outside-image-secret",
            resource_type="image",
            frame=frame,
        )

        page.emit("request", request)
        page.emit("response", response)
        page.emit("request", ignored)
        page.emit("request", image)
        page.emit("request", outside_image)
        page.emit("framenavigated", frame)
        observations = await observer.finish()

        submit = next(item for item in observations if item.get("kind") == "submit")
        self.assertEqual(
            submit["request_body_keys"],
            ["accessCode", "guess", "redemptionToken", "sessionId"],
        )
        self.assertEqual(submit["endpoint"], "https://captcha.example/submit")
        self.assertEqual(submit["redirect_source"], "https://captcha.example/submit")
        self.assertEqual(submit["redirect_target"], "https://captcha.example/submit")
        self.assertEqual(submit["frame_url"], "https://widget.example/frame")
        self.assertEqual(submit["frame_origin"], "https://widget.example")
        self.assertEqual(submit["request_headers"]["origin"], "https://signin.example")
        self.assertEqual(
            submit["request_headers"]["referer"], "https://signin.example/signup"
        )
        self.assertEqual(submit["request_headers"]["sec-fetch-mode"], "cors")
        self.assertNotIn("cookie", submit["request_headers"])
        self.assertNotIn("authorization", submit["request_headers"])
        self.assertNotIn("x-unknown", submit["request_headers"])
        self.assertEqual(submit["status"], 200)
        self.assertEqual(
            submit["response_header_names"],
            ["content-type", "set-cookie", "x-amzn-requestid"],
        )
        self.assertFalse(any(item.get("endpoint", "").endswith("/telemetry") for item in observations))
        self.assertIn(
            "https://images.example/puzzle.png",
            [item.get("endpoint") for item in observations],
        )
        self.assertNotIn(
            "https://unrelated.example/banner.png",
            [item.get("endpoint") for item in observations],
        )
        frame_event = next(item for item in observations if item["event"] == "frame_navigated")
        self.assertEqual(frame_event["frame_url"], "https://widget.example/frame")
        page.url = "https://signin.example/complete?token=final-secret#done"
        page.frames = [parent, frame, frame]
        summary = observer.frame_origin_summary(
            page, "https://signin.example/signup?token=initial-secret#start"
        )
        self.assertEqual(summary["initial_page_url"], "https://signin.example/signup")
        self.assertEqual(summary["initial_page_origin"], "https://signin.example")
        self.assertEqual(summary["final_page_url"], "https://signin.example/complete")
        self.assertEqual(summary["final_page_origin"], "https://signin.example")
        self.assertEqual(summary["frame_urls"], ["https://widget.example/frame"])
        self.assertEqual(summary["frame_origins"], ["https://widget.example"])
        self.assertEqual(summary["redirects"], [{
            "source": "https://captcha.example/submit",
            "target": "https://captcha.example/submit",
        }])
        serialized = repr(observations)
        for secret in (
            "page-secret", "frame-secret", "redirect-secret", "image-secret",
            "origin-secret", "referer-secret", "cookie-secret", "authorization-secret",
            "unknown-secret", "guess-secret", "access-secret", "session-secret",
            "token-secret", "response-cookie-secret", "response-id-secret",
            "ignored-secret", "image-query-secret", "image-referer-secret",
            "outside-image-secret",
        ):
            self.assertNotIn(secret, serialized)

    def test_network_observer_keeps_fixed_endpoints_without_cdn_match(self):
        cdn = "https://cdn.example/assets/client.js"
        for path, expected in (
            ("/challenge", "challenge"),
            ("/amcs/image", "amcs_image"),
            ("/amcs/verify", "amcs_verify"),
            ("/submit", "submit"),
        ):
            self.assertEqual(
                _observation_kind(f"https://api.example{path}?token=secret", "xhr", cdn),
                expected,
            )
        self.assertEqual(
            _observation_kind("https://cdn.example/image.png?token=secret", "image", cdn),
            "image_cdn",
        )
        self.assertEqual(
            _observation_kind("https://other.example/image.png?token=secret", "image", cdn),
            "",
        )

    async def test_network_observer_is_bounded_to_forty_records(self):
        page = _FakePage([])
        observer = _NetworkObserver("https://images.example/client.js")
        observer.install(page)
        frame = _FakeFrame("https://widget.example/frame", parent_frame=object())
        for index in range(55):
            page.emit("request", _FakeRequest(
                f"https://images.example/{index}.png?token=secret-{index}",
                resource_type="image",
                frame=frame,
            ))

        observations = await observer.finish()

        self.assertEqual(len(observations), 40)
        self.assertNotIn("token=", repr(observations))

    async def test_network_observer_reports_form_keys_without_values(self):
        page = _FakePage([])
        observer = _NetworkObserver("https://cdn.example/widget.js")
        observer.install(page)
        request = _FakeRequest(
            "https://api.example/amcs/verify",
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            post_data=(
                "sessionId=session-secret&guess=guess-secret&"
                "sessionId=duplicate-secret"
            ),
        )

        page.emit("request", request)
        observations = await observer.finish()

        self.assertEqual(observations[0]["request_body_keys"], ["guess", "sessionId"])
        self.assertNotIn("session-secret", repr(observations))
        self.assertNotIn("guess-secret", repr(observations))
        self.assertNotIn("duplicate-secret", repr(observations))

    async def test_network_observer_detects_json_body_under_form_content_type(self):
        page = _FakePage([])
        observer = _NetworkObserver("https://cdn.example/widget.js")
        observer.install(page)
        request = _FakeRequest(
            "https://api.example/challenge",
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            post_data='{"redemptionToken":"token-secret"}',
        )

        page.emit("request", request)
        observations = await observer.finish()

        self.assertEqual(observations[0]["request_body_keys"], ["redemptionToken"])
        self.assertEqual(observations[0]["body_encoding"], "json")
        self.assertGreater(observations[0]["body_length"], 0)
        self.assertNotIn("token-secret", repr(observations))

    async def test_network_observer_detects_form_body_encoding_without_values(self):
        page = _FakePage([])
        observer = _NetworkObserver("https://cdn.example/widget.js")
        observer.install(page)
        request = _FakeRequest(
            "https://api.example/amcs/verify",
            method="POST",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            post_data="sessionId=session-secret&guess=guess-secret",
        )

        page.emit("request", request)
        observations = await observer.finish()

        self.assertEqual(observations[0]["body_encoding"], "form-urlencoded")
        self.assertEqual(observations[0]["body_length"], len(request.post_data.encode("utf-8")))
        self.assertNotIn("session-secret", repr(observations))
        self.assertNotIn("guess-secret", repr(observations))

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

    async def test_password_diagnostic_restores_session_and_returns_allowlist(self):
        page = _FakePage([])
        page.submit_result = {
            "attempted": True,
            "status": 200,
            "ok": True,
            "redirect": True,
            "requestId": "request-id",
            "errorCode": "",
            "responseShape": {"type": "object", "keys": ["redirect"]},
            "completion": {
                "workflowStateHandle": "workflow-state-handle",
                "state": "workflow-state",
                "workflowResultHandle": "workflow-result-handle",
                "redirectUrl": "https://signin.example/sensitive-complete-url",
                "cookie": "sensitive-cookie",
            },
            "body": "sensitive-response",
            "data": {"secret": "sensitive-response"},
            "cookies": [{"value": "sensitive-cookie"}],
        }
        page.context.cookies_result = [
            {
                "name": "session",
                "value": "updated-session-cookie",
                "domain": ".signin.example",
                "path": "/",
                "expires": 1_900_000_000,
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
                "partitionKey": "must-not-return",
            },
            {
                "name": "foreign",
                "value": "foreign-cookie",
                "domain": "other.example",
                "path": "/",
                "expires": -1,
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            },
        ]
        browser = _FakeBrowser(page)

        with patch(
            "ams.solve.cloakbrowser.launch_async",
            new=AsyncMock(return_value=browser),
        ) as launch:
            result = await submit_password_diagnostic(
                page_url="https://signin.example/signup",
                api_url="https://signin.example/signup/api/execute",
                payload={"encryptedPassword": "sensitive-jwe"},
                cookies=[{"name": "session", "value": "sensitive-cookie"}],
                proxy="http://proxy.example:8080",
                user_agent="Diagnostic UA",
                headers={"x-amzn-requestid": "request-id"},
                timeout_s=30,
                browser_mode="hidden",
            )

        self.assertEqual(result["status"], 200)
        self.assertEqual(result["requestId"], "request-id")
        self.assertEqual(result["errorCode"], "")
        self.assertEqual(result["completion"], {
            "workflowStateHandle": "workflow-state-handle",
            "state": "workflow-state",
            "workflowResultHandle": "workflow-result-handle",
        })
        self.assertEqual(result["cookies"], [{
            "name": "session",
            "value": "updated-session-cookie",
            "domain": ".signin.example",
            "path": "/",
            "expires": 1_900_000_000,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
        }])
        self.assertEqual(
            page.context.cookie_queries, ["https://signin.example/signup"]
        )
        self.assertNotIn("sensitive", repr(result))
        self.assertNotIn("foreign-cookie", repr(result))
        self.assertNotIn("partitionKey", repr(result))
        self.assertEqual(page.context.added_cookies[0]["value"], "sensitive-cookie")
        self.assertEqual(page.events[:3], ["route", "goto", "password_submit"])
        self.assertEqual(page.goto_url, "https://signin.example/")
        self.assertNotIn("/signup", page.goto_url)
        kwargs = launch.await_args.kwargs
        self.assertEqual(kwargs["proxy"], "http://proxy.example:8080")
        self.assertIn("--user-agent=Diagnostic UA", kwargs["args"])

    def test_password_diagnostic_drops_completion_without_successful_redirect(self):
        completion = {
            "workflowStateHandle": "workflow-state-handle",
            "state": "workflow-state",
            "workflowResultHandle": "workflow-result-handle",
        }

        for update in (
            {"ok": False, "redirect": True},
            {"ok": True, "redirect": False},
            {"ok": True, "redirect": True, "completion": {"state": "partial"}},
        ):
            raw = {
                "attempted": True,
                "status": 200,
                "ok": True,
                "redirect": True,
                "requestId": "request-id",
                "errorCode": "",
                "responseShape": {"type": "object"},
                "completion": completion,
                "cookies": [{
                    "name": "session",
                    "value": "must-not-return",
                    "domain": "signin.example",
                    "path": "/",
                    "expires": -1,
                    "httpOnly": True,
                    "secure": True,
                    "sameSite": "Lax",
                }],
            }
            raw.update(update)
            result = _sanitize_password_submit_result(raw)
            self.assertNotIn("completion", result)
            self.assertNotIn("cookies", result)

    def test_password_cookie_sanitizer_enforces_scope_fields_and_limits(self):
        base = {
            "name": "session",
            "value": "updated-session-cookie",
            "domain": ".signin.example",
            "path": "/signup",
            "expires": 1_900_000_000,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
            "partitionKey": "must-not-return",
        }
        candidates = [
            base,
            {**base, "name": "foreign", "domain": "other.example"},
            {**base, "name": "long", "value": "x" * 16_385},
            {**base, "name": "wrong-path", "path": "/admin"},
            {**base, "name": "bad-samesite", "sameSite": "Unknown"},
        ]

        result = _sanitize_password_cookies(
            candidates, "https://signin.example/signup/password"
        )

        self.assertEqual(len(result), 1)
        self.assertEqual(set(result[0]), {
            "name", "value", "domain", "path", "expires",
            "httpOnly", "secure", "sameSite",
        })
        self.assertNotIn("must-not-return", repr(result))
        self.assertNotIn("foreign", repr(result))

    async def test_password_diagnostic_does_not_read_cookies_on_failure(self):
        page = _FakePage([])
        page.submit_result = {
            "attempted": True,
            "status": 400,
            "ok": False,
            "redirect": False,
            "requestId": "request-id",
            "errorCode": "AUTHENTICATION_FAILED",
            "responseShape": {"type": "object"},
        }
        browser = _FakeBrowser(page)

        with patch(
            "ams.solve.cloakbrowser.launch_async",
            new=AsyncMock(return_value=browser),
        ):
            result = await submit_password_diagnostic(
                page_url="https://signin.example/signup",
                api_url="https://signin.example/signup/api/execute",
                payload={"stepId": "password"},
            )

        self.assertFalse(result["ok"])
        self.assertNotIn("cookies", result)
        self.assertEqual(page.context.cookie_queries, [])

    def test_password_diagnostic_sanitizer_drops_unknown_sensitive_fields(self):
        result = _sanitize_password_submit_result({
            "attempted": True,
            "status": 200,
            "ok": True,
            "redirect": True,
            "requestId": "request-id",
            "responseShape": {
                "type": "object",
                "keys": ["redirect"],
                "rawValue": "sensitive-shape-value",
            },
            "password": "sensitive-password",
            "accessCode": "sensitive-access-code",
            "body": "sensitive-body",
            "cookies": [{"value": "sensitive-cookie"}],
        })

        self.assertEqual(
            set(result),
            {"attempted", "status", "ok", "redirect", "requestId", "errorCode", "responseShape"},
        )
        self.assertNotIn("sensitive", repr(result))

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
