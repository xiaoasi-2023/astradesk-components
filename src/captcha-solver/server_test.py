import unittest
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError

from server import AMSSolveRequest, XaiSessionStartRequest, kiro_ams_solve, xai_session_start


class XaiSessionStartRequestTest(unittest.IsolatedAsyncioTestCase):
    async def test_start_forwards_attempt_fingerprint_to_browser_flow(self):
        request = XaiSessionStartRequest(
            signup_url="https://accounts.x.ai/sign-up",
            proxy="http://127.0.0.1:7897",
            timeout_s=180,
            browser_mode="hidden",
            locale="en-US",
            timezone="America/Los_Angeles",
            fingerprint_seed=12345,
        )
        expected = {"ok": True, "session_id": "xai-test"}

        with (
            patch("server._assert_public_url"),
            patch(
                "xai_browser.flow.start_session",
                new=AsyncMock(return_value=expected),
            ) as start_session,
        ):
            result = await xai_session_start(request)

        self.assertEqual(result, expected)
        start_session.assert_awaited_once_with(
            signup_url="https://accounts.x.ai/sign-up",
            proxy="http://127.0.0.1:7897",
            timeout_s=180,
            browser_mode="hidden",
            locale="en-US",
            timezone="America/Los_Angeles",
            fingerprint_seed=12345,
        )

    def test_start_rejects_invalid_fingerprint_seed(self):
        with self.assertRaises(ValidationError):
            XaiSessionStartRequest(
                signup_url="https://accounts.x.ai/sign-up",
                fingerprint_seed=9999,
            )


class AMSSolveRequestTest(unittest.IsolatedAsyncioTestCase):
    def test_timeout_window_supports_manual_challenge(self):
        request = AMSSolveRequest(
            page_url="https://signin.example/signup",
            captcha_token="redemption-token",
            captcha_cdn="https://captcha.example/client.js",
        )
        self.assertEqual(request.timeout_s, 300)
        with self.assertRaises(ValidationError):
            AMSSolveRequest(
                page_url=request.page_url,
                captcha_token=request.captcha_token,
                captcha_cdn=request.captcha_cdn,
                timeout_s=601,
            )

    async def test_route_forwards_official_ams_fields(self):
        request = AMSSolveRequest(
            page_url="https://signin.example/signup",
            captcha_token="redemption-token",
            captcha_cdn="https://captcha.example/client.js",
            cookies=[{"name": "session", "value": "value"}],
            proxy="http://proxy.example:8080",
            user_agent="Mozilla/5.0",
            timeout_s=45,
            browser_mode="hidden",
        )
        expected = {"solved": True, "accessCode": "ams-access-code"}

        with (
            patch("server._assert_public_url"),
            patch("server._log_solve"),
            patch("ams.solve.solve_ams", new=AsyncMock(return_value=expected)) as solve_ams,
        ):
            result = await kiro_ams_solve(request)

        self.assertEqual(result["accessCode"], "ams-access-code")
        self.assertEqual(result["type"], "awsams")
        solve_ams.assert_awaited_once_with(
            page_url=request.page_url,
            captcha_token=request.captcha_token,
            captcha_cdn=request.captcha_cdn,
            captcha_ces=request.captcha_ces,
            cookies=request.cookies,
            proxy=request.proxy,
            user_agent=request.user_agent,
            timeout_s=request.timeout_s,
            browser_mode=request.browser_mode,
            show_challenge_on_load=request.show_challenge_on_load,
            submit_password=request.submit_password,
            password_payload=request.password_payload,
            password_api_url=request.password_api_url,
            password_headers=request.password_headers,
            password_referer=request.password_referer,
        )

    async def test_route_forwards_atomic_password_submission(self):
        request = AMSSolveRequest(
            page_url="https://signin.example/signup",
            captcha_token="redemption-token",
            captcha_cdn="https://captcha.example/client.js",
            submit_password=True,
            password_payload={"stepId": "password", "inputs": []},
            password_api_url="https://signin.example/api/execute",
            password_headers={"x-amzn-requestid": "request-id"},
            password_referer="https://signin.example/signup",
        )
        expected = {
            "solved": True,
            "accessCode": "ams-access-code",
            "passwordSubmitted": True,
            "passwordSubmitResult": {"status": 200, "data": {"redirect": {"url": "done"}}},
        }

        with (
            patch("server._assert_public_url"),
            patch("server._log_solve"),
            patch("ams.solve.solve_ams", new=AsyncMock(return_value=expected)) as solve_ams,
        ):
            result = await kiro_ams_solve(request)

        self.assertTrue(result["passwordSubmitted"])
        kwargs = solve_ams.await_args.kwargs
        self.assertTrue(kwargs["submit_password"])
        self.assertEqual(kwargs["password_payload"]["stepId"], "password")
        self.assertEqual(kwargs["password_api_url"], "https://signin.example/api/execute")

    async def test_route_flattens_ams_click_diagnostics_for_logs(self):
        request = AMSSolveRequest(
            page_url="https://signin.example/signup",
            captcha_token="redemption-token",
            captcha_cdn="https://captcha.example/client.js",
        )
        failed = {
            "solved": False,
            "error": "timed out",
            "ams_state": {
                "phase": "challenge_displayed",
                "trusted_click_count": 1,
                "iframe_count": 2,
                "visible_button_count": 1,
            },
        }

        with (
            patch("server._assert_public_url"),
            patch("server._log_solve") as log_solve,
            patch("ams.solve.solve_ams", new=AsyncMock(return_value=failed)),
        ):
            result = await kiro_ams_solve(request)

        self.assertEqual(result["phase"], "challenge_displayed")
        self.assertEqual(result["clicks"], 1)
        self.assertEqual(result["widget_frames"], 2)
        self.assertTrue(result["widget_visible"])
        log_solve.assert_called_once()


if __name__ == "__main__":
    unittest.main()
