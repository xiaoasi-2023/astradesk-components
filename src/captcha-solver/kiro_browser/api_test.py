import unittest
from unittest.mock import AsyncMock, patch

from fastapi import FastAPI, HTTPException

from kiro_browser.api import StartRequest, register_kiro_browser, start


class KiroBrowserAPITest(unittest.IsolatedAsyncioTestCase):
    async def test_start_route_forwards_browser_identity(self):
        request = StartRequest(
            verification_url="https://view.awsapps.com/start/#/device",
            proxy="http://proxy.test:8080",
            browser_mode="hidden",
            locale="en-US",
            timezone="Asia/Shanghai",
            fingerprint_seed=12345,
        )
        expected = {"ok": True, "session_id": "kiro-test"}
        with patch("kiro_browser.api.flow.start_session", new=AsyncMock(return_value=expected)) as call:
            result = await start(request)

        self.assertEqual(result, expected)
        call.assert_awaited_once_with(
            verification_url=request.verification_url,
            proxy=request.proxy,
            timeout_s=120,
            browser_mode="hidden",
            locale="en-US",
            timezone="Asia/Shanghai",
            fingerprint_seed=12345,
        )

    async def test_flow_error_is_structured_http_conflict(self):
        request = StartRequest(verification_url="https://view.awsapps.com/start")
        from kiro_browser.flow import KiroBrowserFlowError

        with patch(
            "kiro_browser.api.flow.start_session",
            new=AsyncMock(side_effect=KiroBrowserFlowError("not ready", stage="signin_email", retryable=True)),
        ):
            with self.assertRaises(HTTPException) as raised:
                await start(request)

        self.assertEqual(raised.exception.status_code, 409)
        self.assertEqual(raised.exception.detail["stage"], "signin_email")
        self.assertTrue(raised.exception.detail["retryable"])
        self.assertFalse(raised.exception.detail["input_not_started"])

    def test_input_evidence_is_explicit(self):
        from kiro_browser.api import _http_error
        from kiro_browser.flow import KiroBrowserFlowError
        error = _http_error(KiroBrowserFlowError("waiting", stage="signin_email", retryable=True, input_not_started=True))
        self.assertTrue(error.detail["input_not_started"])

    def test_openapi_exposes_complete_isolated_contract(self):
        app = FastAPI()
        register_kiro_browser(app)
        paths = app.openapi()["paths"]
        expected = {
            "/kiro/browser/session/start",
            "/kiro/browser/session/submit-email",
            "/kiro/browser/session/submit-profile",
            "/kiro/browser/session/submit-otp",
            "/kiro/browser/session/submit-password",
            "/kiro/browser/session/complete-device",
            "/kiro/browser/session/runtime-authorize",
            "/kiro/browser/session/state/{session_id}",
            "/kiro/browser/session/close",
        }
        self.assertTrue(expected.issubset(paths))

        from server import app as server_app

        self.assertTrue(expected.issubset(server_app.openapi()["paths"]))


if __name__ == "__main__":
    unittest.main()
