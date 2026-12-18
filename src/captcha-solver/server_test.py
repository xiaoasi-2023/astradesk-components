import unittest
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from pydantic import ValidationError

from server import (
    AMSSolveRequest,
    AMSPasswordCompletion,
    AMSPasswordCookie,
    AMSPasswordSubmitRequest,
    XaiSessionStartRequest,
    app,
    kiro_ams_password_submit,
    kiro_ams_solve,
    xai_session_start,
)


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


class AMSPasswordSubmitRequestTest(unittest.IsolatedAsyncioTestCase):
    def test_openapi_exposes_explicit_request_and_response_contracts(self):
        operation = app.openapi()["paths"]["/kiro/ams/password-submit"]["post"]
        request_schema = operation["requestBody"]["content"]["application/json"]["schema"]
        response_schema = operation["responses"]["200"]["content"]["application/json"]["schema"]

        self.assertEqual(
            request_schema["$ref"], "#/components/schemas/AMSPasswordSubmitRequest"
        )
        self.assertEqual(
            response_schema["$ref"], "#/components/schemas/AMSPasswordSubmitResponse"
        )
        schemas = app.openapi()["components"]["schemas"]
        completion_property = schemas["AMSPasswordSubmitResponse"]["properties"][
            "completion"
        ]
        completion_schema = schemas["AMSPasswordCompletion"]
        cookie_property = schemas["AMSPasswordSubmitResponse"]["properties"]["cookies"]
        cookie_schema = schemas["AMSPasswordCookie"]
        self.assertIn(
            "#/components/schemas/AMSPasswordCompletion", repr(completion_property)
        )
        self.assertEqual(
            set(completion_schema["properties"]),
            {"workflowStateHandle", "state", "workflowResultHandle"},
        )
        self.assertEqual(
            set(completion_schema["required"]),
            {"workflowStateHandle", "state", "workflowResultHandle"},
        )
        self.assertIn("#/components/schemas/AMSPasswordCookie", repr(cookie_property))
        self.assertEqual(
            set(cookie_schema["properties"]),
            {"name", "value", "domain", "path", "expires", "httpOnly", "secure", "sameSite"},
        )
        self.assertEqual(set(cookie_schema["required"]), set(cookie_schema["properties"]))

    async def test_route_forwards_browser_session_without_returning_values(self):
        request = AMSPasswordSubmitRequest(
            page_url="https://signin.example/signup",
            execute_url="https://signin.example/signup/api/execute",
            execute_payload={"encryptedPassword": "sensitive-jwe"},
            cookies=[{"name": "session", "value": "sensitive-cookie"}],
            proxy="http://proxy.example:8080",
            user_agent="Diagnostic UA",
            headers={"x-amzn-requestid": "request-id"},
            timeout_s=30,
        )
        expected = {
            "attempted": True,
            "status": 400,
            "ok": False,
            "redirect": False,
            "requestId": "request-id",
            "errorCode": "AUTHENTICATION_FAILED",
            "responseShape": {"type": "object", "keys": ["message"]},
        }

        with (
            patch("server._assert_public_url"),
            patch(
                "ams.solve.submit_password_diagnostic",
                new=AsyncMock(return_value=expected),
            ) as submit,
        ):
            result = await kiro_ams_password_submit(request)

        self.assertEqual(result, expected)
        kwargs = submit.await_args.kwargs
        self.assertEqual(kwargs["payload"], request.execute_payload)
        self.assertEqual(kwargs["cookies"], request.cookies)
        self.assertEqual(kwargs["proxy"], request.proxy)
        self.assertEqual(kwargs["user_agent"], request.user_agent)
        self.assertNotIn("sensitive", repr(result))

    def test_completion_model_rejects_extra_response_values(self):
        completion = AMSPasswordCompletion(
            workflowStateHandle="workflow-state-handle",
            state="workflow-state",
            workflowResultHandle="workflow-result-handle",
        )

        self.assertEqual(
            set(completion.model_dump()),
            {"workflowStateHandle", "state", "workflowResultHandle"},
        )

    def test_cookie_model_rejects_extra_response_values(self):
        values = {
            "name": "session",
            "value": "updated-session-cookie",
            "domain": "signin.example",
            "path": "/",
            "expires": -1,
            "httpOnly": True,
            "secure": True,
            "sameSite": "Lax",
        }
        cookie = AMSPasswordCookie(**values)
        self.assertEqual(set(cookie.model_dump()), set(values))

        with self.assertRaises(ValidationError):
            AMSPasswordCookie(**values, partitionKey="must-not-return")

    async def test_route_rejects_cross_origin_execute_url(self):
        request = AMSPasswordSubmitRequest(
            page_url="https://signin.example/signup",
            execute_url="https://api.example/execute",
            execute_payload={"stepId": "password"},
        )

        with patch("server._assert_public_url"):
            with self.assertRaises(HTTPException) as raised:
                await kiro_ams_password_submit(request)

        self.assertEqual(raised.exception.status_code, 400)
        self.assertIn("signin page origin", raised.exception.detail)

    async def test_route_redacts_browser_exception_message(self):
        request = AMSPasswordSubmitRequest(
            page_url="https://signin.example/signup",
            execute_url="https://signin.example/signup/api/execute",
            execute_payload={"encryptedPassword": "sensitive-jwe"},
        )

        with (
            patch("server._assert_public_url"),
            patch("server.log.error") as error_log,
            patch(
                "ams.solve.submit_password_diagnostic",
                new=AsyncMock(side_effect=RuntimeError("sensitive-cookie sensitive-jwe")),
            ),
        ):
            result = await kiro_ams_password_submit(request)

        self.assertEqual(result["error"], "RuntimeError")
        self.assertIn("elapsed", result)
        self.assertNotIn("sensitive", repr(result))
        self.assertNotIn("sensitive", repr(error_log.call_args))


if __name__ == "__main__":
    unittest.main()
