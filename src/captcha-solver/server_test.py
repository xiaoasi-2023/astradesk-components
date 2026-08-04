import unittest
from unittest.mock import AsyncMock, patch

from pydantic import ValidationError

from server import XaiSessionStartRequest, xai_session_start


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


if __name__ == "__main__":
    unittest.main()
