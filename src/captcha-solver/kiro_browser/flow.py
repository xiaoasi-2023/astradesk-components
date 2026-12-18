from __future__ import annotations

import asyncio
import contextlib
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import parse_qs, urlparse, urlunparse

from common.browser import browser_kwargs

_SESSION_TTL_SECONDS = 20 * 60
_ALLOWED_EXACT_HOSTS = {
    "view.awsapps.com",
    "profile.aws.amazon.com",
    "oidc.us-east-1.amazonaws.com",
    "portal.sso.us-east-1.amazonaws.com",
}
_ALLOWED_HOST_SUFFIXES = (".signin.aws", ".awsapps.com")
_SUCCESS_TEXT = re.compile(
    r"(request approved|device approved|successfully authorized|you may close|signed in|you have allowed)",
    re.IGNORECASE,
)
_ERROR_TEXT = re.compile(
    r"(access denied|request denied|you have denied the request|you have not allowed|code expired|verification code.*invalid|something went wrong)",
    re.IGNORECASE,
)
_ALLOW_TEXT = re.compile(r"^(allow|approve|authorize|confirm|continue|accept|yes)(\b|$)", re.IGNORECASE)
_DENY_TEXT = re.compile(r"(deny|reject|cancel|decline|back|no thanks)", re.IGNORECASE)
_CONSENT_ALLOW_NAME = re.compile(
    r"^\s*(?:allow(?: access)?|approve|authorize|confirm(?: and continue)?|continue|accept|yes|允许(?:访问)?|同意|授权|确认(?:并继续)?|继续)\s*$",
    re.IGNORECASE,
)
_log = logging.getLogger(__name__)


class KiroBrowserFlowError(RuntimeError):
    def __init__(self, message: str, *, stage: str, retryable: bool = False, input_not_started: bool = False):
        super().__init__(message)
        self.stage = str(stage or "browser")
        self.retryable = bool(retryable)
        self.input_not_started = bool(input_not_started)


@dataclass
class BrowserSession:
    session_id: str
    browser: Any
    page: Any
    entry_url: str
    stage: str = "opened"
    created_at: float = field(default_factory=time.monotonic)
    touched_at: float = field(default_factory=time.monotonic)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    load_events: list[dict[str, Any]] = field(default_factory=list)
    document_status: int = 0
    console_errors: int = 0
    page_errors: int = 0

    async def close(self) -> None:
        with contextlib.suppress(Exception):
            await self.browser.close()


_sessions: dict[str, BrowserSession] = {}
_sessions_lock = asyncio.Lock()


def _attach_load_diagnostics(current: BrowserSession) -> None:
    # Keep only bounded, classified metadata. Never store URLs, request bodies,
    # headers, console text, exception messages, or stack traces.
    def record(event: dict[str, Any]) -> None:
        current.load_events.append(event)
        del current.load_events[:-16]

    def resource_kind(request: Any) -> str:
        kind = str(getattr(request, "resource_type", ""))
        return kind if kind in {"document", "script"} else ""

    def on_response(response: Any) -> None:
        with contextlib.suppress(Exception):
            kind = resource_kind(response.request)
            status = int(response.status)
            if not kind or not 100 <= status <= 599:
                return
            if kind == "document" and response.request.is_navigation_request() and response.request.frame == current.page.main_frame:
                current.document_status = status
            if status >= 400:
                record({"event": "http_error", "resource": kind, "status": status})

    def on_request_failed(request: Any) -> None:
        with contextlib.suppress(Exception):
            kind = resource_kind(request)
            if not kind:
                return
            failure = str(request.failure or "")
            known = ("ERR_TIMED_OUT", "ERR_CONNECTION_TIMED_OUT", "ERR_NAME_NOT_RESOLVED",
                     "ERR_PROXY_CONNECTION_FAILED", "ERR_TUNNEL_CONNECTION_FAILED",
                     "ERR_CONNECTION_RESET", "ERR_CONNECTION_CLOSED", "ERR_CONNECTION_REFUSED",
                     "ERR_CERT_AUTHORITY_INVALID", "ERR_CERT_DATE_INVALID", "ERR_SSL_PROTOCOL_ERROR",
                     "ERR_ABORTED", "ERR_BLOCKED_BY_CLIENT", "ERR_FAILED")
            code = next((code for code in known if failure == "net::" + code), "other")
            record({"event": "request_failed", "resource": kind, "code": code})

    def on_page_error(error: Any) -> None:
        current.page_errors = min(current.page_errors + 1, 10000)
        name = str(getattr(error, "name", ""))
        if name not in {"TypeError", "ReferenceError", "SyntaxError", "RangeError", "Error"}:
            name = "other"
        record({"event": "javascript_error", "code": name})

    def on_console(message: Any) -> None:
        if getattr(message, "type", "") == "error":
            current.console_errors = min(current.console_errors + 1, 10000)

    current.page.on("response", on_response)
    current.page.on("requestfailed", on_request_failed)
    current.page.on("pageerror", on_page_error)
    current.page.on("console", on_console)


def _allowed_navigation_url(value: object, *, stage: str) -> str:
    raw = str(value or "").strip()
    parsed = urlparse(raw)
    host = (parsed.hostname or "").lower()
    allowed_host = host in _ALLOWED_EXACT_HOSTS or any(host.endswith(suffix) for suffix in _ALLOWED_HOST_SUFFIXES)
    if parsed.scheme != "https" or not allowed_host or parsed.username or parsed.password:
        raise KiroBrowserFlowError("Kiro browser navigation target is not allowed", stage=stage)
    return raw


def _validated_callback_url(value: object) -> str:
    raw = str(value or "").strip()
    parsed = urlparse(raw)
    if parsed.scheme != "http" or parsed.hostname not in {"127.0.0.1", "localhost"}:
        raise KiroBrowserFlowError("Kiro OAuth callback must use loopback HTTP", stage="runtime_oauth")
    if parsed.username or parsed.password or not parsed.port or parsed.path != "/oauth/callback":
        raise KiroBrowserFlowError("Kiro OAuth callback URL is invalid", stage="runtime_oauth")
    return raw


def _redacted_url(value: object) -> str:
    parsed = urlparse(str(value or ""))
    fragment_path = parsed.fragment.split("?", 1)[0]
    return urlunparse((parsed.scheme, parsed.netloc, parsed.path, "", "", fragment_path))


async def _session(session_id: str) -> BrowserSession:
    key = str(session_id or "").strip()
    async with _sessions_lock:
        current = _sessions.get(key)
    if current is None:
        raise KiroBrowserFlowError("Kiro browser session does not exist or has expired", stage="browser_session")
    current.touched_at = time.monotonic()
    return current


async def cleanup_expired_sessions() -> int:
    cutoff = time.monotonic() - _SESSION_TTL_SECONDS
    async with _sessions_lock:
        expired = [item for item in _sessions.values() if item.touched_at < cutoff]
        for item in expired:
            _sessions.pop(item.session_id, None)
    for item in expired:
        await item.close()
    return len(expired)


async def _locator_count(locator: Any) -> int:
    try:
        return int(await locator.count())
    except Exception:
        return 0


async def _first_visible(page: Any, selectors: Iterable[str]) -> Any | None:
    for selector in selectors:
        locator = page.locator(selector)
        count = await _locator_count(locator)
        for index in range(count):
            candidate = locator.nth(index)
            try:
                if await candidate.is_visible():
                    return candidate
            except Exception:
                continue
    return None


async def _wait_first_visible(
    page: Any,
    selectors: Iterable[str],
    *,
    stage: str,
    timeout_s: float,
) -> Any:
    started = time.monotonic()
    deadline = started + max(0.1, float(timeout_s))
    unknown_since = None
    while True:
        current = await _classify_page(page)
        # Only fill controls belonging to the requested form. Broad selector
        # fallbacks must never target an OTP/code/password on another page.
        if current not in {stage, "unknown"}:
            raise KiroBrowserFlowError(
                f"Kiro page state mismatch before input: expected={stage} current={current}",
                stage=stage,
                retryable=False,
            )
        if current == stage:
            locator = await _first_visible(page, selectors)
            if locator is not None:
                return locator
            unknown_since = None
        elif unknown_since is None:
            unknown_since = time.monotonic()
        now = time.monotonic()
        if now >= deadline or (unknown_since is not None and now - unknown_since >= 10):
            _log.warning("Kiro form wait ended: expected=%s current=%s elapsed=%.1fs", stage, current, now-started)
            raise KiroBrowserFlowError(
                f"Kiro {stage} input is not visible; current={current}",
                stage=stage,
                retryable=True,
                input_not_started=True,
            )
        await asyncio.sleep(0.2)


async def _element_rect(locator: Any) -> dict[str, int] | None:
    try:
        raw = await locator.evaluate(
            """element => {
                const rect = element.getBoundingClientRect();
                if (!rect || rect.width <= 0 || rect.height <= 0) return null;
                return {
                    left: Math.round(rect.left),
                    top: Math.round(rect.top),
                    width: Math.round(rect.width),
                    height: Math.round(rect.height)
                };
            }"""
        )
    except Exception:
        return None
    if not isinstance(raw, dict):
        return None
    try:
        rect = {name: int(raw[name]) for name in ("left", "top", "width", "height")}
    except (KeyError, TypeError, ValueError):
        return None
    if rect["left"] < 0 or rect["top"] < 0 or rect["width"] <= 0 or rect["height"] <= 0:
        return None
    return rect


async def _enter_text(locator: Any, value: str) -> str:
    await locator.click()
    try:
        with contextlib.suppress(Exception):
            await locator.press("Control+A")
        with contextlib.suppress(Exception):
            await locator.press("Backspace")
        await locator.press_sequentially(str(value), delay=35)
        return "keyboard_events"
    except Exception:
        await locator.fill(str(value))
        return "fill_fallback"


def _new_interaction_evidence(stage: str) -> dict[str, Any]:
    return {
        "source": "cloakbrowser_page_native",
        "stage": stage,
        "field_geometry": [],
        "submit_geometry": None,
        "input_methods": [],
    }


async def _fill_first(
    page: Any,
    selectors: Iterable[str],
    value: str,
    *,
    stage: str,
    timeout_s: float = 0,
    evidence: dict[str, Any] | None = None,
) -> Any:
    if timeout_s > 0:
        locator = await _wait_first_visible(page, selectors, stage=stage, timeout_s=timeout_s)
    else:
        locator = await _first_visible(page, selectors)
    if locator is None:
        raise KiroBrowserFlowError(f"Kiro {stage} input is not visible", stage=stage, retryable=True)
    input_method = await _enter_text(locator, str(value))
    if evidence is not None:
        evidence.setdefault("field_geometry", []).append(await _element_rect(locator))
        evidence.setdefault("input_methods", []).append(input_method)
    return locator


async def _click_first(
    page: Any,
    selectors: Iterable[str],
    names: Iterable[str],
    *,
    stage: str,
    evidence: dict[str, Any] | None = None,
) -> Any:
    locator = await _first_visible(page, selectors)
    if locator is not None:
        if evidence is not None:
            evidence["submit_geometry"] = await _element_rect(locator)
        await locator.click()
        return locator
    for name in names:
        try:
            candidate = page.get_by_role("button", name=re.compile(name, re.IGNORECASE))
            count = await _locator_count(candidate)
            for index in range(count):
                button = candidate.nth(index)
                if await button.is_visible():
                    if evidence is not None:
                        evidence["submit_geometry"] = await _element_rect(button)
                    await button.click()
                    return button
        except Exception:
            continue
    raise KiroBrowserFlowError(f"Kiro {stage} submit control is not visible", stage=stage, retryable=True)


async def _page_text(page: Any) -> str:
    try:
        return str(await page.locator("body").inner_text(timeout=2_000) or "")[:10_000]
    except Exception:
        return ""


async def _has_visible(page: Any, selector: str) -> bool:
    return await _first_visible(page, (selector,)) is not None


async def _classify_page(page: Any) -> str:
    url = str(getattr(page, "url", "") or "")
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    route = f"{parsed.path}#{parsed.fragment}".lower()

    if host in {"127.0.0.1", "localhost"} and parsed.path == "/oauth/callback":
        return "oauth_callback"
    if "profile.aws.amazon.com" == host and "verify-otp" in route:
        return "otp"
    if "profile.aws.amazon.com" == host and "enter-email" in route:
        return "profile"
    # Signin routes are shared by multiple forms and can change before the
    # next document is rendered. A route alone is not password-form evidence.
    if await _has_visible(page, "input[type='password']"):
        # A login form is not a new-account password setup form. Require
        # rendered controls and login-specific copy, never just the route.
        boxes = page.locator("input[type='password']")
        visible_count = 0
        for index in range(await _locator_count(boxes)):
            if await boxes.nth(index).is_visible():
                visible_count += 1
        text = await _page_text(page)
        if (host.endswith(".signin.aws") and visible_count == 1
                and re.search(r"sign\s*in|登录|登入", text, re.I)
                and re.search(r"forgot\s*(?:your\s*)?password|忘记密码|忘記密碼", text, re.I)):
            return "signin_password"
        return "password"
    if await _has_visible(page, "button[data-testid='email-verification-verify-button']"):
        return "otp"
    if await _has_visible(page, "button[data-testid='signup-next-button']"):
        return "profile"
    if host.endswith(".signin.aws"):
        for selector in ("input[type='email']", "input[autocomplete='username']", "input[name*='email' i]"):
            if await _has_visible(page, selector):
                return "signin_email"

    text = await _page_text(page)
    if _SUCCESS_TEXT.search(text):
        return "complete"
    if _ERROR_TEXT.search(text):
        return "error"
    if await _has_visible(page, "iframe[src*='captcha'], iframe[title*='challenge' i]"):
        return "challenge"
    if host == "view.awsapps.com" or host.endswith(".awsapps.com"):
        if await _has_visible(page, "input[name*='code' i], input[autocomplete='one-time-code']"):
            return "device_code"
        # An awsapps URL alone also describes a blank/loading document.
        # Require visible controls rather than assuming consent from the host.
        if await _has_visible(page, "input[type='email'], input[autocomplete='username']"):
            return "signin_email"
        buttons = page.get_by_role("button", name=_CONSENT_ALLOW_NAME)
        for index in range(await _locator_count(buttons)):
            if await buttons.nth(index).is_visible():
                return "device_consent"
    return "unknown"


async def _snapshot(current: BrowserSession) -> dict[str, Any]:
    current.stage = await _classify_page(current.page)
    title = ""
    with contextlib.suppress(Exception):
        title = str(await current.page.title() or "")[:160]
    diagnostics = {}
    with contextlib.suppress(Exception):
        raw = await current.page.evaluate("""() => {
            const visible = e => e.getClientRects().length > 0 &&
                getComputedStyle(e).visibility !== 'hidden';
            return {document_ready: document.readyState,
                body_text_length: (document.body?.innerText || '').length,
                visible_inputs: [...document.querySelectorAll('input')].filter(visible).length,
                visible_buttons: [...document.querySelectorAll('button,input[type=submit]')].filter(visible).length};
        }""")
        if isinstance(raw, dict) and raw.get("document_ready") in {"loading", "interactive", "complete"}:
            diagnostics["document_ready"] = raw["document_ready"]
            for key in ("body_text_length", "visible_inputs", "visible_buttons"):
                value = raw.get(key)
                if type(value) is int and 0 <= value <= 10_000_000:
                    diagnostics[key] = value
    return {
        "ok": current.stage != "error",
        "session_id": current.session_id,
        "stage": current.stage,
        "url": _redacted_url(getattr(current.page, "url", "")),
        "title": title,
        "page_diagnostics": diagnostics,
        "load_diagnostics": {"document_status": current.document_status,
                             "console_errors": current.console_errors,
                             "page_errors": current.page_errors,
                             "events": list(current.load_events)},
        "engine": "cloakbrowser",
        "session_reuse": True,
        "telemetry_source": "cloakbrowser_page_native",
    }


async def _await_stage(current: BrowserSession, accepted: set[str], timeout_s: float) -> dict[str, Any]:
    deadline = time.monotonic() + max(0.1, float(timeout_s))
    last = await _snapshot(current)
    while last["stage"] not in accepted:
        if time.monotonic() >= deadline:
            expected = ",".join(sorted(accepted))
            raise KiroBrowserFlowError(
                f"Kiro browser timed out waiting for {expected}; current={last['stage']}",
                stage=str(last["stage"]),
                retryable=True,
            )
        await asyncio.sleep(0.2)
        last = await _snapshot(current)
    return last


async def _browser_fingerprint_summary(page: Any) -> dict[str, Any]:
    try:
        result = await page.evaluate(
            """() => ({
                user_agent: String(navigator.userAgent || ''),
                language: String(navigator.language || ''),
                timezone: String(Intl.DateTimeFormat().resolvedOptions().timeZone || ''),
                hardware_concurrency: Number(navigator.hardwareConcurrency || 0),
                device_memory: Number(navigator.deviceMemory || 0)
            })"""
        )
        return dict(result or {})
    except Exception:
        return {}


async def start_session(
    *,
    verification_url: str,
    proxy: str = "",
    timeout_s: float = 120,
    browser_mode: str = "",
    locale: str = "",
    timezone: str = "",
    fingerprint_seed: int | None = None,
) -> dict[str, Any]:
    import cloakbrowser

    await cleanup_expired_sessions()
    target = _allowed_navigation_url(verification_url, stage="browser_start")
    kwargs = browser_kwargs(
        "KIRO",
        proxy or None,
        mode=browser_mode or None,
        fingerprint_seed=fingerprint_seed,
        locale=locale or None,
        timezone=timezone or None,
    )
    browser = await cloakbrowser.launch_async(**kwargs)
    try:
        page = await browser.new_page()
        session_id = f"kiro-{uuid.uuid4().hex}"
        current = BrowserSession(session_id=session_id, browser=browser, page=page, entry_url=target)
        _attach_load_diagnostics(current)
        await page.goto(
            target,
            wait_until="domcontentloaded",
            timeout=max(15_000, min(180_000, int(timeout_s * 1000))),
        )
        async with _sessions_lock:
            _sessions[session_id] = current
        result = await _snapshot(current)
        result["fingerprint"] = await _browser_fingerprint_summary(page)
        return result
    except Exception:
        with contextlib.suppress(Exception):
            await browser.close()
        raise


async def get_state(session_id: str) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        return await _snapshot(current)


async def submit_email(session_id: str, email: str, *, timeout_s: float = 30) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        evidence = _new_interaction_evidence("signin_email")
        await _fill_first(
            current.page,
            (
                "input[type='email']",
                "input[autocomplete='username']",
                "input[name*='email' i]",
                "input:not([type='hidden']):not([type='password']):not([disabled])",
            ),
            str(email or "").strip(),
            stage="signin_email",
            timeout_s=timeout_s,
            evidence=evidence,
        )
        await _click_first(
            current.page,
            ("button[data-testid='test-primary-button']", "button[type='submit']"),
            (r"continue", r"next", r"sign in", r"create"),
            stage="signin_email",
            evidence=evidence,
        )
        result = await _await_stage(current, {"profile", "otp", "password", "signin_password", "challenge", "error", "device_consent", "complete"}, timeout_s)
        if result["stage"] == "signin_password":
            # Match the complete displayed address, not an arbitrary substring
            # or a stale account from a prior browser session.
            displayed = re.findall(r"[A-Z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Z0-9.-]+\.[A-Z]{2,}", await _page_text(current.page), re.I)
            result["email_matches"] = str(email or "").strip().casefold() in {value.casefold() for value in displayed}
        result["otp_triggered"] = result["stage"] == "otp"
        result["interaction"] = evidence
        return result


async def submit_profile(
    session_id: str,
    full_name: str,
    *,
    email: str = "",
    timeout_s: float = 30,
) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        page = current.page
        evidence = _new_interaction_evidence("profile")
        await _fill_first(
            page,
            (
                "input[autocomplete='name']",
                "input[name*='name' i]",
                "input:not([type='hidden']):not([type='email']):not([type='password']):not([disabled])",
            ),
            str(full_name or "").strip(),
            stage="profile",
            timeout_s=timeout_s,
            evidence=evidence,
        )
        if email:
            email_box = await _first_visible(page, ("input[type='email']", "input[name*='email' i]"))
            if email_box is not None:
                evidence["input_methods"].append(await _enter_text(email_box, str(email).strip()))
                evidence["field_geometry"].append(await _element_rect(email_box))
        await _click_first(
            page,
            ("button[data-testid='signup-next-button']", "button[type='submit']"),
            (r"continue", r"next", r"send"),
            stage="profile",
            evidence=evidence,
        )
        result = await _await_stage(current, {"otp", "password", "challenge", "error", "device_consent", "complete"}, timeout_s)
        result["otp_triggered"] = result["stage"] == "otp"
        result["interaction"] = evidence
        return result


async def submit_otp(session_id: str, code: str, *, timeout_s: float = 30) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        evidence = _new_interaction_evidence("otp")
        await _fill_first(
            current.page,
            (
                "input[autocomplete='one-time-code']",
                "input[name*='verification' i]",
                "input[name*='code' i]",
                "input[inputmode='numeric']",
                "input:not([type='hidden']):not([disabled])",
            ),
            str(code or "").strip(),
            stage="otp",
            timeout_s=timeout_s,
            evidence=evidence,
        )
        await _click_first(
            current.page,
            ("button[data-testid='email-verification-verify-button']", "button[type='submit']"),
            (r"verify", r"continue", r"next"),
            stage="otp",
            evidence=evidence,
        )
        result = await _await_stage(current, {"password", "challenge", "error", "device_consent", "complete"}, timeout_s)
        result["interaction"] = evidence
        return result


async def submit_password(session_id: str, password: str, *, timeout_s: float = 45) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        evidence = _new_interaction_evidence("password")
        deadline = time.monotonic() + max(0.1, float(timeout_s))
        while True:
            boxes = current.page.locator("input[type='password']")
            count = await _locator_count(boxes)
            visible = []
            for index in range(count):
                box = boxes.nth(index)
                with contextlib.suppress(Exception):
                    if await box.is_visible():
                        visible.append(box)
            if len(visible) >= 2:
                break
            if time.monotonic() >= deadline:
                stage = await _classify_page(current.page)
                raise KiroBrowserFlowError(
                    f"Kiro password and confirmation inputs are not visible; current={stage}",
                    stage="password",
                    retryable=True,
                )
            await asyncio.sleep(0.2)
        for box in visible[:2]:
            evidence["input_methods"].append(await _enter_text(box, str(password or "")))
            evidence["field_geometry"].append(await _element_rect(box))
        await _click_first(
            current.page,
            ("button[data-testid='test-primary-button']", "button[type='submit']"),
            (r"create", r"continue", r"submit"),
            stage="password",
            evidence=evidence,
        )
        result = await _await_stage(
            current,
            {"challenge", "device_code", "device_consent", "complete", "error"},
            timeout_s,
        )
        result["interaction"] = evidence
        return result


async def _click_consent(page: Any) -> bool:
    # Match the action itself, then pin the DOM node. A positional locator on
    # all buttons can resolve to Deny after the SPA replaces the consent form.
    buttons = page.get_by_role("button", name=_CONSENT_ALLOW_NAME)
    count = await _locator_count(buttons)
    for index in range(count):
        button = None
        try:
            button = await buttons.nth(index).element_handle(timeout=1000)
            if button is None or not await button.is_visible() or not await button.is_enabled():
                continue
            if await button.get_attribute("aria-disabled") == "true" or await button.get_attribute("aria-busy") == "true":
                continue
            text = " ".join(str(await button.inner_text() or "").split())
            if not text:
                text = str(await button.get_attribute("value") or await button.get_attribute("aria-label") or "").strip()
            if _DENY_TEXT.search(text) or not _CONSENT_ALLOW_NAME.fullmatch(text):
                continue
            _log.info("Kiro consent click requested: label=%r page=%s", text, _redacted_url(page.url))
            # Use the pinned element's native click with actionability checks.
            # It fails if detached instead of re-resolving a positional selector
            # during CloakBrowser's delayed coordinate click.
            await button.click(timeout=3000)
            _log.info("Kiro consent click completed: label=%r", text)
            return True
        except Exception as error:
            message = str(error).lower()
            if any(part in message for part in ("not attached", "detached", "element lost", "timeout", "execution context was destroyed", "cannot find context")):
                _log.info("Kiro consent page changed; checking state before retry: %s", type(error).__name__)
                return False
            raise
        finally:
            if button is not None:
                with contextlib.suppress(Exception):
                    await button.dispose()
    return False


async def complete_device(
    session_id: str,
    *,
    user_code: str = "",
    verification_url: str = "",
    timeout_s: float = 180,
) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        page = current.page
        if verification_url:
            target = _allowed_navigation_url(verification_url, stage="device_consent")
            if str(getattr(page, "url", "")) != target:
                await page.goto(target, wait_until="domcontentloaded", timeout=min(180_000, int(timeout_s * 1000)))
        deadline = time.monotonic() + max(1.0, float(timeout_s))
        last_click = 0.0
        while time.monotonic() < deadline:
            state = await _snapshot(current)
            if state["stage"] in {"complete", "error"}:
                return state
            if state["stage"] in {"signin_email", "profile", "otp", "password"}:
                raise KiroBrowserFlowError("Kiro registration is incomplete before device consent", stage=state["stage"])
            if state["stage"] == "device_code" and user_code:
                await _fill_first(
                    page,
                    ("input[autocomplete='one-time-code']", "input[name*='code' i]", "input:not([type='hidden'])"),
                    user_code,
                    stage="device_code",
                )
                await _click_first(page, ("button[type='submit']",), (r"continue", r"submit"), stage="device_code")
            elif time.monotonic() - last_click >= 1.5 and await _click_consent(page):
                last_click = time.monotonic()
            await asyncio.sleep(0.25)
        state = await _snapshot(current)
        raise KiroBrowserFlowError(
            f"Kiro device authorization timed out; current={state['stage']}",
            stage="device_consent",
            retryable=True,
        )


def _callback_matches(candidate: str, callback_url: str) -> bool:
    actual = urlparse(str(candidate or ""))
    expected = urlparse(callback_url)
    return (
        actual.scheme == expected.scheme
        and actual.hostname == expected.hostname
        and actual.port == expected.port
        and actual.path == expected.path
    )


def _oauth_result(callback: str, expected_state: str) -> dict[str, Any]:
    query = parse_qs(urlparse(callback).query)
    state = str((query.get("state") or [""])[0])
    code = str((query.get("code") or [""])[0])
    error = str((query.get("error") or [""])[0])
    if expected_state and state != expected_state:
        raise KiroBrowserFlowError("Kiro OAuth callback state mismatch", stage="runtime_oauth")
    if error:
        raise KiroBrowserFlowError(f"Kiro OAuth callback returned {error}", stage="runtime_oauth")
    if not code:
        raise KiroBrowserFlowError("Kiro OAuth callback is missing code", stage="runtime_oauth")
    return {"ok": True, "code": code, "state": state, "callback_url": callback, "engine": "cloakbrowser"}


async def runtime_authorize(
    session_id: str,
    *,
    authorization_url: str,
    callback_url: str,
    expected_state: str = "",
    timeout_s: float = 180,
) -> dict[str, Any]:
    current = await _session(session_id)
    auth_url = _allowed_navigation_url(authorization_url, stage="runtime_oauth")
    callback_target = _validated_callback_url(callback_url)
    async with current.lock:
        captured: list[str] = []

        def remember(request: Any) -> None:
            candidate = str(getattr(request, "url", "") or "")
            if _callback_matches(candidate, callback_target):
                captured.append(candidate)

        current.page.on("request", remember)
        try:
            try:
                await current.page.goto(
                    auth_url,
                    wait_until="domcontentloaded",
                    timeout=min(180_000, int(timeout_s * 1000)),
                )
            except Exception:
                if not captured:
                    raise
            deadline = time.monotonic() + max(1.0, float(timeout_s))
            last_click = 0.0
            while time.monotonic() < deadline:
                visible_url = str(getattr(current.page, "url", "") or "")
                if _callback_matches(visible_url, callback_target):
                    captured.append(visible_url)
                if captured:
                    current.stage = "oauth_callback"
                    return _oauth_result(captured[-1], expected_state)
                if time.monotonic() - last_click >= 1.5 and await _click_consent(current.page):
                    last_click = time.monotonic()
                await asyncio.sleep(0.25)
        finally:
            with contextlib.suppress(Exception):
                current.page.remove_listener("request", remember)
        raise KiroBrowserFlowError("Kiro runtime OAuth callback timed out", stage="runtime_oauth", retryable=True)


async def close_session(session_id: str) -> bool:
    key = str(session_id or "").strip()
    async with _sessions_lock:
        current = _sessions.pop(key, None)
    if current is None:
        return False
    await current.close()
    return True


async def close_all_sessions() -> None:
    async with _sessions_lock:
        current = list(_sessions.values())
        _sessions.clear()
    for item in current:
        await item.close()


__all__ = [
    "BrowserSession",
    "KiroBrowserFlowError",
    "cleanup_expired_sessions",
    "close_all_sessions",
    "close_session",
    "complete_device",
    "get_state",
    "runtime_authorize",
    "start_session",
    "submit_email",
    "submit_otp",
    "submit_password",
    "submit_profile",
]
