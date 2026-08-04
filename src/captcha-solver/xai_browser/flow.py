from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

from common.browser import browser_kwargs

_ALLOWED_HOSTS = {
    "accounts.x.ai",
    "auth.x.ai",
    "auth.grok.com",
    "auth.grokusercontent.com",
    "auth.grokipedia.com",
    "grok.com",
}
_COOKIE_DOMAINS = ("x.ai", "grok.com", "grokusercontent.com", "grokipedia.com")
_SESSION_TTL_SECONDS = 15 * 60


class XaiBrowserFlowError(RuntimeError):
    def __init__(self, message: str, *, stage: str, retryable: bool = False):
        super().__init__(message)
        self.stage = str(stage or "browser")
        self.retryable = bool(retryable)


@dataclass
class BrowserSession:
    session_id: str
    browser: Any
    page: Any
    signup_url: str
    network_issues: list[str] = field(default_factory=list)
    created_at: float = field(default_factory=time.monotonic)
    touched_at: float = field(default_factory=time.monotonic)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)

    async def close(self) -> None:
        try:
            await self.browser.close()
        except Exception:
            pass


_sessions: dict[str, BrowserSession] = {}
_sessions_lock = asyncio.Lock()


def _safe_request_label(url: object) -> str:
    parsed = urlparse(str(url or ""))
    return f"{parsed.hostname or 'unknown'}{parsed.path or '/'}"[:180]


def _attach_page_diagnostics(page: Any, issues: list[str]) -> None:
    def remember(value: str) -> None:
        value = str(value or "").strip()
        if value and value not in issues:
            issues.append(value[:240])
            del issues[:-12]

    def on_request_failed(request: Any) -> None:
        failure = getattr(request, "failure", "")
        remember(f"request_failed:{_safe_request_label(getattr(request, 'url', ''))}:{failure or 'unknown'}")

    def on_response(response: Any) -> None:
        status = int(getattr(response, "status", 0) or 0)
        url = str(getattr(response, "url", "") or "")
        if status >= 400 and ("x.ai" in url or "cloudflare" in url):
            remember(f"http_{status}:{_safe_request_label(url)}")

    def on_console(message: Any) -> None:
        kind = str(getattr(message, "type", "") or "").lower()
        if kind == "error":
            remember(f"console_error:{str(getattr(message, 'text', '') or '')[:180]}")

    try:
        page.on("requestfailed", on_request_failed)
        page.on("response", on_response)
        page.on("console", on_console)
    except Exception:
        pass


def _allowed_url(value: object, *, stage: str) -> str:
    url = str(value or "").strip()
    parsed = urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in _ALLOWED_HOSTS:
        raise XaiBrowserFlowError("xAI returned an unsafe browser navigation target", stage=stage)
    return url


async def _cookie_snapshot(page: Any) -> list[dict[str, Any]]:
    cookies = await page.context.cookies()
    result: list[dict[str, Any]] = []
    for cookie in cookies:
        domain = str(cookie.get("domain") or "").lower().lstrip(".")
        if not any(domain == suffix or domain.endswith(f".{suffix}") for suffix in _COOKIE_DOMAINS):
            continue
        result.append(
            {
                "name": str(cookie.get("name") or ""),
                "value": str(cookie.get("value") or ""),
                "domain": str(cookie.get("domain") or ""),
                "path": str(cookie.get("path") or "/"),
                "secure": bool(cookie.get("secure", True)),
                "httpOnly": bool(cookie.get("httpOnly", False)),
                "sameSite": str(cookie.get("sameSite") or ""),
                "expires": cookie.get("expires"),
            }
        )
    return result


def _cookie_value(cookies: list[dict[str, Any]], *names: str) -> str:
    preferred = sorted(
        cookies,
        key=lambda item: (
            1 if str(item.get("domain") or "").lstrip(".") == "x.ai" else 0,
            1 if str(item.get("path") or "/") == "/" else 0,
        ),
        reverse=True,
    )
    for name in names:
        for cookie in preferred:
            if cookie.get("name") == name and cookie.get("value"):
                return str(cookie["value"])
    return ""


async def _session(session_id: str) -> BrowserSession:
    async with _sessions_lock:
        current = _sessions.get(str(session_id or "").strip())
    if current is None:
        raise XaiBrowserFlowError("xAI browser session does not exist or has expired", stage="browser_session")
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


async def start_session(
    *,
    signup_url: str,
    proxy: str = "",
    timeout_s: float = 120,
    browser_mode: str = "",
    locale: str = "",
    timezone: str = "",
    fingerprint_seed: int | None = None,
) -> dict[str, Any]:
    import cloakbrowser

    await cleanup_expired_sessions()
    safe_signup_url = _allowed_url(signup_url, stage="browser_start")
    # browser_mode: visible | hidden | headless（AstraDesk 注册页「浏览器」下拉）。
    # 空串时 browser_kwargs 仍读 XAI_HEADLESS / XAI_HIDE_WINDOW 环境变量。
    kwargs = browser_kwargs(
        "XAI",
        proxy or None,
        mode=browser_mode or None,
        fingerprint_seed=fingerprint_seed,
        locale=locale or None,
        timezone=timezone or None,
    )
    browser = await cloakbrowser.launch_async(**kwargs)
    try:
        page = await browser.new_page()
        issues: list[str] = []
        _attach_page_diagnostics(page, issues)
        await page.goto(
            safe_signup_url,
            wait_until="domcontentloaded",
            timeout=max(15_000, min(180_000, int(timeout_s * 1000))),
        )
        session_id = f"xai-{uuid.uuid4().hex}"
        current = BrowserSession(
            session_id=session_id,
            browser=browser,
            page=page,
            signup_url=safe_signup_url,
            network_issues=issues,
        )
        async with _sessions_lock:
            _sessions[session_id] = current
        fingerprint = await _browser_fingerprint_summary(page)
        return {
            "ok": True,
            "session_id": session_id,
            "url": page.url,
            "fingerprint": fingerprint,
        }
    except Exception:
        await browser.close()
        raise


async def _browser_fingerprint_summary(page: Any) -> dict[str, Any]:
    """读取 Cloak 实际生效画像，供主程序开发日志核对跨层一致性。"""
    try:
        result = await page.evaluate(
            r"""() => {
                const ua = String(navigator.userAgent || '');
                const match = /Chrome\/(\d+)/.exec(ua);
                const brands = navigator.userAgentData?.brands || [];
                const chromeBrand = brands.find(item => item.brand === 'Google Chrome');
                return {
                    chrome_major: match ? match[1] : '',
                    client_hint_chrome_major: String(chromeBrand?.version || ''),
                    language: String(navigator.language || ''),
                    timezone: String(Intl.DateTimeFormat().resolvedOptions().timeZone || ''),
                    hardware_concurrency: Number(navigator.hardwareConcurrency || 0),
                    device_memory: Number(navigator.deviceMemory || 0),
                    screen: `${screen.width}x${screen.height}@${window.devicePixelRatio || 1}`,
                };
            }"""
        )
        return dict(result or {})
    except Exception:
        # 摘要只用于诊断，读取失败不能阻断注册主流程。
        return {}


async def _pause(page: Any, milliseconds: int) -> None:
    try:
        await page.wait_for_timeout(milliseconds)
    except Exception:
        await asyncio.sleep(milliseconds / 1000)


async def _body_text(page: Any) -> str:
    try:
        return str(await page.locator("body").inner_text(timeout=3_000) or "")
    except Exception:
        return ""


async def _first_visible(page: Any, selectors: tuple[str, ...]) -> Any | None:
    for selector in selectors:
        try:
            locator = page.locator(selector)
            count = await locator.count()
            for index in range(count):
                candidate = locator.nth(index)
                if await candidate.is_visible():
                    return candidate
        except Exception:
            continue
    return None


async def _fill_first(page: Any, selectors: tuple[str, ...], value: str) -> bool:
    field = await _first_visible(page, selectors)
    if field is None:
        return False
    await field.fill(str(value))
    return True


async def _set_native_input_value(page: Any, selector: str, value: str) -> bool:
    return bool(
        await page.evaluate(
            """([selector, value]) => {
              const field = document.querySelector(selector);
              if (!(field instanceof HTMLInputElement)) return false;
              const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
              if (setter) setter.call(field, value); else field.value = value;
              field.dispatchEvent(new Event('input', {bubbles: true}));
              field.dispatchEvent(new Event('change', {bubbles: true}));
              return true;
            }""",
            [selector, str(value)],
        )
    )


async def _click_submit(page: Any, names: tuple[str, ...]) -> bool:
    if await _click_any(page, names):
        return True
    button = await _first_visible(page, ('button[type="submit"]', 'input[type="submit"]'))
    if button is None:
        return False
    await button.click(timeout=5_000, force=True)
    return True


async def _wait_for_email_verification(page: Any, timeout_s: float = 30) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    while asyncio.get_running_loop().time() < deadline:
        body = await _body_text(page)
        if re.search(r"验证您的邮箱|验证码|Verify your email|verification code", body, re.I):
            return
        if await _first_visible(
            page,
            ('input[autocomplete="one-time-code"]', 'input[name="code"]', 'input[inputmode="numeric"]'),
        ):
            return
        if re.search(r"邮箱.*已被使用|无法注册|请求过于频繁|already.*email|too many", body, re.I):
            raise XaiBrowserFlowError(body[:300], stage="send_email")
        await _pause(page, 250)
    raise XaiBrowserFlowError("xAI 中文邮箱验证页面未出现", stage="send_email", retryable=True)


async def send_email(session_id: str, email: str) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        page = current.page
        await _click_any(page, ("全部拒绝", "接受全部", "Reject all", "Accept all"))
        email_field = await _first_visible(
            page,
            ('input[type="email"]', 'input[name="email"]', 'input[autocomplete="email"]'),
        )
        if email_field is None:
            if not await _click_any(page, ("使用邮箱注册", "Sign up with email")):
                raise XaiBrowserFlowError("未找到“使用邮箱注册”按钮", stage="send_email")
            email_field = await _first_visible(
                page,
                ('input[type="email"]', 'input[name="email"]', 'input[autocomplete="email"]'),
            )
        if email_field is None:
            raise XaiBrowserFlowError("未找到注册邮箱输入框", stage="send_email")
        await email_field.fill(str(email).strip())
        if not await _click_submit(page, ("注册", "继续", "Sign up", "Continue")):
            raise XaiBrowserFlowError("未找到邮箱注册提交按钮", stage="send_email")
        await _wait_for_email_verification(page)
        return {"ok": True, "grpc_status": "0", "url": page.url}


async def _fill_verification_code(page: Any, code: str) -> bool:
    normalized = re.sub(r"[^A-Za-z0-9]", "", str(code or ""))
    selectors = (
        'input[autocomplete="one-time-code"]',
        'input[name="code"]',
        'input[inputmode="numeric"]',
        'input[inputmode="text"]',
        'input[type="text"]',
    )
    for selector in selectors:
        visible: list[Any] = []
        try:
            locator = page.locator(selector)
            for index in range(await locator.count()):
                field = locator.nth(index)
                if await field.is_visible():
                    visible.append(field)
        except Exception:
            continue
        if not visible:
            continue
        if len(visible) == 1:
            await visible[0].fill(normalized)
            return True
        for field, character in zip(visible, normalized):
            await field.fill(character)
        return len(visible) >= len(normalized)
    return False


async def _wait_for_profile_form(page: Any, timeout_s: float = 30, *, retry_submit: bool = False) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    next_submit_at = asyncio.get_running_loop().time() + 1.0
    submit_attempts = 0
    last_submit_diagnostic = "none"
    last_body = ""
    while asyncio.get_running_loop().time() < deadline:
        if await _first_visible(page, ('input[name="givenName"]', 'input[autocomplete="given-name"]')):
            return
        last_body = await _body_text(page)
        if re.search(r"验证码.*(无效|错误|过期)|invalid.*code|expired.*code", last_body, re.I):
            raise XaiBrowserFlowError(last_body[:300], stage="verify_email")
        now = asyncio.get_running_loop().time()
        if retry_submit and now >= next_submit_at:
            next_submit_at = now + 2.0
            submit_attempts += 1
            try:
                clicked = await _click_submit(
                    page,
                    ("确认邮箱", "验证邮箱", "Confirm email", "Verify email", "继续", "Continue", "提交", "Submit"),
                )
                last_submit_diagnostic = f"attempt={submit_attempts},clicked={str(clicked).lower()}"
            except Exception as exc:
                last_submit_diagnostic = f"attempt={submit_attempts},error={type(exc).__name__}"
            print(f"[xai_browser] verify_email_submit {last_submit_diagnostic}", flush=True)
        await _pause(page, 250)
    detail = re.sub(r"\s+", " ", last_body).strip()[:240]
    raise XaiBrowserFlowError(
        f"邮箱验证码提交后未进入资料页 (url={page.url}, submit_attempts={submit_attempts}, "
        f"last_submit={last_submit_diagnostic}){': ' + detail if detail else ''}",
        stage="verify_email",
        retryable=True,
    )


async def _confirm_email_submission_if_needed(page: Any) -> bool:
    profile_selectors = ('input[name="givenName"]', 'input[autocomplete="given-name"]')
    confirm_names = ("确认邮箱", "验证邮箱", "Confirm email", "Verify email")
    for attempt in range(20):
        if await _first_visible(page, profile_selectors):
            return False
        if attempt >= 4 and await _click_submit(page, confirm_names):
            return True
        await _pause(page, 250)
    return False


async def verify_email(session_id: str, email: str, code: str) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        del email
        page = current.page
        if not await _fill_verification_code(page, code):
            raise XaiBrowserFlowError("未找到邮箱验证码输入框", stage="verify_email")
        try:
            await _wait_for_profile_form(page, retry_submit=True)
        except Exception:
            try:
                await page.screenshot(path=f"/tmp/xai-verify-{current.session_id}.png", full_page=True)
            except Exception:
                pass
            raise
        return {"ok": True, "grpc_status": "0", "url": page.url}


async def _inject_turnstile_token(page: Any, token: str) -> bool:
    if not token:
        return False
    return bool(
        await page.evaluate(
            """token => {
              const fields = [...document.querySelectorAll(
                'input[name="cf-turnstile-response"], textarea[name="cf-turnstile-response"], input[name="g-recaptcha-response"]'
              )];
              if (!fields.length) {
                const field = document.createElement('input');
                field.type = 'hidden';
                field.name = 'cf-turnstile-response';
                (document.querySelector('form') || document.body).appendChild(field);
                fields.push(field);
              }
              for (const field of fields) {
                const proto = field instanceof HTMLTextAreaElement
                  ? HTMLTextAreaElement.prototype : HTMLInputElement.prototype;
                const setter = Object.getOwnPropertyDescriptor(proto, 'value')?.set;
                if (setter) setter.call(field, token); else field.value = token;
                field.dispatchEvent(new Event('input', {bubbles: true}));
                field.dispatchEvent(new Event('change', {bubbles: true}));
              }
              return fields.length > 0;
            }""",
            token,
        )
    )


async def _cloudflare_frame_diagnostics(page: Any) -> list[dict[str, str]]:
    result: list[dict[str, str]] = []
    for frame in page.frames:
        if "challenges.cloudflare.com" not in str(frame.url or ""):
            continue
        body = ""
        try:
            body = str(await frame.locator("body").inner_text(timeout=1_500) or "")
        except Exception:
            pass
        body = re.sub(r"\s+", " ", body).strip()
        code_match = re.search(r"(?:错误代码|error code)\s*[:：]?\s*(\d{5,8})", body, re.I)
        ray_match = re.search(r"Ray ID\s*[:：]?\s*([a-z0-9-]+)", body, re.I)
        parsed = urlparse(str(frame.url or ""))
        result.append({
            "path": parsed.path[:160],
            "error_code": code_match.group(1) if code_match else "",
            "ray_id": ray_match.group(1) if ray_match else "",
            "text": body[:240],
        })
    return result[:8]


def _cloudflare_failure_label(frames: list[dict[str, str]]) -> str:
    codes = {str(item.get("error_code") or "").strip() for item in frames}
    codes.discard("")
    if any(code.startswith("600") for code in codes):
        return "cloudflare_generic_challenge_failure_bot_behavior_detected"
    if codes:
        return "cloudflare_challenge_error_" + "_".join(sorted(codes))
    return ""


def _turnstile_diagnostic_headline(summary: dict[str, Any]) -> str:
    frames = summary.get("cf_frames") or []
    first_frame = frames[0] if frames and isinstance(frames[0], dict) else {}
    browser = summary.get("browser") if isinstance(summary.get("browser"), dict) else {}
    hints = browser.get("client_hints") if isinstance(browser.get("client_hints"), dict) else {}
    webgl = browser.get("webgl") if isinstance(browser.get("webgl"), dict) else {}
    screen = browser.get("screen") if isinstance(browser.get("screen"), dict) else {}
    screen_label = f"{screen.get('width', 0)}x{screen.get('height', 0)}@{screen.get('dpr', 0)}"
    renderer = re.sub(r"\s+", " ", str(webgl.get("renderer") or "unknown")).strip()[:100]
    return (
        f"code={first_frame.get('error_code') or 'unknown'}, "
        f"ray={first_frame.get('ray_id') or 'unknown'}, "
        f"webdriver={browser.get('webdriver')}, "
        f"timezone={browser.get('timezone') or 'unknown'}, "
        f"language={browser.get('language') or 'unknown'}, "
        f"platformVersion={hints.get('platform_version') or 'unknown'}, "
        f"screen={screen_label}, webgl={renderer}"
    )


async def _turnstile_failure_diagnostics(
    page: Any,
    network_issues: list[str] | None,
) -> tuple[str, str, str, str]:
    from turnstile.solve import _browser_state, _read_widget_diagnostics

    widget = await _read_widget_diagnostics(page)
    browser = await _browser_state(page)
    frames = await _cloudflare_frame_diagnostics(page)
    resources: list[dict[str, object]] = []
    try:
        raw_resources = await page.evaluate(
            """() => performance.getEntriesByType('resource')
              .filter(item => String(item.name || '').includes('cloudflare'))
              .slice(-12)
              .map(item => ({
                name: (() => { try { const u = new URL(item.name); return u.hostname + u.pathname; } catch (_) { return ''; } })(),
                duration: Math.round(item.duration || 0),
                transfer: Number(item.transferSize || 0)
              }))"""
        )
        if isinstance(raw_resources, list):
            resources = raw_resources
    except Exception:
        pass

    screenshot = ""
    diagnostic_file = ""
    diagnostics_dir: Path | None = None
    stem = f"xai-turnstile-{int(time.time())}-{uuid.uuid4().hex[:8]}"
    try:
        diagnostics_dir = Path(__file__).resolve().parents[1] / "diagnostics"
        diagnostics_dir.mkdir(parents=True, exist_ok=True)
        screenshot_path = diagnostics_dir / f"{stem}.png"
        await page.screenshot(path=str(screenshot_path), full_page=True)
        screenshot = str(screenshot_path)
    except Exception:
        pass

    summary = {
        "classification": _cloudflare_failure_label(frames),
        "widget": widget,
        "browser": browser,
        "cf_frames": frames,
        "cf_resources": resources,
        "network": list(network_issues or [])[-12:],
    }
    full_json = json.dumps(summary, ensure_ascii=False, indent=2)
    if diagnostics_dir is not None:
        try:
            diagnostic_path = diagnostics_dir / f"{stem}.json"
            diagnostic_path.write_text(full_json, encoding="utf-8")
            diagnostic_file = str(diagnostic_path)
        except Exception:
            pass
    compact = json.dumps(summary, ensure_ascii=False, separators=(",", ":"))[:3000]
    return compact, screenshot, diagnostic_file, _turnstile_diagnostic_headline(summary)


async def _solve_turnstile_in_page(
    page: Any,
    fallback_token: str,
    timeout_s: float = 35,
    network_issues: list[str] | None = None,
) -> str:
    from turnstile.solve import _wait_for_turnstile_token

    deadline = time.monotonic() + max(5.0, float(timeout_s))
    token, clicks, error = await _wait_for_turnstile_token(page, deadline)
    if token:
        return token
    if fallback_token and await _inject_turnstile_token(page, fallback_token):
        return fallback_token
    diagnostics, screenshot, diagnostic_file, headline = await _turnstile_failure_diagnostics(
        page, network_issues
    )
    raise XaiBrowserFlowError(
        f"Cloudflare 拒绝当前浏览器环境（{headline}；clicks={clicks}, "
        f"error={error or 'none'}；诊断文件={diagnostic_file or 'none'}；"
        f"截图={screenshot or 'none'}；diagnostics={diagnostics}）",
        stage="turnstile",
        retryable=True,
    )


async def _signup_succeeded(page: Any) -> bool:
    parsed = urlparse(str(page.url or ""))
    body = await _body_text(page)
    if parsed.path.startswith("/account") and "/sign-" not in parsed.path:
        return True
    return bool(re.search(r"管理您的账户|欢迎|Manage your account|Welcome", body, re.I)) and not bool(
        re.search(r"完成注册|Complete your sign up", body, re.I)
    )


async def _form_diagnostics(page: Any) -> str:
    try:
        state = await page.evaluate(
            """() => {
              const submit = document.querySelector('button[type="submit"], input[type="submit"]');
              const token = document.querySelector('[name="cf-turnstile-response"], [name="g-recaptcha-response"]');
              const fields = ['givenName', 'familyName', 'password'].map(name => {
                const field = document.querySelector(`input[name="${name}"]`);
                return `${name}:${field ? field.value.length : -1}:${field?.getAttribute('aria-invalid') || ''}`;
              });
              return {
                submitDisabled: Boolean(submit?.disabled),
                tokenLength: token?.value?.length || 0,
                fields,
                invalidCount: document.querySelectorAll(':invalid').length,
              };
            }"""
        )
    except Exception:
        return "diagnostics=unavailable"
    return (
        f"submit_disabled={bool((state or {}).get('submitDisabled'))}, "
        f"turnstile_length={int((state or {}).get('tokenLength') or 0)}, "
        f"fields={','.join((state or {}).get('fields') or [])}, "
        f"invalid={int((state or {}).get('invalidCount') or 0)}"
    )


async def _wait_for_signup_success(
    page: Any,
    turnstile_token: str,
    profile: tuple[str, str, str],
    timeout_s: float = 60,
    network_issues: list[str] | None = None,
) -> None:
    deadline = asyncio.get_running_loop().time() + timeout_s
    retry_at = {12, 28, 44}
    iteration = 0
    last_body = ""
    while asyncio.get_running_loop().time() < deadline:
        if await _signup_succeeded(page):
            return
        last_body = await _body_text(page)
        if re.search(r"邮箱.*已被使用|账户.*已存在|already exists|already in use", last_body, re.I):
            raise XaiBrowserFlowError(last_body[:300], stage="create_account")
        if iteration in retry_at and re.search(r"完成注册|Complete your sign up", last_body, re.I):
            given_name, family_name, password = profile
            await _fill_first(page, ('input[name="givenName"]',), given_name)
            await _fill_first(page, ('input[name="familyName"]',), family_name)
            await _fill_first(page, ('input[name="password"]', 'input[type="password"]'), password)
            await _set_native_input_value(page, 'input[name="password"]', password)
            await _solve_turnstile_in_page(
                page, turnstile_token, timeout_s=20, network_issues=network_issues
            )
            await _pause(page, 400)
            await _click_submit(page, ("完成注册", "创建账户", "继续", "Complete sign up", "Create account", "Continue"))
        iteration += 1
        await _pause(page, 750)
    detail = re.sub(r"\s+", " ", last_body).strip()[:240]
    diagnostics = await _form_diagnostics(page)
    raise XaiBrowserFlowError(
        f"点击“完成注册”后未进入账户页 ({diagnostics}){': ' + detail if detail else ''}",
        stage="create_account",
        retryable=True,
    )


async def signup(
    session_id: str,
    *,
    email: str,
    password: str,
    code: str,
    given_name: str,
    family_name: str,
    turnstile_token: str,
    action_id: str,
    next_router_state_tree: str,
) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        del email, code, action_id, next_router_state_tree
        page = current.page
        fields = (
            (("input[name=\"givenName\"]", 'input[autocomplete="given-name"]'), given_name, "名字"),
            (("input[name=\"familyName\"]", 'input[autocomplete="family-name"]'), family_name, "姓氏"),
            (("input[name=\"password\"]", 'input[type="password"]', 'input[autocomplete="new-password"]'), password, "密码"),
        )
        for selectors, value, label in fields:
            if not await _fill_first(page, selectors, value):
                raise XaiBrowserFlowError(f"未找到{label}输入框", stage="create_account")
        await _set_native_input_value(page, 'input[name="password"]', password)
        await _pause(page, 1_000)
        await _solve_turnstile_in_page(page, turnstile_token, network_issues=current.network_issues)
        await _pause(page, 500)
        if not await _click_submit(
            page,
            ("完成注册", "创建账户", "继续", "提交", "Complete sign up", "Create account", "Continue", "Submit"),
        ):
            raise XaiBrowserFlowError("未找到“完成注册”按钮", stage="create_account")
        try:
            await _wait_for_signup_success(
                page,
                turnstile_token,
                (given_name, family_name, password),
                network_issues=current.network_issues,
            )
        except Exception:
            try:
                await page.screenshot(path=f"/tmp/xai-signup-{current.session_id}.png", full_page=True)
            except Exception:
                pass
            raise
        cookies = await _cookie_snapshot(page)
        sso = _cookie_value(cookies, "sso", "sso-rw")
        if not sso:
            raise XaiBrowserFlowError("注册已进入账户页，但浏览器中没有 xAI SSO Cookie", stage="cookie_setter", retryable=True)
        return {
            "ok": True,
            "sso": sso,
            "sso_rw": _cookie_value(cookies, "sso-rw"),
            "cookies": cookies,
            "redirect_url": page.url,
            "setter_hops": 0,
        }


async def _click_any(page: Any, names: tuple[str, ...]) -> bool:
    for name in names:
        try:
            button = page.get_by_role("button", name=name, exact=True)
            if await button.count() and await button.first.is_visible():
                await button.first.click(timeout=2_000)
                return True
        except Exception:
            pass
        try:
            locator = page.locator(
                f'button:has-text("{name}"), [role="button"]:has-text("{name}"), '
                f'input[type="submit"][value="{name}"]'
            )
            if await locator.count() and await locator.first.is_visible():
                await locator.first.click(timeout=2_000)
                return True
        except Exception:
            pass
    return False


async def _click_device_consent(page: Any) -> tuple[str, str]:
    allow_markers = (
        "allow", "authorize", "approve", "confirm", "permit", "grant",
        "允许", "授权", "同意", "确认", "許可", "承認", "허용", "승인", "확인",
        "zulassen", "genehmigen", "bestätigen", "autoriser", "approuver",
        "permettre", "permitir", "autorizar", "aprobar", "consenti", "autorizza",
    )
    deny_markers = (
        "deny", "reject", "cancel", "decline", "refuse",
        "拒绝", "取消", "不允许", "拒否", "キャンセル", "거부", "취소",
        "ablehnen", "abbrechen", "verweigern", "refuser", "annuler",
        "rechazar", "cancelar", "denegar", "rifiuta", "annulla", "nega",
        "nicht zulassen", "nicht erlauben", "nicht genehmigen",
        "ne pas autoriser", "ne pas permettre", "no autorizar", "no permitir",
        "non consentire", "non autorizzare",
    )
    click_errors: list[str] = []
    fallback_controls: list[tuple[Any, str]] = []
    selectors = (
        'form button, form input[type="submit"], main button, main input[type="submit"]',
    )

    async def click_control(control: Any) -> tuple[str, str]:
        try:
            await control.click(timeout=2_000)
            return "clicked", ""
        except Exception as click_error:
            try:
                await control.click(timeout=2_000, force=True)
                return "force_clicked", type(click_error).__name__
            except Exception as force_error:
                return "", f"{type(click_error).__name__}/{type(force_error).__name__}"

    for selector in selectors:
        try:
            controls = page.locator(selector)
            for index in range(await controls.count()):
                control = controls.nth(index)
                if not await control.is_visible():
                    continue
                values: list[str] = []
                for attribute in ("value", "aria-label"):
                    try:
                        values.append(str(await control.get_attribute(attribute) or "").strip())
                    except Exception:
                        pass
                try:
                    values.insert(0, str(await control.inner_text(timeout=1_000) or "").strip())
                except Exception:
                    pass
                label = " ".join(value for value in values if value)
                if any(marker in label.lower() for marker in deny_markers):
                    continue
                if any(marker in label.lower() for marker in allow_markers):
                    click_method, click_error = await click_control(control)
                    if click_method:
                        suffix = ":force" if click_method == "force_clicked" else ""
                        return f"consent_form:{label or index}{suffix}", click_method
                    click_errors.append(f"form[{index}]={click_error}")
                else:
                    fallback_controls.append((control, label or str(index)))
        except Exception as exc:
            click_errors.append(f"form_lookup={type(exc).__name__}")

    # An unlabeled/translated submit is safe only when it is the sole
    # non-deny candidate in the consent form.
    if len(fallback_controls) == 1:
        control, label = fallback_controls[0]
        click_method, click_error = await click_control(control)
        if click_method:
            suffix = ":force" if click_method == "force_clicked" else ""
            return f"consent_form_fallback:{label}{suffix}", click_method
        click_errors.append(f"form_fallback={click_error}")

    for name in ("Allow", "Authorize", "Approve", "Confirm", "允许", "授权", "同意", "确认"):
        try:
            button = page.get_by_role("button", name=name, exact=True)
            if await button.count() and await button.first.is_visible():
                click_method, click_error = await click_control(button.first)
                if click_method:
                    suffix = ":force" if click_method == "force_clicked" else ""
                    return f"button:{name}{suffix}", click_method
                click_errors.append(f"button:{name}={click_error}")
        except Exception as exc:
            click_errors.append(f"button:{name}={type(exc).__name__}")
    return "", ";".join(click_errors[-3:]) or "allow_control_not_found"


async def _submit_device_code(page: Any, user_code: str) -> tuple[bool, str]:
    field = await _first_visible(
        page,
        (
            'input[name="user_code"]',
            'input[autocomplete="one-time-code"]',
            'input[inputmode="text"]',
        ),
    )
    if field is None:
        return False, "code_input_not_visible"

    value = ""
    try:
        value = str(await field.input_value() or "")
    except Exception:
        pass
    if user_code.replace("-", "") not in value.replace("-", ""):
        try:
            await field.fill("")
            await field.press_sequentially(user_code)
        except Exception as exc:
            return False, f"code_fill={type(exc).__name__}"

    if await _click_any(page, ("Continue", "Next", "Submit", "Verify", "继续", "下一步", "提交", "验证")):
        return True, "button"
    try:
        await field.press("Enter")
        return True, "enter"
    except Exception as exc:
        return False, f"submit_control_not_found;enter={type(exc).__name__}"


def _device_authorization_outcome(url: str, body: str) -> tuple[str, str]:
    """Classify the device result without treating a denied done page as success."""
    parsed = urlparse(url)
    query_error = parse_qs(parsed.query).get("error", [""])[0].strip().lower()
    if query_error:
        return "failed", f"device_verify_failed:{query_error}"

    normalized_body = str(body or "").lower()
    if any(
        marker in normalized_body
        for marker in (
            "access denied",
            "authorization denied",
            "device authorization was denied",
            "request was denied",
            "拒绝访问",
            "授权已拒绝",
            "未获授权",
            "zugriff verweigert",
            "autorisierung abgelehnt",
            "accès refusé",
            "autorisation refusée",
            "acceso denegado",
            "autorización denegada",
            "accesso negato",
            "autorizzazione negata",
        )
    ):
        return "failed", "device_verify_failed:access_denied"

    if "/oauth2/device/done" in parsed.path or any(
        marker in normalized_body
        for marker in (
            "device authorized",
            "device has been authorized",
            "you can close this window",
            "已授权",
            "设备已授权",
            "可以关闭",
        )
    ):
        return "confirmed", "confirmed"
    return "pending", ""


async def authorize_device(
    session_id: str,
    *,
    verification_url: str,
    user_code: str,
    timeout_s: float,
) -> dict[str, Any]:
    current = await _session(session_id)
    async with current.lock:
        target = _allowed_url(verification_url, stage="device_consent")
        await current.page.goto(target, wait_until="domcontentloaded", timeout=60_000)

        deadline = asyncio.get_running_loop().time() + max(15.0, float(timeout_s))
        last_code_submit_at: float | None = None
        code_submit_attempts = 0
        last_code_diagnostic = "none"
        device_page_reload_attempts = 0
        last_consent_click_at: float | None = None
        consent_attempts = 0
        cookie_attempts = 0
        last_click_diagnostic = "none"
        reason = ""
        while asyncio.get_running_loop().time() < deadline:
            url = current.page.url
            parsed = urlparse(url)
            host = (parsed.hostname or "").lower()
            if parsed.scheme != "https" or host not in _ALLOWED_HOSTS:
                reason = "unsafe_page"
                break
            try:
                body = (await current.page.locator("body").inner_text(timeout=3_000)).lower()
            except Exception:
                body = ""
            try:
                title = (await current.page.title()).lower()
            except Exception:
                title = ""
            outcome, outcome_reason = _device_authorization_outcome(url, body)
            if outcome == "failed":
                reason = outcome_reason
                break
            if outcome == "confirmed":
                cookies = await _cookie_snapshot(current.page)
                return {"ok": True, "reason": "confirmed", "final_url": url, "cookies": cookies}
            if "rate limit" in body or "too many requests" in body:
                reason = "rate_limited"
                break
            if ("attention required" in title and "cloudflare" in title) or "cloudflare ray id" in body:
                reason = "challenge_required"
                break
            if any(marker in body for marker in ("continue with email", "sign in with email", "使用邮箱登录")):
                reason = "login_required_session_lost"
                break
            now = asyncio.get_running_loop().time()
            on_device_code_page = parsed.path.rstrip("/") == "/oauth2/device"
            if on_device_code_page:
                if last_code_submit_at is None or now - last_code_submit_at >= 2.0:
                    last_code_submit_at = now
                    code_submit_attempts += 1
                    submitted, submit_result = await _submit_device_code(current.page, user_code)
                    last_code_diagnostic = (
                        f"attempt={code_submit_attempts},submitted={str(submitted).lower()},result={submit_result}"
                    )
                    print(f"[xai_browser] device_code {last_code_diagnostic}", flush=True)
                    if submitted:
                        await current.page.wait_for_timeout(700)
                        continue
                    if (
                        submit_result == "code_input_not_visible"
                        and last_consent_click_at is not None
                        and now - last_consent_click_at >= 5.0
                        and device_page_reload_attempts < 2
                    ):
                        device_page_reload_attempts += 1
                        await current.page.goto(target, wait_until="domcontentloaded", timeout=60_000)
                        last_code_submit_at = None
                        print(
                            f"[xai_browser] device_code reload={device_page_reload_attempts} after_consent=true",
                            flush=True,
                        )
                        continue
            if cookie_attempts < 2 and await _click_any(
                current.page,
                ("Reject all", "Reject All", "Accept all", "Accept All", "全部拒绝", "拒绝全部"),
            ):
                cookie_attempts += 1
                await current.page.wait_for_timeout(400)
            on_consent_page = "/oauth2/device/consent" in parsed.path or any(
                marker in body for marker in ("authorize grok", "allow access", "wants to access", "授权 grok", "请求访问")
            )
            if on_consent_page:
                if last_consent_click_at is None or now - last_consent_click_at >= 2.0:
                    last_consent_click_at = now
                    consent_attempts += 1
                    before_url = current.page.url
                    before_body = body
                    clicked, click_result = await _click_device_consent(current.page)
                    if clicked:
                        await current.page.wait_for_timeout(900)
                        try:
                            after_body = (await current.page.locator("body").inner_text(timeout=3_000)).lower()
                        except Exception:
                            after_body = ""
                        after_url = current.page.url
                        changed = after_url != before_url or after_body != before_body
                        last_click_diagnostic = (
                            f"attempt={consent_attempts},control={clicked},page_changed={str(changed).lower()}"
                        )
                        print(f"[xai_browser] device_consent {last_click_diagnostic}", flush=True)
                        post_outcome, post_reason = _device_authorization_outcome(after_url, after_body)
                        if post_outcome == "confirmed":
                            cookies = await _cookie_snapshot(current.page)
                            return {"ok": True, "reason": "confirmed", "final_url": after_url, "cookies": cookies}
                        if post_outcome == "failed":
                            reason = post_reason
                            break
                        continue
                    last_click_diagnostic = (
                        f"attempt={consent_attempts},control=none,result={click_result}"
                    )
                    print(f"[xai_browser] device_consent {last_click_diagnostic}", flush=True)
                await current.page.wait_for_timeout(500)
                continue
            await current.page.wait_for_timeout(700)
        raise XaiBrowserFlowError(
            f"xAI browser device authorization failed: {reason or 'confirmation_timeout'} "
            f"(code_attempts={code_submit_attempts}, last_code={last_code_diagnostic}, "
            f"device_reloads={device_page_reload_attempts}, "
            f"consent_attempts={consent_attempts}, last_click={last_click_diagnostic})",
            stage="approve",
            retryable=reason in {"", "challenge_required", "rate_limited"},
        )


async def close_session(session_id: str) -> bool:
    async with _sessions_lock:
        current = _sessions.pop(str(session_id or "").strip(), None)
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
    "XaiBrowserFlowError",
    "authorize_device",
    "cleanup_expired_sessions",
    "close_all_sessions",
    "close_session",
    "send_email",
    "signup",
    "start_session",
    "verify_email",
]
