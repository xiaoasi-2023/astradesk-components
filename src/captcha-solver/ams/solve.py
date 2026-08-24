"""AWS Signin AMS CAPTCHA adapter.

The Signin frontend supplies a redemption token and a CDN URL. The official
AMS client runs in the page, displays the challenge when required, and reports
an accessCode through its onChallengeComplete callback. This adapter only
hosts that official client and returns the accessCode to the caller; it does
not submit the registration/password request.
"""
import asyncio
import errno
import random
import re
import time
from typing import Any

import cloakbrowser

from common.browser import browser_kwargs


_AMS_SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security check</title></head><body><div id="main-container" class="awsui"></div></body></html>"""

_AMS_BROWSER_SLOT = asyncio.Semaphore(1)


class AMSStageError(RuntimeError):
    """Preserve the failing browser phase without exposing challenge values."""

    def __init__(self, stage: str, error: Exception):
        self.stage = stage
        super().__init__(f"{stage}: {type(error).__name__}: {error}")


async def _await_stage(stage: str, awaitable):
    try:
        return await awaitable
    except Exception as error:
        raise AMSStageError(stage, error) from error


async def _launch_browser(kwargs: dict):
    """Retry only the transient Windows Playwright driver EINVAL once."""
    for attempt in range(2):
        try:
            return await cloakbrowser.launch_async(**kwargs)
        except OSError as error:
            if error.errno != errno.EINVAL or attempt > 0:
                raise
            await asyncio.sleep(random.uniform(0.3, 0.5))


def _restore_cookies(cookies: list | None, page_url: str) -> list[dict]:
    result = []
    for raw in cookies or []:
        if not isinstance(raw, dict):
            continue
        name = str(raw.get("name") or "").strip()
        value = raw.get("value")
        if not name or value is None:
            continue
        # This list goes straight to Playwright, so use its URL form only.
        # Mixing URL with domain/path is unnecessary and behaves differently
        # across Playwright/cloakbrowser versions.
        item = {"name": name, "value": str(value), "url": page_url}
        same_site = str(raw.get("sameSite") or "").strip().capitalize()
        if same_site in {"Strict", "Lax", "None"}:
            item["sameSite"] = same_site
        result.append(item)
    return result


async def _install_document_route(page, page_url: str) -> None:
    """Keep the signin origin without replaying its one-time registration URL."""
    async def serve_shell(route) -> None:
        await route.fulfill(
            status=200,
            content_type="text/html; charset=utf-8",
            body=_AMS_SHELL,
        )

    await page.route(re.compile(r"^" + re.escape(page_url) + r"$"), serve_shell)


async def _install_client(
    page, token: str, cdn: str, locale: str, show_challenge_on_load: bool
) -> None:
    await page.evaluate(
        """({token, cdn, locale, showChallengeOnLoad}) => {
          window.__kiroAMS = {
            accessCode: '', error: '', displayed: false, loaded: false,
            initialized: false, completed: false, callbackCount: 0,
            resultShape: '', phase: 'installing', clickCount: 0,
            trustedClickCount: 0, pointerDownCount: 0, lastTarget: '',
            topTarget: '', iframeCount: 0, iframeSrcs: [],
            visibleButtonCount: 0
          };
          const report = payload => {
            try {
              const pending = window.__kiroAMSReport?.(payload);
              if (pending && typeof pending.catch === 'function') pending.catch(() => {});
            } catch (_) {}
          };
          window.initAMS = function(client) {
            if (!client || typeof client.init !== 'function') {
              window.__kiroAMS.error = 'AMS client API missing';
              report({phase: 'error', error: window.__kiroAMS.error});
              return;
            }
            if (window.__kiroAMS.initialized) return;
            window.__kiroAMS.phase = 'initializing';
            client.init({
              redemptionToken: token,
              locale: locale || 'en-us',
              showChallengeOnLoad,
              onChallengeDisplay: () => {
                window.__kiroAMS.displayed = true;
                window.__kiroAMS.phase = 'challenge_displayed';
                report({phase: 'challenge_displayed', displayed: true});
                window.focus();
              },
              onChallengeComplete: result => {
                window.__kiroAMS.callbackCount += 1;
                window.__kiroAMS.completed = true;
                window.__kiroAMS.phase = 'challenge_completed';
                window.__kiroAMS.resultShape = result && typeof result === 'object'
                  ? Object.keys(result).sort().join(',') : typeof result;
                window.__kiroAMS.accessCode = String(result?.accessCode || '');
                report({
                  phase: 'challenge_completed', completed: true,
                  callbackCount: window.__kiroAMS.callbackCount,
                  resultShape: window.__kiroAMS.resultShape,
                  accessCode: window.__kiroAMS.accessCode
                });
              },
              onError: error => {
                window.__kiroAMS.phase = 'error';
                window.__kiroAMS.error = String(error?.errorMessage || error || 'AMS error');
                report({phase: 'error', error: window.__kiroAMS.error});
              }
            });
            window.__kiroAMS.initialized = true;
            if (!window.__kiroAMS.displayed) window.__kiroAMS.phase = 'waiting';
            report({phase: 'waiting'});
          };
          document.getElementById('captcha-client-script-cdn')?.remove();
          document.getElementById('kiro-ams-style')?.remove();
          const wrapper = document.createElement('div');
          wrapper.className = 'awsui-util-mt-l';
          const root = document.createElement('div');
          root.id = 'captcha';
          root.dataset.callback = 'initAMS';
          root.dataset.testid = 'ams-captcha';
          wrapper.appendChild(root);
          const hiddenToken = document.createElement('input');
          hiddenToken.type = 'hidden';
          hiddenToken.dataset.testid = 'captcha-token';
          hiddenToken.value = token;
          wrapper.appendChild(hiddenToken);
          const host = document.getElementById('main-container') || document.body;
          host.replaceChildren(wrapper);

          const describe = node => {
            if (!node) return '';
            const name = String(node.tagName || node.nodeName || '').toLowerCase();
            const id = node.id ? '#' + node.id : '';
            const cls = typeof node.className === 'string' && node.className
              ? '.' + node.className.trim().split(/\\s+/).slice(0, 3).join('.') : '';
            return (name + id + cls).slice(0, 180);
          };
          const sampleDOM = event => {
            const state = window.__kiroAMS;
            if (!state) return;
            const frames = Array.from(document.querySelectorAll('iframe'));
            state.iframeCount = frames.length;
            state.iframeSrcs = frames.map(frame => String(frame.src || '').slice(0, 240)).slice(0, 6);
            state.visibleButtonCount = Array.from(document.querySelectorAll('button')).filter(button => {
              const rect = button.getBoundingClientRect();
              const style = getComputedStyle(button);
              return rect.width > 0 && rect.height > 0 && style.visibility !== 'hidden' && style.display !== 'none';
            }).length;
            if (event && Number.isFinite(event.clientX) && Number.isFinite(event.clientY)) {
              state.topTarget = describe(document.elementFromPoint(event.clientX, event.clientY));
            }
          };
          document.addEventListener('pointerdown', event => {
            window.__kiroAMS.pointerDownCount += 1;
            window.__kiroAMS.lastTarget = describe(event.target);
            sampleDOM(event);
            report({
              phase: 'pointerdown', pointerDownCount: window.__kiroAMS.pointerDownCount,
              lastTarget: window.__kiroAMS.lastTarget, topTarget: window.__kiroAMS.topTarget,
              iframeCount: window.__kiroAMS.iframeCount
            });
          }, true);
          document.addEventListener('click', event => {
            window.__kiroAMS.clickCount += 1;
            if (event.isTrusted) window.__kiroAMS.trustedClickCount += 1;
            window.__kiroAMS.lastTarget = describe(event.target);
            sampleDOM(event);
            report({
              phase: 'click', clickCount: window.__kiroAMS.clickCount,
              trustedClickCount: window.__kiroAMS.trustedClickCount,
              lastTarget: window.__kiroAMS.lastTarget, topTarget: window.__kiroAMS.topTarget,
              iframeCount: window.__kiroAMS.iframeCount
            });
          }, true);
          const observer = new MutationObserver(() => sampleDOM());
          observer.observe(root, {childList: true, subtree: true, attributes: true});
          window.__kiroAMSObserver = observer;
          const script = document.createElement('script');
          script.id = 'captcha-client-script-cdn';
          script.src = cdn;
          script.defer = true;
          script.dataset.testid = 'ams-captcha-cdn';
          script.onload = () => {
            window.__kiroAMS.loaded = true;
            sampleDOM();
          };
          script.onerror = () => {
            window.__kiroAMS.error = 'AMS CDN load failed';
            report({phase: 'error', error: window.__kiroAMS.error});
          };
          document.body.appendChild(script);
        }""",
        {
            "token": token,
            "cdn": cdn,
            "locale": locale,
            "showChallengeOnLoad": show_challenge_on_load,
        },
    )


async def _submit_password(
    page,
    api_url: str,
    payload: dict,
    headers: dict[str, str] | None,
    referer: str | None,
    access_code: str,
) -> dict:
    """Submit the password step from the browser session that solved AMS."""
    return await page.evaluate(
        """async ({endpoint, payload, headers, referer, accessCode}) => {
          const body = structuredClone(payload || {});
          body.captchaRequest = {captchaAccessCode: accessCode};
          const blocked = new Set([
            'accept-encoding', 'connection', 'content-length', 'cookie', 'host',
            'origin', 'proxy-connection', 'referer', 'user-agent'
          ]);
          const requestHeaders = {};
          for (const [name, value] of Object.entries(headers || {})) {
            const lower = name.toLowerCase();
            if (!blocked.has(lower) && !lower.startsWith('sec-')) {
              requestHeaders[name] = String(value);
            }
          }
          requestHeaders['content-type'] = 'application/json';
          const options = {
            method: 'POST', credentials: 'include', redirect: 'follow',
            headers: requestHeaders, body: JSON.stringify(body)
          };
          if (referer) options.referrer = referer;
          try {
            const response = await fetch(endpoint, options);
            const text = await response.text();
            let data = null;
            try { data = text ? JSON.parse(text) : null; } catch (_) {}
            return {
              attempted: true, status: response.status, ok: response.ok,
              url: response.url, data, body: text.slice(0, 4000)
            };
          } catch (error) {
            return {
              attempted: true, status: 0, ok: false,
              error: String(error?.message || error || 'browser fetch failed')
            };
          }
        }""",
        {
            "endpoint": api_url,
            "payload": payload,
            "headers": headers or {},
            "referer": referer or "",
            "accessCode": access_code,
        },
    )


async def _start_challenge(page) -> bool:
    """Click only the outer Verify control using Playwright's trusted input."""
    try:
        await page.wait_for_selector(
            'button:has-text("Verify")', timeout=3000, state="visible"
        )
        await page.click('button:has-text("Verify")')
        return True
    except Exception:
        return False


def _public_state(state: Any) -> dict:
    if not isinstance(state, dict):
        return {"phase": "invalid_state"}
    return {
        "loaded": bool(state.get("loaded")),
        "initialized": bool(state.get("initialized")),
        "displayed": bool(state.get("displayed")),
        "completed": bool(state.get("completed")),
        "callback_count": int(state.get("callbackCount") or 0),
        "result_shape": str(state.get("resultShape") or "")[:120],
        "phase": str(state.get("phase") or "unknown")[:80],
        "navigation_count": int(state.get("navigation_count") or 0),
        "reinstall_count": int(state.get("reinstall_count") or 0),
        "click_count": int(state.get("clickCount") or 0),
        "trusted_click_count": int(state.get("trustedClickCount") or 0),
        "pointer_down_count": int(state.get("pointerDownCount") or 0),
        "last_target": str(state.get("lastTarget") or "")[:180],
        "top_target": str(state.get("topTarget") or "")[:180],
        "iframe_count": int(state.get("iframeCount") or 0),
        "iframe_srcs": [str(item)[:240] for item in (state.get("iframeSrcs") or [])[:6]],
        "visible_button_count": int(state.get("visibleButtonCount") or 0),
        "console_errors": [str(item)[:300] for item in (state.get("console_errors") or [])[-8:]],
        "page_errors": [str(item)[:300] for item in (state.get("page_errors") or [])[-8:]],
        "request_failures": [str(item)[:300] for item in (state.get("request_failures") or [])[-8:]],
    }


def _navigation_interrupted(error: Exception) -> bool:
    message = str(error).lower()
    return any(fragment in message for fragment in (
        "execution context was destroyed",
        "most likely because of a navigation",
        "cannot find context with specified id",
        "frame was detached",
    ))


async def solve_ams(
    page_url: str,
    captcha_token: str,
    captcha_cdn: str,
    captcha_ces: str | None = None,
    cookies: list | None = None,
    proxy: str | None = None,
    user_agent: str | None = None,
    timeout_s: int = 300,
    browser_mode: str | None = None,
    show_challenge_on_load: bool = True,
    submit_password: bool = False,
    password_payload: dict | None = None,
    password_api_url: str | None = None,
    password_headers: dict[str, str] | None = None,
    password_referer: str | None = None,
) -> dict:
    if not page_url or not captcha_token or not captcha_cdn:
        return {"solved": False, "error": "page_url, captcha_token and captcha_cdn are required"}
    locale = "en-us"
    # AMS is browser-backed, but the sidecar must not surface a user-facing
    # challenge window during a protocol registration run. Callers can still
    # explicitly request visible mode for diagnostics.
    kwargs = browser_kwargs("XAI", proxy=proxy, mode=browser_mode or "hidden", locale=locale)
    if user_agent:
        args = list(kwargs.get("args") or [])
        args.append(f"--user-agent={user_agent}")
        kwargs["args"] = args
    started = time.monotonic()
    async with _AMS_BROWSER_SLOT:
        browser = await _await_stage("browser_launch", _launch_browser(kwargs))
        async with browser:
            return await _solve_in_browser(
                browser=browser,
                page_url=page_url,
                captcha_token=captcha_token,
                captcha_cdn=captcha_cdn,
                cookies=cookies,
                timeout_s=timeout_s,
                browser_mode=browser_mode,
                show_challenge_on_load=show_challenge_on_load,
                submit_password=submit_password,
                password_payload=password_payload,
                password_api_url=password_api_url,
                password_headers=password_headers,
                password_referer=password_referer,
                locale=locale,
                started=started,
            )


async def _solve_in_browser(
    *, browser, page_url: str, captcha_token: str, captcha_cdn: str,
    cookies: list | None, timeout_s: int, browser_mode: str | None,
    show_challenge_on_load: bool, submit_password: bool,
    password_payload: dict | None, password_api_url: str | None,
    password_headers: dict[str, str] | None, password_referer: str | None,
    locale: str, started: float,
) -> dict:
        page = await _await_stage("page_create", browser.new_page())
        bridge_state: dict[str, Any] = {
            "accessCode": "",
            "error": "",
            "displayed": False,
            "completed": False,
            "phase": "created",
            "navigation_count": 0,
            "reinstall_count": 0,
            "console_errors": [],
            "page_errors": [],
            "request_failures": [],
        }

        def receive_browser_state(payload: Any) -> None:
            if not isinstance(payload, dict):
                return
            for key in (
                "accessCode", "error", "displayed", "completed",
                "callbackCount", "resultShape", "phase", "clickCount",
                "trustedClickCount", "pointerDownCount", "lastTarget",
                "topTarget", "iframeCount", "iframeSrcs", "visibleButtonCount",
            ):
                if key in payload:
                    bridge_state[key] = payload[key]

        try:
            # Playwright exposed functions are reinstalled in every navigation
            # context. AMS may replace the top-level document after Verify is
            # clicked, so the accessCode must also live outside page JavaScript.
            await page.expose_function("__kiroAMSReport", receive_browser_state)
            if hasattr(page, "on"):
                page.on("console", lambda message: (
                    bridge_state["console_errors"].append(str(message.text)[:300])
                    if message.type == "error" else None
                ))
                page.on("pageerror", lambda error: bridge_state["page_errors"].append(str(error)[:300]))
                page.on("requestfailed", lambda request: bridge_state["request_failures"].append(
                    f"{request.method} {request.url[:220]}: {request.failure}"
                ))
            restored = _restore_cookies(cookies, page_url)
            if restored:
                await _await_stage("cookie_restore", page.context.add_cookies(restored))
            await _await_stage("document_route", _install_document_route(page, page_url))
            await _await_stage(
                "page_navigation",
                page.goto(page_url, wait_until="domcontentloaded", timeout=45_000),
            )
            await _await_stage(
                "client_install",
                _install_client(
                    page, captcha_token, captcha_cdn, locale, show_challenge_on_load
                ),
            )
            await _await_stage("challenge_start", _start_challenge(page))
            visible_mode = (browser_mode or "hidden").lower() == "visible"
            if visible_mode:
                try:
                    await page.bring_to_front()
                except Exception:
                    pass
            deadline = time.monotonic() + max(15, min(int(timeout_s or 300), 600))
            challenge_announced = visible_mode
            state = {}
            while time.monotonic() < deadline:
                try:
                    page_state = await page.evaluate(
                        """() => window.__kiroAMS || null"""
                    )
                    if isinstance(page_state, dict):
                        state = {**bridge_state, **page_state}
                    else:
                        state = dict(bridge_state)
                        if page.url == page_url and not bridge_state.get("completed"):
                            try:
                                await _install_client(
                                    page,
                                    captcha_token,
                                    captcha_cdn,
                                    locale,
                                    show_challenge_on_load,
                                )
                                await _start_challenge(page)
                                bridge_state["reinstall_count"] = int(
                                    bridge_state.get("reinstall_count") or 0
                                ) + 1
                                bridge_state["phase"] = "client_reinstalled"
                                state = dict(bridge_state)
                            except Exception as reinstall_error:
                                if not _navigation_interrupted(reinstall_error):
                                    raise
                except Exception as evaluate_error:
                    if not _navigation_interrupted(evaluate_error):
                        raise
                    bridge_state["navigation_count"] = int(
                        bridge_state.get("navigation_count") or 0
                    ) + 1
                    bridge_state["phase"] = "challenge_navigation"
                    state = dict(bridge_state)
                    await asyncio.sleep(0.25)
                    continue

                access_code = str(
                    bridge_state.get("accessCode") or state.get("accessCode") or ""
                ).strip()
                error = str(
                    bridge_state.get("error") or state.get("error") or ""
                ).strip()
                if access_code:
                    result = {
                        "solved": True,
                        "accessCode": access_code,
                        "method": "official-ams-client",
                        "phase": "challenge_completed",
                        "ams_state": _public_state(state),
                        "elapsed": round(time.monotonic() - started, 1),
                    }
                    if submit_password:
                        if not password_api_url or not password_payload:
                            return {
                                **result,
                                "solved": False,
                                "error": "password submission parameters are incomplete",
                            }
                        submit_result = await _submit_password(
                            page,
                            password_api_url,
                            password_payload,
                            password_headers,
                            password_referer,
                            access_code,
                        )
                        result["passwordSubmitted"] = bool(submit_result.get("ok"))
                        result["passwordSubmitResult"] = submit_result
                        if submit_result.get("error"):
                            result["passwordSubmitError"] = str(submit_result["error"])
                        result["cookies"] = await page.context.cookies()
                    return result
                if error:
                    return {
                        "solved": False,
                        "error": error,
                        "method": "official-ams-client",
                        "ams_state": _public_state(state),
                        "elapsed": round(time.monotonic() - started, 1),
                    }
                if (bridge_state.get("displayed") or state.get("displayed")) and not challenge_announced:
                    challenge_announced = True
                    try:
                        await page.bring_to_front()
                    except Exception:
                        pass
                await asyncio.sleep(0.5)
            return {
                "solved": False,
                "error": (
                    "AMS challenge displayed; accessCode was not returned"
                    if bridge_state.get("displayed") or state.get("displayed")
                    else "AMS client did not return accessCode"
                ),
                "method": "official-ams-client",
                "ams_state": _public_state(state),
                "elapsed": round(time.monotonic() - started, 1),
            }
        finally:
            await page.close()


__all__ = ["solve_ams"]
