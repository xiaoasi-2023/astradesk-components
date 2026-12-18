"""AWS Signin AMS CAPTCHA adapter.

The Signin frontend supplies a redemption token and a CDN URL. The official
AMS client runs in the page, displays the challenge when required, and reports
an accessCode through its onChallengeComplete callback. This adapter can also
submit the final password step from the same browser context. Diagnostic
submission results are allowlisted so request payloads, cookies, access codes,
and response bodies never leave the browser helper.
"""
import asyncio
import errno
import json
import math
import random
import re
import time
from typing import Any
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import cloakbrowser

from common.browser import browser_kwargs


_AMS_SHELL = """<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security check</title></head><body><div id="main-container" class="awsui"></div></body></html>"""

_AMS_BROWSER_SLOT = asyncio.Semaphore(1)
_NETWORK_OBSERVATION_LIMIT = 40
_REQUEST_HEADER_ALLOWLIST = {
    "origin",
    "referer",
    "sec-fetch-dest",
    "sec-fetch-mode",
    "sec-fetch-site",
    "sec-fetch-user",
    "accept",
    "content-type",
    "accept-language",
    "user-agent",
    "sec-ch-ua",
    "sec-ch-ua-mobile",
    "sec-ch-ua-platform",
}


def _sanitize_url(raw: Any) -> str:
    value = str(raw or "")[:4096]
    if not value:
        return ""
    try:
        parsed = urlsplit(value)
        if not parsed.scheme:
            return parsed.path[:512]
        if parsed.scheme not in {"http", "https"}:
            return urlunsplit((parsed.scheme, "", parsed.path, "", ""))[:512]
        hostname = parsed.hostname or ""
        if ":" in hostname and not hostname.startswith("["):
            hostname = f"[{hostname}]"
        try:
            port = f":{parsed.port}" if parsed.port else ""
        except ValueError:
            port = ""
        return urlunsplit((parsed.scheme, hostname + port, parsed.path, "", ""))[:512]
    except (TypeError, ValueError):
        return ""


def _url_origin(raw: Any) -> str:
    sanitized = _sanitize_url(raw)
    try:
        parsed = urlsplit(sanitized)
        if parsed.scheme in {"http", "https"} and parsed.netloc:
            return f"{parsed.scheme}://{parsed.netloc}"[:512]
    except (TypeError, ValueError):
        pass
    return ""


def _same_origin_or_cdn_prefix(url: Any, captcha_cdn: Any) -> bool:
    candidate = _sanitize_url(url)
    cdn = _sanitize_url(captcha_cdn)
    if not candidate or not cdn:
        return False
    if _url_origin(candidate) == _url_origin(cdn):
        return True
    prefix = cdn if cdn.endswith("/") else cdn.rsplit("/", 1)[0] + "/"
    return candidate.startswith(prefix)


def _observation_kind(
    url: Any, resource_type: Any = "", captcha_cdn: Any = ""
) -> str:
    try:
        path = urlsplit(str(url or "")).path.rstrip("/").lower()
    except (TypeError, ValueError):
        path = ""
    for suffix, kind in (
        ("/amcs/image", "amcs_image"),
        ("/amcs/verify", "amcs_verify"),
        ("/challenge", "challenge"),
        ("/submit", "submit"),
    ):
        if path.endswith(suffix):
            return kind
    if (
        str(resource_type or "").lower() == "image"
        and _same_origin_or_cdn_prefix(url, captcha_cdn)
    ):
        return "image_cdn"
    return ""


async def _read_headers(message: Any) -> dict[str, str]:
    all_headers = getattr(message, "all_headers", None)
    if callable(all_headers):
        try:
            result = all_headers()
            if hasattr(result, "__await__"):
                result = await result
            if isinstance(result, dict):
                return {str(name).lower(): str(value) for name, value in result.items()}
        except Exception:
            pass
    result = getattr(message, "headers", {})
    if isinstance(result, dict):
        return {str(name).lower(): str(value) for name, value in result.items()}
    return {}


def _request_body_keys(request: Any, headers: dict[str, str]) -> list[str]:
    if str(getattr(request, "method", "")).upper() != "POST":
        return []
    raw = getattr(request, "post_data", None)
    if not isinstance(raw, str) or len(raw) > 262_144:
        return []
    content_type = headers.get("content-type", "").lower()
    keys = None
    if "json" in content_type or raw.lstrip().startswith("{"):
        try:
            body = json.loads(raw)
        except (TypeError, ValueError):
            body = None
        if isinstance(body, dict):
            keys = body.keys()
    if keys is None and "application/x-www-form-urlencoded" in content_type:
        try:
            keys = (key for key, _value in parse_qsl(raw, keep_blank_values=True))
        except (TypeError, ValueError):
            return []
    if keys is None:
        return []
    names = {
        str(key)[:160]
        for key in keys
        if re.fullmatch(r"[A-Za-z0-9_.\[\]-]{1,160}", str(key))
    }
    return sorted(names)[:80]


def _request_body_encoding(request: Any, headers: dict[str, str]) -> tuple[str, int]:
    """Classify the actual post_data syntax without returning its contents."""
    if str(getattr(request, "method", "")).upper() != "POST":
        return "", 0
    raw = getattr(request, "post_data", None)
    if not isinstance(raw, str) or len(raw) > 262_144:
        return "unavailable", 0
    length = len(raw.encode("utf-8"))
    content_type = headers.get("content-type", "").lower()
    try:
        parsed_json = json.loads(raw)
    except (TypeError, ValueError):
        parsed_json = None
    if isinstance(parsed_json, (dict, list)):
        return "json", length
    if "application/x-www-form-urlencoded" in content_type:
        pairs = parse_qsl(raw, keep_blank_values=True)
        if pairs or raw == "":
            return "form-urlencoded", length
    if raw:
        return "other", length
    return "empty", length


class _NetworkObserver:
    """Collect a bounded, value-safe view of the official widget network flow."""

    def __init__(self, captcha_cdn: str):
        self.captcha_cdn = captcha_cdn
        self.observations: list[dict] = []
        self._records: dict[int, dict] = {}
        self._pending: set[asyncio.Task] = set()
        self._frame_urls: list[str] = []
        self._redirects: list[dict[str, str]] = []

    def install(self, page) -> None:
        if not hasattr(page, "on"):
            return
        page.on("request", lambda request: self._schedule(self._on_request(request)))
        page.on("response", lambda response: self._schedule(self._on_response(response)))
        page.on("framenavigated", self._on_frame_navigated)

    def _schedule(self, awaitable) -> None:
        task = asyncio.create_task(awaitable)
        self._pending.add(task)

        def completed(done: asyncio.Task) -> None:
            self._pending.discard(done)
            try:
                done.exception()
            except (asyncio.CancelledError, Exception):
                pass

        task.add_done_callback(completed)

    def _append(self, observation: dict) -> dict | None:
        if len(self.observations) >= _NETWORK_OBSERVATION_LIMIT:
            return None
        self.observations.append(observation)
        return observation

    @staticmethod
    def _append_unique(items: list, item: Any, limit: int = 40) -> None:
        if item and item not in items and len(items) < limit:
            items.append(item)

    def _remember_frame(self, frame: Any) -> tuple[str, str]:
        frame_url = _sanitize_url(getattr(frame, "url", ""))
        if getattr(frame, "parent_frame", None) is not None:
            self._append_unique(self._frame_urls, frame_url)
        return frame_url, _url_origin(frame_url)

    def _request_record(self, request: Any, kind: str) -> dict | None:
        key = id(request)
        if key in self._records:
            return self._records[key]
        frame = getattr(request, "frame", None)
        frame_url, frame_origin = self._remember_frame(frame)
        record = self._append({
            "event": "request",
            "kind": kind,
            "endpoint": _sanitize_url(getattr(request, "url", "")),
            "method": str(getattr(request, "method", ""))[:16].upper(),
            "resource_type": str(getattr(request, "resource_type", ""))[:40],
            "request_headers": {},
            "request_body_keys": [],
            "body_encoding": "",
            "body_length": 0,
            "frame_url": frame_url,
            "frame_origin": frame_origin,
        })
        if record is not None:
            redirected_from = getattr(request, "redirected_from", None)
            if redirected_from is not None:
                record["redirect_source"] = _sanitize_url(
                    getattr(redirected_from, "url", "")
                )
                record["redirect_target"] = record["endpoint"]
                self._append_unique(self._redirects, {
                    "source": record["redirect_source"],
                    "target": record["redirect_target"],
                })
            self._records[key] = record
        return record

    async def _on_request(self, request: Any) -> None:
        kind = _observation_kind(
            getattr(request, "url", ""),
            getattr(request, "resource_type", ""),
            self.captcha_cdn,
        )
        if not kind:
            return
        record = self._request_record(request, kind)
        if record is None:
            return
        headers = await _read_headers(request)
        record["request_headers"] = {
            name: (_sanitize_url(value) if name in {"origin", "referer"} else value[:512])
            for name, value in headers.items()
            if name in _REQUEST_HEADER_ALLOWLIST
        }
        record["request_body_keys"] = _request_body_keys(request, headers)
        record["body_encoding"], record["body_length"] = _request_body_encoding(request, headers)

    async def _on_response(self, response: Any) -> None:
        request = getattr(response, "request", None)
        if request is None:
            return
        kind = _observation_kind(
            getattr(request, "url", ""),
            getattr(request, "resource_type", ""),
            self.captcha_cdn,
        )
        if not kind:
            return
        record = self._request_record(request, kind)
        if record is None:
            return
        headers = await _read_headers(response)
        try:
            record["status"] = int(getattr(response, "status", 0) or 0)
        except (TypeError, ValueError):
            record["status"] = 0
        record["response_header_names"] = sorted(name[:160] for name in headers)[:80]

    def _on_frame_navigated(self, frame: Any) -> None:
        parent = getattr(frame, "parent_frame", None)
        if parent is None:
            return
        frame_url, frame_origin = self._remember_frame(frame)
        self._append({
            "event": "frame_navigated",
            "kind": "widget_document",
            "frame_url": frame_url,
            "frame_origin": frame_origin,
        })

    async def finish(self) -> list[dict]:
        while self._pending:
            await asyncio.gather(*list(self._pending), return_exceptions=True)
        return self.observations[:_NETWORK_OBSERVATION_LIMIT]

    def frame_origin_summary(self, page: Any, initial_page_url: str) -> dict:
        for frame in getattr(page, "frames", []) or []:
            self._remember_frame(frame)
        frame_urls = list(self._frame_urls)
        frame_origins: list[str] = []
        for frame_url in frame_urls:
            self._append_unique(frame_origins, _url_origin(frame_url))
        initial_url = _sanitize_url(initial_page_url)
        final_url = _sanitize_url(getattr(page, "url", ""))
        return {
            "initial_page_url": initial_url,
            "initial_page_origin": _url_origin(initial_url),
            "final_page_url": final_url,
            "final_page_origin": _url_origin(final_url),
            "frame_urls": frame_urls,
            "frame_origins": frame_origins,
            "redirects": list(self._redirects),
        }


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


def _origin_shell_url(page_url: str) -> str:
    origin = _url_origin(page_url)
    return origin + "/" if origin else page_url


async def _install_document_route(page, page_url: str) -> None:
    """Serve a same-origin blank shell. Never load the live signup document."""
    origin = _url_origin(page_url)
    targets = {page_url.rstrip("/")}
    if origin:
        targets.add(origin)
        targets.add(origin + "/")
    pattern = re.compile(
        r"^(?:" + "|".join(re.escape(item) for item in sorted(targets)) + r")/?$"
    )

    async def serve_shell(route) -> None:
        request = getattr(route, "request", None)
        method = str(getattr(request, "method", "GET") if request is not None else "GET").upper()
        if method != "GET":
            await route.continue_()
            return
        await route.fulfill(
            status=200,
            content_type="text/html; charset=utf-8",
            body=_AMS_SHELL,
        )

    await page.route(pattern, serve_shell)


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


def _sanitize_response_shape(raw: Any, depth: int = 0) -> dict:
    if not isinstance(raw, dict) or depth > 3:
        return {"type": "unknown"}
    allowed_types = {"null", "array", "object", "string", "number", "boolean", "unknown", "unavailable"}
    type_name = str(raw.get("type") or "unknown")
    result = {"type": type_name if type_name in allowed_types else "unknown"}
    if isinstance(raw.get("keys"), list):
        result["keys"] = [str(item)[:160] for item in raw["keys"][:60]]
    if isinstance(raw.get("itemTypes"), list):
        result["itemTypes"] = [str(item)[:40] for item in raw["itemTypes"][:12]]
    if isinstance(raw.get("length"), int):
        result["length"] = max(0, raw["length"])
    if raw.get("truncated"):
        result["truncated"] = True
    fields = raw.get("fields")
    if isinstance(fields, dict) and depth < 3:
        result["fields"] = {
            str(name)[:160]: _sanitize_response_shape(value, depth + 1)
            for name, value in list(fields.items())[:60]
        }
    return result


def _sanitize_password_completion(raw: Any) -> dict | None:
    """Return only a complete, bounded final-workflow continuation tuple."""
    if not isinstance(raw, dict):
        return None
    completion = {}
    for name in ("workflowStateHandle", "state", "workflowResultHandle"):
        value = raw.get(name)
        if not isinstance(value, str) or not value or len(value) > 16_384:
            return None
        completion[name] = value
    return completion


def _cookie_domain_matches(hostname: str, cookie_domain: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    domain = cookie_domain.strip().lower().lstrip(".").rstrip(".")
    return bool(host and domain and (host == domain or host.endswith("." + domain)))


def _cookie_path_matches(request_path: str, cookie_path: str) -> bool:
    path = request_path or "/"
    if path == cookie_path:
        return True
    return path.startswith(cookie_path) and (
        cookie_path.endswith("/") or path[len(cookie_path):].startswith("/")
    )


def _sanitize_password_cookies(raw: Any, page_url: str) -> list[dict]:
    """Allowlist cookies applicable to page_url; never return unrelated domains."""
    if not isinstance(raw, list):
        return []
    try:
        parsed = urlsplit(page_url)
    except (TypeError, ValueError):
        return []
    hostname = str(parsed.hostname or "").lower()
    request_path = parsed.path or "/"
    if parsed.scheme not in {"http", "https"} or not hostname:
        return []

    result = []
    for source in raw[:128]:
        if not isinstance(source, dict):
            continue
        name = source.get("name")
        value = source.get("value")
        domain = source.get("domain")
        path = source.get("path")
        expires = source.get("expires")
        http_only = source.get("httpOnly")
        secure = source.get("secure")
        same_site = source.get("sameSite")
        if not isinstance(name, str) or not re.fullmatch(
            r"[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,1024}", name
        ):
            continue
        if (
            not isinstance(value, str)
            or len(value) > 16_384
            or any(character in value for character in ("\x00", "\r", "\n"))
        ):
            continue
        if (
            not isinstance(domain, str)
            or len(domain) > 253
            or not _cookie_domain_matches(hostname, domain)
        ):
            continue
        if (
            not isinstance(path, str)
            or not path.startswith("/")
            or len(path) > 2_048
            or not _cookie_path_matches(request_path, path)
        ):
            continue
        if (
            not isinstance(expires, (int, float))
            or isinstance(expires, bool)
            or not math.isfinite(float(expires))
        ):
            continue
        if not isinstance(http_only, bool) or not isinstance(secure, bool):
            continue
        if same_site not in {"Strict", "Lax", "None"}:
            continue
        if secure and parsed.scheme != "https":
            continue
        result.append({
            "name": name,
            "value": value,
            "domain": domain,
            "path": path,
            "expires": expires,
            "httpOnly": http_only,
            "secure": secure,
            "sameSite": same_site,
        })
    return result


def _sanitize_password_submit_result(raw: Any, page_url: str = "") -> dict:
    """Allowlist diagnostic fields returned by the in-page execute request."""
    source = raw if isinstance(raw, dict) else {}
    result = {
        "attempted": bool(source.get("attempted")),
        "status": int(source.get("status") or 0),
        "ok": bool(source.get("ok")),
        "redirect": bool(source.get("redirect")),
        "requestId": str(source.get("requestId") or "")[:200],
        "errorCode": str(source.get("errorCode") or "")[:160],
        "responseShape": _sanitize_response_shape(source.get("responseShape")),
    }
    if result["ok"] and result["redirect"]:
        completion = _sanitize_password_completion(source.get("completion"))
        if completion is not None:
            result["completion"] = completion
            if isinstance(source.get("cookies"), list):
                result["cookies"] = _sanitize_password_cookies(
                    source["cookies"], page_url
                )
    if source.get("error"):
        result["error"] = str(source.get("error"))[:160]
    return result


async def _submit_password_diagnostic(
    page,
    page_url: str,
    api_url: str,
    payload: dict,
    headers: dict[str, str] | None,
    referer: str | None,
    timeout_s: int,
) -> dict:
    """Execute a caller-built final payload and return metadata, never values."""
    raw = await page.evaluate(
        """async ({endpoint, payload, headers, referer, timeoutMs}) => {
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

          const shapeOf = (value, depth = 0) => {
            if (value === null) return {type: 'null'};
            if (Array.isArray(value)) {
              const itemTypes = [...new Set(value.slice(0, 20).map(item =>
                item === null ? 'null' : Array.isArray(item) ? 'array' : typeof item
              ))].sort();
              return {type: 'array', length: value.length, itemTypes};
            }
            if (typeof value !== 'object') return {type: typeof value};
            const keys = Object.keys(value).sort().slice(0, 60);
            const result = {type: 'object', keys};
            if (depth < 2) {
              result.fields = {};
              for (const key of keys) result.fields[key] = shapeOf(value[key], depth + 1);
            }
            if (Object.keys(value).length > keys.length) result.truncated = true;
            return result;
          };
          const findNamed = (value, names, depth = 0) => {
            if (!value || typeof value !== 'object' || depth > 4) return undefined;
            if (!Array.isArray(value)) {
              for (const [key, item] of Object.entries(value)) {
                if (names.has(key.toLowerCase())) return item;
              }
            }
            for (const item of (Array.isArray(value) ? value : Object.values(value))) {
              const found = findNamed(item, names, depth + 1);
              if (found !== undefined) return found;
            }
            return undefined;
          };
          const scalar = value => ['string', 'number'].includes(typeof value)
            ? String(value) : '';
          const completionFromURL = value => {
            if (typeof value !== 'string' || !value) return null;
            try {
              const parsed = new URL(value, endpoint);
              const completion = {
                workflowStateHandle: parsed.searchParams.get('workflowStateHandle') || '',
                state: parsed.searchParams.get('state') || '',
                workflowResultHandle: parsed.searchParams.get('workflowResultHandle') || ''
              };
              return Object.values(completion).every(item => item) ? completion : null;
            } catch (_) {
              return null;
            }
          };
          const completionFromObject = value => {
            if (!value || typeof value !== 'object') return null;
            if (!Array.isArray(value)) {
              const fields = Object.fromEntries(
                Object.entries(value).map(([key, item]) => [key.toLowerCase(), item])
              );
              const completion = {
                workflowStateHandle: scalar(fields.workflowstatehandle),
                state: scalar(fields.state),
                workflowResultHandle: scalar(fields.workflowresulthandle)
              };
              if (Object.values(completion).every(item => item)) return completion;
            }
            for (const item of (Array.isArray(value) ? value : Object.values(value))) {
              const completion = completionFromObject(item);
              if (completion) return completion;
            }
            return null;
          };
          const headerRequestId = Object.entries(requestHeaders).find(
            ([name]) => ['x-amzn-requestid', 'x-amzn-request-id', 'x-request-id']
              .includes(name.toLowerCase())
          )?.[1] || '';
          const controller = new AbortController();
          const timer = setTimeout(() => controller.abort(), timeoutMs);
          try {
            const options = {
              method: 'POST', credentials: 'include', redirect: 'follow',
              headers: requestHeaders, body: JSON.stringify(payload || {}),
              signal: controller.signal
            };
            if (referer) options.referrer = referer;
            const response = await fetch(endpoint, options);
            const text = await response.text();
            let data = null;
            try { data = text ? JSON.parse(text) : null; } catch (_) {}
            const redirectValue = findNamed(data, new Set(['redirect', 'redirecturl']));
            const responseRequestId = findNamed(data, new Set(['requestid', 'request_id']));
            const errorCode = findNamed(data, new Set(['errorcode', 'error_code']));
            const redirected = Boolean(response.redirected || redirectValue);
            const completion = response.ok && redirected ? (
              completionFromURL(response.url) ||
              completionFromURL(redirectValue) ||
              completionFromURL(redirectValue?.url) ||
              completionFromObject(redirectValue) ||
              completionFromObject(data)
            ) : null;
            const result = {
              attempted: true,
              status: response.status,
              ok: response.ok,
              redirect: redirected,
              requestId: scalar(responseRequestId) || String(headerRequestId),
              errorCode: scalar(errorCode),
              responseShape: shapeOf(data)
            };
            if (completion) result.completion = completion;
            return result;
          } catch (error) {
            return {
              attempted: true, status: 0, ok: false, redirect: false,
              requestId: String(headerRequestId), errorCode: '',
              responseShape: {type: 'unavailable'},
              error: String(error?.name || 'BrowserFetchError')
            };
          } finally {
            clearTimeout(timer);
          }
        }""",
        {
            "endpoint": api_url,
            "payload": payload,
            "headers": headers or {},
            "referer": referer or "",
            "timeoutMs": max(5_000, min(int(timeout_s or 45) * 1_000, 120_000)),
        },
    )
    result = _sanitize_password_submit_result(raw, page_url)
    if "completion" not in result:
        return result
    scoped_cookies = await page.context.cookies(page_url)
    source = dict(raw) if isinstance(raw, dict) else {}
    source["cookies"] = scoped_cookies
    return _sanitize_password_submit_result(source, page_url)


async def submit_password_diagnostic(
    *, page_url: str, api_url: str, payload: dict,
    cookies: list | None = None, proxy: str | None = None,
    user_agent: str | None = None, headers: dict[str, str] | None = None,
    referer: str | None = None, timeout_s: int = 45,
    browser_mode: str | None = None,
) -> dict:
    """Submit executeStep from a same-origin shell using caller session state.

    The live signup document is not opened. Reloading that URL starts a new
    workflow and makes Go's payload look like SIGNIN_BAD_REQUEST_ERROR.
    """
    kwargs = browser_kwargs(
        "XAI", proxy=proxy, mode=browser_mode or "hidden", locale="en-us"
    )
    if user_agent:
        args = list(kwargs.get("args") or [])
        args.append(f"--user-agent={user_agent}")
        kwargs["args"] = args

    started = time.monotonic()
    shell_url = _origin_shell_url(page_url)
    async with _AMS_BROWSER_SLOT:
        browser = await _await_stage("browser_launch", _launch_browser(kwargs))
        async with browser:
            page = await _await_stage("page_create", browser.new_page())
            try:
                restored = _restore_cookies(cookies, page_url)
                if restored:
                    await _await_stage("cookie_restore", page.context.add_cookies(restored))
                await _await_stage("document_route", _install_document_route(page, page_url))
                await _await_stage(
                    "page_navigation",
                    page.goto(
                        shell_url,
                        wait_until="domcontentloaded",
                        timeout=min(max(int(timeout_s or 45), 15), 120) * 1_000,
                    ),
                )
                result = await _await_stage(
                    "password_submit",
                    _submit_password_diagnostic(
                        page, page_url, api_url, payload, headers,
                        referer or page_url, timeout_s
                    ),
                )
                result["elapsed"] = round(time.monotonic() - started, 3)
                return result
            finally:
                await page.close()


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
        "iframe_srcs": [_sanitize_url(item) for item in (state.get("iframeSrcs") or [])[:6]],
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
        network_observer = _NetworkObserver(captcha_cdn)
        network_observer.install(page)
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

        async def finalize(result: dict) -> dict:
            result["network_observations"] = await network_observer.finish()
            result["frame_origin_summary"] = network_observer.frame_origin_summary(
                page, page_url
            )
            return result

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
                    f"{request.method} {_sanitize_url(request.url)}: {str(request.failure)[:120]}"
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
                            return await finalize({
                                **result,
                                "solved": False,
                                "error": "password submission parameters are incomplete",
                            })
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
                    return await finalize(result)
                if error:
                    return await finalize({
                        "solved": False,
                        "error": error,
                        "method": "official-ams-client",
                        "ams_state": _public_state(state),
                        "elapsed": round(time.monotonic() - started, 1),
                    })
                if (bridge_state.get("displayed") or state.get("displayed")) and not challenge_announced:
                    challenge_announced = True
                    try:
                        await page.bring_to_front()
                    except Exception:
                        pass
                await asyncio.sleep(0.5)
            return await finalize({
                "solved": False,
                "error": (
                    "AMS challenge displayed; accessCode was not returned"
                    if bridge_state.get("displayed") or state.get("displayed")
                    else "AMS client did not return accessCode"
                ),
                "method": "official-ams-client",
                "ams_state": _public_state(state),
                "elapsed": round(time.monotonic() - started, 1),
            })
        finally:
            await page.close()


__all__ = ["solve_ams", "submit_password_diagnostic"]
