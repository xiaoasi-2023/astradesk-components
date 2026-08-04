"""Shared browser helpers for the captcha solvers.

Single source for selector resolution, pre-action execution, per-solver browser
kwargs, and the post_fetch loop. All caller values reach the browser as evaluate()
args, never interpolated into JS source (injection-safe).
"""
import asyncio
import json
import logging
import os
import re
from urllib.parse import urlsplit, urlunsplit

log = logging.getLogger(__name__)

# Parameterized fetch: caller values (url, method, body) arrive as evaluate() args,
# NEVER interpolated into JS source — safe against quotes/injection.
_FETCH_JS = (
    "async ({u, m, b}) => { try {"
    " const r = await fetch(u, {method: m,"
    " headers: {'Content-Type': 'application/json'},"
    " body: b, credentials: 'include'});"
    " return {status: r.status, body: await r.text()};"
    " } catch(e) { return {status: 0, body: String(e)}; } }"
)


def _rewrite_loopback_proxy(proxy: str) -> str:
    """Map a host-loopback proxy to Docker Desktop's host gateway when requested."""
    replacement = str(os.getenv("SOLVER_LOOPBACK_PROXY_HOST") or "").strip()
    if not proxy or not replacement:
        return proxy

    try:
        parts = urlsplit(proxy)
    except ValueError:
        return proxy
    if parts.hostname not in {"127.0.0.1", "localhost", "::1"}:
        return proxy

    userinfo = parts.netloc.rsplit("@", 1)[0] + "@" if "@" in parts.netloc else ""
    host = f"[{replacement}]" if ":" in replacement and not replacement.startswith("[") else replacement
    port = f":{parts.port}" if parts.port is not None else ""
    return urlunsplit((parts.scheme, f"{userinfo}{host}{port}", parts.path, parts.query, parts.fragment))


def _playwright_proxy_url(proxy: str) -> str:
    candidate = _rewrite_loopback_proxy(proxy)
    if candidate.lower().startswith("socks5h://"):
        return "socks5://" + candidate[len("socks5h://") :]
    return candidate


async def resolve_selector(page, selector: str, timeout: int = 10000):
    """Resolve a selector string to a Playwright locator.

    Supports:
      - CSS (default): input[type=email]
      - XPath:         //button[@type='submit']
      - Text:          text=Continue with Email
      - Regex:         regex=Continue.*Email
      - Role:          role=button[name='Submit']
    """
    if selector.startswith("//") or selector.startswith("(//"):
        return page.locator(f"xpath={selector}")
    if selector.startswith("text="):
        return page.get_by_text(selector[5:], exact=False)
    if selector.startswith("regex="):
        return page.locator(f"text=/{selector[6:]}/")
    if selector.startswith("role="):
        m = re.match(r"role=(\w+)(?:\[name=['\"](.+?)['\"]\])?", selector)
        if m:
            role, name = m.group(1), m.group(2)
            kwargs = {"name": name} if name else {}
            return page.get_by_role(role, **kwargs)
    return page.locator(selector)


async def run_pre_actions(page, actions: list):
    """Execute a list of pre-actions before solving.

    Each action: {"type": "click|fill|select|press|wait", "selector": "...",
                  "value": "...", "timeout": N}
    """
    for i, action in enumerate(actions):
        atype = action.get("type", "")
        selector = action.get("selector", "")
        value = action.get("value", "")
        timeout = action.get("timeout", 10000)
        log.info("Pre-action %d: %s %s", i + 1, atype, (selector or "")[:60])
        if atype == "click":
            loc = await resolve_selector(page, selector, timeout)
            await loc.click(timeout=timeout)
        elif atype == "fill":
            loc = await resolve_selector(page, selector, timeout)
            await loc.fill(value, timeout=timeout)
        elif atype == "select":
            loc = await resolve_selector(page, selector, timeout)
            await loc.select_option(value, timeout=timeout)
        elif atype == "press":
            await page.keyboard.press(value)
        elif atype == "wait":
            await asyncio.sleep(float(value or 1))
        else:
            log.warning("Unknown pre-action type: %s", atype)
        await asyncio.sleep(0.5)


def _normalize_browser_mode(mode=None):
    """Map UI/API aliases to visible | hidden | headless."""
    value = str(mode or "").strip().lower()
    if value in {"", "hidden", "hide", "offscreen", "off-screen", "background"}:
        return "hidden"
    if value in {"visible", "show", "headed", "window"}:
        return "visible"
    if value in {"headless", "headless=new", "new-headless"}:
        return "headless"
    return "hidden"


def browser_kwargs(
    prefix: str,
    proxy: str = None,
    mode: str = None,
    *,
    fingerprint_seed: int | None = None,
    locale: str | None = None,
    timezone: str | None = None,
) -> dict:
    """Browser-trust levers, env-configurable per solver.

    prefix is TURNSTILE | RECAPTCHA | HCAPTCHA | XAI. Turnstile defaults
    headless=1; interactive flows (recaptcha/hcaptcha/xAI) default headless=0.

    Optional mode (visible|hidden|headless) overrides env for this launch only.
    Used by Grok registration UI → /xai/session/start browser_mode.
    """
    default_headless = "1" if prefix == "TURNSTILE" else "0"
    headless = os.getenv(f"{prefix}_HEADLESS", default_headless) != "0"
    hide_window = os.getenv(f"{prefix}_HIDE_WINDOW") == "1"

    # Per-request mode wins over env (AstraDesk registration browser dropdown).
    if mode is not None and str(mode).strip() != "":
        normalized = _normalize_browser_mode(mode)
        if normalized == "headless":
            headless = True
            hide_window = False
        elif normalized == "hidden":
            # Headed Chrome parked off-screen — better Turnstile than true headless.
            headless = False
            hide_window = True
        else:  # visible
            headless = False
            hide_window = False

    kw = {"humanize": True, "headless": headless}
    args = []
    # Cloak Chromium 会伪装 WebGL GPU，但部分实体机仍通过 WebGPU 暴露真实
    # Intel/AMD 适配器，形成 WebGL=NVIDIA、WebGPU=真实显卡的矛盾画像。
    # Cloudflare Turnstile 会因此在实体机返回验证失败；虚拟机使用 WARP 时不触发。
    # xAI 注册默认关闭 WebGPU/Vulkan，保留环境变量作为排障逃生口。
    if prefix == "XAI" and os.getenv("XAI_DISABLE_WEBGPU", "1") != "0":
        args.extend([
            "--disable-webgpu",
            "--disable-features=WebGPU,WebGPUService,Vulkan",
        ])
    if fingerprint_seed is not None:
        seed = int(fingerprint_seed)
        if seed < 10000 or seed > 99999:
            raise ValueError("fingerprint_seed must be between 10000 and 99999")
        # 用户参数在 Cloak 默认参数之后合并，同名 flag 以最后一个为准。
        # 这会固定 CPU、内存、GPU 等源码级画像，而不是只覆盖 navigator。
        args.append(f"--fingerprint={seed}")
    if not headless and hide_window:
        args.extend(["--window-position=-32000,-32000", "--window-size=1280,900"])
        kw["_suppress_maximize"] = True
    if args:
        kw["args"] = args
    configured_proxy = str(proxy or os.getenv(f"{prefix}_PROXY") or "").strip()
    if configured_proxy:
        kw["proxy"] = _playwright_proxy_url(configured_proxy)
    if configured_proxy and os.getenv(f"{prefix}_GEOIP") == "1":
        kw["geoip"] = True
    if str(locale or "").strip():
        kw["locale"] = str(locale).strip()
    if str(timezone or "").strip():
        kw["timezone"] = str(timezone).strip()
    return kw


def route_glob(url: str) -> str:
    """Glob for page.route() that matches the target with or without a trailing slash,
    plus any sub-path.

    goto("https://ex.com") actually requests "https://ex.com/", so a bare-URL route
    pattern silently misses and the solve hangs until timeout. Appending `/**` matches
    the bare, trailing-slash, and deeper-path forms. Only origin-only URLs are rewritten;
    a URL that already carries a path matches exactly as-is.
    """
    from urllib.parse import urlsplit
    parts = urlsplit(url)
    if parts.path in ("", "/"):          # origin-only → needs the glob
        return f"{parts.scheme}://{parts.netloc}/**"
    return url                            # has a path → exact match already works


async def fetch_from_page(page, url: str, method: str, body: str) -> dict:
    """One parameterized fetch from the page's session. Returns {status, body}."""
    return await page.evaluate(_FETCH_JS, {"u": url, "m": method.upper(), "b": body})


async def run_post_fetch(page, post_fetch: list, token: str) -> list:
    """Run post_fetch API calls from the SAME browser session (keeps cookies/origin).

    Each entry: {"url": ..., "method": "POST", "body": {...}}. `__TOKEN__` in the
    JSON body is replaced with the solved token. All values are passed as evaluate()
    args (never interpolated into JS source).
    """
    results = []
    for pf in post_fetch:
        pf_url = pf["url"]
        pf_method = pf.get("method", "POST")
        body_str = json.dumps(pf.get("body", {})).replace("__TOKEN__", token)
        try:
            fr = await fetch_from_page(page, pf_url, pf_method, body_str)
            log.info("post_fetch %s: %d", pf_url, fr["status"])
            results.append({"url": pf_url, **fr})
        except Exception as e:
            log.warning("post_fetch %s failed: %s", pf_url, e)
            results.append({"url": pf_url, "status": 0, "body": str(e)})
    return results
