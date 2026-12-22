"""
Playwright Browser-Based Discovery Crawler
Performs authorized, non-destructive browser execution using Playwright.
Renders Single Page Applications (SPAs), monitors network traffic,
extracts dynamic DOM forms, cookies, client-side routes, and auth boundaries.
"""
from typing import List, Set, Dict, Any, Optional
from urllib.parse import urljoin, urlparse, parse_qs
import logging
from datetime import datetime

from assessment_engine.core.scope_guard import ScopeGuard
from assessment_engine.discovery.models import (
    DiscoveryResult,
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredInputField,
    DiscoveredCookie,
    DiscoveredResource,
    AuthBoundary,
    utcnow,
)

logger = logging.getLogger("sentinelscope.discovery.browser")

# Optional playwright import with graceful detection
try:
    from playwright.async_api import async_playwright, Browser, BrowserContext, Page, Request, Response
    PLAYWRIGHT_INSTALLED = True
except ImportError:
    PLAYWRIGHT_INSTALLED = False


class PlaywrightBrowserCrawler:
    """
    Executes authorized browser-based discovery via Playwright.
    Features:
    - DOM rendering for JavaScript-heavy and SPA web applications.
    - Passive network request/response interception (XHR, Fetch, Scripts).
    - Session cookie extraction with security flags.
    - Form and input parameter parsing directly from the live DOM.
    - Identification of client-side routes and authentication walls.
    """

    CSRF_PATTERNS = ("csrf", "token", "xsrf", "_csrf", "authenticity_token", "antiforgery")
    AUTH_PATTERNS = ("login", "signin", "sign-in", "log-in", "signup", "register", "auth", "session", "password")

    def __init__(
        self,
        scope_guard: ScopeGuard,
        max_pages: int = 15,
        timeout_ms: int = 10000,
        headless: bool = True,
        user_agent: str = "SentinelScope-Browser-Discovery/1.0 (+authorized-security-assessment)"
    ):
        self.scope_guard = scope_guard
        self.max_pages = max_pages
        self.timeout_ms = timeout_ms
        self.headless = headless
        self.user_agent = user_agent

    @classmethod
    def is_available(cls) -> bool:
        """Checks if playwright package is importable."""
        return PLAYWRIGHT_INSTALLED

    async def crawl(
        self,
        target_url: str,
        result: Optional[DiscoveryResult] = None
    ) -> DiscoveryResult:
        """
        Executes browser crawl starting at target_url.
        Returns populated DiscoveryResult without modifying target application state.
        """
        self.scope_guard.validate_url(target_url)

        if result is None:
            result = DiscoveryResult(base_url=target_url)

        if not PLAYWRIGHT_INSTALLED:
            logger.warning("Playwright is not installed. Skipping browser discovery.")
            return result

        try:
            async with async_playwright() as p:
                try:
                    browser = await p.chromium.launch(
                        headless=self.headless,
                        args=["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"]
                    )
                except Exception as launch_err:
                    logger.warning(f"Could not launch Playwright browser binary: {launch_err}. Skipping browser crawl.")
                    return result

                try:
                    context = await browser.new_context(
                        user_agent=self.user_agent,
                        ignore_https_errors=True,
                    )

                    visited: Set[str] = set()
                    queue: List[str] = [target_url]

                    while queue and len(visited) < self.max_pages:
                        current_url = queue.pop(0).split("#")[0]
                        if current_url in visited:
                            continue

                        if not self.scope_guard.safe_check(current_url):
                            continue

                        visited.add(current_url)
                        result.add_page(current_url)
                        result.add_route(urlparse(current_url).path or "/")

                        # Open page and monitor network
                        page = await context.new_page()
                        self._setup_network_monitoring(page, result)

                        try:
                            resp = await page.goto(
                                current_url,
                                wait_until="domcontentloaded",
                                timeout=self.timeout_ms
                            )

                            # Wait briefly for client-side scripts to settle
                            try:
                                await page.wait_for_load_state("networkidle", timeout=3000)
                            except Exception:
                                pass

                            # Extract cookies from browser context
                            await self._extract_cookies(context, result)

                            # Extract DOM elements (links, forms, scripts)
                            discovered_links = await self._extract_dom_elements(page, current_url, result)

                            for link in discovered_links:
                                clean_link = link.split("#")[0]
                                if clean_link not in visited and clean_link not in queue:
                                    if self.scope_guard.safe_check(clean_link):
                                        queue.append(clean_link)

                            # Detect client-side single page routing
                            await self._detect_spa_routing(page, result)

                        except Exception as page_err:
                            logger.debug(f"Browser navigation error for {current_url}: {page_err}")
                        finally:
                            await page.close()

                finally:
                    await browser.close()

        except Exception as e:
            logger.warning(f"Playwright browser crawling encountered error: {e}")

        return result

    def _setup_network_monitoring(self, page: "Page", result: DiscoveryResult):
        """Passively intercepts requests and responses to discover APIs, resources, and auth boundaries."""
        async def on_request(req: "Request"):
            try:
                url = req.url
                if not self.scope_guard.safe_check(url):
                    return

                method = req.method.upper()
                res_type = req.resource_type
                headers = dict(req.headers)

                # Extract query parameters
                params = self._extract_url_params(url)

                # Check for auth requirements
                auth_req = "authorization" in headers or "cookie" in headers

                # Categorize client resources
                if res_type in ("script", "stylesheet", "image", "font", "media"):
                    result.add_resource(
                        DiscoveredResource(
                            url=url,
                            resource_type=res_type,
                            initiator=page.url,
                        )
                    )

                # If XHR or Fetch, register as API endpoint
                if res_type in ("xhr", "fetch"):
                    result.add_route(urlparse(url).path)
                    api_ep = DiscoveredEndpoint(
                        url=url,
                        method=method,
                        source="playwright",
                        parameters=params,
                        authentication_required=auth_req,
                        content_type="application/json",
                        status_code=200,
                        discovered_at=utcnow(),
                    )
                    result.add_endpoint(api_ep)
                    if api_ep not in result.api_endpoints:
                        result.api_endpoints.append(api_ep)

            except Exception as req_e:
                logger.debug(f"Error handling browser request: {req_e}")

        async def on_response(resp: "Response"):
            try:
                url = resp.url
                if not self.scope_guard.safe_check(url):
                    return

                status = resp.status
                headers = dict(resp.headers)
                content_type = headers.get("content-type", "").lower()

                auth_req = status in (401, 403)
                if auth_req:
                    result.add_auth_boundary(
                        AuthBoundary(
                            url=url,
                            boundary_type=f"status_{status}",
                            status_code=status,
                            detail=f"Browser network response returned HTTP {status}"
                        )
                    )

                # Record endpoint
                ep = DiscoveredEndpoint(
                    url=url,
                    method=resp.request.method.upper(),
                    source="playwright",
                    parameters=self._extract_url_params(url),
                    authentication_required=auth_req,
                    content_type=content_type.split(";")[0].strip() or "text/html",
                    status_code=status,
                    headers=headers,
                    discovered_at=utcnow(),
                )
                result.add_endpoint(ep)

            except Exception as resp_e:
                logger.debug(f"Error handling browser response: {resp_e}")

        page.on("request", on_request)
        page.on("response", on_response)

    async def _extract_cookies(self, context: "BrowserContext", result: DiscoveryResult):
        """Extracts cookies populated in browser context."""
        try:
            cookies = await context.cookies()
            for c in cookies:
                name = c.get("name", "")
                raw_val = c.get("value", "")
                val_preview = (raw_val[:6] + "..." + raw_val[-4:]) if len(raw_val) > 10 else "***"
                cookie_model = DiscoveredCookie(
                    name=name,
                    value_preview=val_preview,
                    domain=c.get("domain"),
                    path=c.get("path"),
                    secure=c.get("secure", False),
                    httponly=c.get("httpOnly", False),
                    samesite=c.get("sameSite"),
                    expires=str(c.get("expires")) if c.get("expires") else None,
                    is_session=any(s in name.lower() for s in ("session", "token", "jwt", "sid", "auth", "connect.sid")),
                )
                result.add_cookie(cookie_model)
        except Exception as e:
            logger.debug(f"Failed to extract cookies from browser context: {e}")

    async def _extract_dom_elements(
        self,
        page: "Page",
        page_url: str,
        result: DiscoveryResult
    ) -> List[str]:
        """Scrapes links, forms, and client resources from the rendered DOM."""
        discovered_links: List[str] = []

        try:
            # 1. Links
            links = await page.eval_on_selector_all(
                "a[href]",
                "elements => elements.map(el => el.getAttribute('href'))"
            )
            for href in links:
                if not href or href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                    continue
                full = urljoin(page_url, href)
                discovered_links.append(full)
                result.add_route(urlparse(full).path or "/")

            # 2. Forms & Inputs
            forms_data = await page.evaluate(
                """() => {
                    const forms = [];
                    document.querySelectorAll('form').forEach(form => {
                        const inputs = [];
                        form.querySelectorAll('input, textarea, select, button').forEach(inp => {
                            const name = inp.getAttribute('name') || inp.getAttribute('id');
                            if (name) {
                                inputs.push({
                                    name: name,
                                    type: inp.getAttribute('type') || inp.tagName.toLowerCase(),
                                    value: inp.value || null,
                                    required: inp.hasAttribute('required'),
                                    placeholder: inp.getAttribute('placeholder') || null
                                });
                            }
                        });
                        forms.push({
                            action: form.getAttribute('action') || '',
                            method: (form.getAttribute('method') || 'GET').toUpperCase(),
                            inputs: inputs
                        });
                    });
                    return forms;
                }"""
            )

            for fdata in forms_data:
                action = fdata.get("action", "")
                action_url = urljoin(page_url, action) if action else page_url
                method = fdata.get("method", "GET").upper()

                inputs: List[DiscoveredInputField] = []
                has_csrf = False
                csrf_name = None
                is_auth = False

                for inp in fdata.get("inputs", []):
                    name = inp.get("name", "")
                    field_type = inp.get("type", "text").lower()
                    if field_type == "password":
                        is_auth = True
                    if any(p in name.lower() for p in self.CSRF_PATTERNS):
                        has_csrf = True
                        csrf_name = name

                    inputs.append(
                        DiscoveredInputField(
                            name=name,
                            field_type=field_type,
                            value=inp.get("value"),
                            required=inp.get("required", False),
                            placeholder=inp.get("placeholder"),
                        )
                    )

                if any(p in action_url.lower() for p in self.AUTH_PATTERNS):
                    is_auth = True

                discovered_form = DiscoveredForm(
                    action=action_url,
                    method=method,
                    inputs=inputs,
                    has_csrf_token=has_csrf,
                    csrf_param_name=csrf_name,
                    is_auth_related=is_auth,
                    source_page=page_url,
                )
                result.add_form(discovered_form)

                # Record endpoint for form action
                form_endpoint = DiscoveredEndpoint(
                    url=action_url,
                    method=method,
                    source="playwright",
                    parameters={
                        "body_fields": [
                            {"name": i.name, "type": i.field_type, "required": i.required}
                            for i in inputs
                        ]
                    },
                    authentication_required=is_auth,
                    content_type="application/x-www-form-urlencoded" if method == "POST" else "text/html",
                    status_code=200,
                    discovered_at=utcnow(),
                )
                result.add_endpoint(form_endpoint)

                if is_auth:
                    result.add_auth_boundary(
                        AuthBoundary(
                            url=action_url,
                            boundary_type="auth_form",
                            form_action=action_url,
                            detail=f"Browser DOM detected authentication form at {page_url} targeting {action_url}"
                        )
                    )

            # 3. Scripts and Stylesheets
            scripts = await page.eval_on_selector_all(
                "script[src]",
                "elements => elements.map(el => el.getAttribute('src'))"
            )
            for s in scripts:
                if s:
                    result.add_resource(
                        DiscoveredResource(
                            url=urljoin(page_url, s),
                            resource_type="script",
                            initiator=page_url
                        )
                    )

            stylesheets = await page.eval_on_selector_all(
                "link[rel='stylesheet']",
                "elements => elements.map(el => el.getAttribute('href'))"
            )
            for ss in stylesheets:
                if ss:
                    result.add_resource(
                        DiscoveredResource(
                            url=urljoin(page_url, ss),
                            resource_type="stylesheet",
                            initiator=page_url
                        )
                    )

        except Exception as e:
            logger.debug(f"Error extracting DOM elements via Playwright: {e}")

        return discovered_links

    async def _detect_spa_routing(self, page: "Page", result: DiscoveryResult):
        """Extracts client-side SPA routing state and framework indicators."""
        try:
            spa_data = await page.evaluate(
                """() => {
                    const info = {
                        technologies: {},
                        routes: []
                    };
                    if (window.__NEXT_DATA__) {
                        info.technologies['Frontend'] = 'Next.js';
                        if (window.__NEXT_DATA__.page) {
                            info.routes.push(window.__NEXT_DATA__.page);
                        }
                    }
                    if (window.React || document.querySelector('[data-reactroot], [data-react-helmet]')) {
                        info.technologies['Frontend'] = 'React';
                    }
                    if (window.Vue || document.querySelector('[data-v-]')) {
                        info.technologies['Frontend'] = 'Vue.js';
                    }
                    return info;
                }"""
            )
            if spa_data:
                for k, v in spa_data.get("technologies", {}).items():
                    result.technologies[k] = v
                for r in spa_data.get("routes", []):
                    result.add_route(r)
        except Exception:
            pass

    def _extract_url_params(self, url: str) -> Dict[str, Any]:
        """Extracts query parameters from URL."""
        parsed = urlparse(url)
        params_dict = {}
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            params_dict["query"] = [
                {"name": k, "type": "query", "sample_values": v}
                for k, v in qs.items()
            ]
        return params_dict
