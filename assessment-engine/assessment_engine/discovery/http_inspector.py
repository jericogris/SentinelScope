"""
Passive HTTP Inspector
Safely maps attack surfaces via non-destructive HTTP requests within authorized scope.
Extracts pages, routes, forms, API endpoints, parameters, cookies, security headers,
client-side resources, and authentication boundaries.
"""
from typing import List, Set, Dict, Any, Optional
from urllib.parse import urljoin, urlparse, parse_qs
import re
import json
import logging
import httpx
from bs4 import BeautifulSoup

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

logger = logging.getLogger("sentinelscope.discovery.http")


class PassiveHttpInspector:
    COMMON_PROBE_PATHS = [
        "/api",
        "/api/v1",
        "/api/v2",
        "/docs",
        "/openapi.json",
        "/swagger.json",
        "/health",
        "/status",
        "/.well-known/security.txt",
        "/login",
        "/auth",
        "/dashboard",
        "/admin",
    ]

    CSRF_PATTERNS = ("csrf", "token", "xsrf", "_csrf", "authenticity_token", "antiforgery")
    AUTH_PATTERNS = ("login", "signin", "sign-in", "log-in", "signup", "register", "auth", "session", "password")

    def __init__(
        self,
        scope_guard: ScopeGuard,
        max_depth: int = 2,
        max_urls: int = 35,
        timeout: float = 8.0,
        user_agent: str = "SentinelScope-Discovery/1.0 (+authorized-security-assessment)"
    ):
        self.scope_guard = scope_guard
        self.max_depth = max_depth
        self.max_urls = max_urls
        self.timeout = timeout
        self.user_agent = user_agent

    async def inspect(
        self,
        target_url: str,
        client: Optional[httpx.AsyncClient] = None,
        result: Optional[DiscoveryResult] = None
    ) -> DiscoveryResult:
        """
        Executes passive HTTP inspection on the target URL.
        Guaranteed non-destructive: only performs read-only GET/HEAD/OPTIONS operations.
        """
        self.scope_guard.validate_url(target_url)

        if result is None:
            result = DiscoveryResult(base_url=target_url)

        headers = {
            "User-Agent": self.user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,application/json;q=0.8,*/*;q=0.7",
        }

        should_close_client = False
        if client is None:
            client = httpx.AsyncClient(
                headers=headers,
                timeout=self.timeout,
                follow_redirects=False,
                verify=False
            )
            should_close_client = True

        try:
            visited: Set[str] = set()
            queue: List[tuple[str, int]] = [(target_url, 0)]

            while queue and len(visited) < self.max_urls:
                current_url, depth = queue.pop(0)
                clean_url = current_url.split("#")[0]
                if clean_url in visited or depth > self.max_depth:
                    continue

                if not self.scope_guard.safe_check(clean_url):
                    continue

                visited.add(clean_url)
                result.add_page(clean_url)

                parsed_current = urlparse(clean_url)
                result.add_route(parsed_current.path or "/")

                try:
                    resp = await client.get(clean_url, follow_redirects=False)
                except Exception as e:
                    logger.debug(f"HTTP inspection connection error on {clean_url}: {e}")
                    continue

                # Process response
                self._process_response(clean_url, resp, result, queue, depth)

            # Probe common safe API and boundary paths
            await self._probe_common_endpoints(target_url, client, visited, result)

        finally:
            if should_close_client:
                await client.aclose()

        return result

    def _process_response(
        self,
        url: str,
        resp: httpx.Response,
        result: DiscoveryResult,
        queue: List[tuple[str, int]],
        depth: int
    ):
        """Extracts security headers, cookies, endpoints, auth boundaries, forms, and client resources."""
        status_code = resp.status_code
        content_type = resp.headers.get("content-type", "").lower()

        # 1. Parse security headers & tech disclosure
        self._inspect_headers(resp.headers, result)

        # 2. Parse cookies
        self._inspect_cookies(resp, result)

        # 3. Extract query parameters
        params = self._extract_url_parameters(url)

        # 4. Check Authentication Boundaries
        auth_required = False
        if status_code in (401, 403):
            auth_required = True
            result.add_auth_boundary(
                AuthBoundary(
                    url=url,
                    boundary_type=f"status_{status_code}",
                    status_code=status_code,
                    detail=f"Received HTTP {status_code} on access to resource"
                )
            )
        elif status_code in (301, 302, 307, 308):
            redirect_target = resp.headers.get("location", "")
            if redirect_target:
                full_redirect = urljoin(url, redirect_target)
                if any(p in full_redirect.lower() for p in self.AUTH_PATTERNS):
                    auth_required = True
                    result.add_auth_boundary(
                        AuthBoundary(
                            url=url,
                            boundary_type="login_redirect",
                            status_code=status_code,
                            redirect_url=full_redirect,
                            detail=f"Redirected ({status_code}) to authentication page: {full_redirect}"
                        )
                    )
                # Queue internal redirect if safe
                if self.scope_guard.safe_check(full_redirect) and full_redirect not in [q[0] for q in queue]:
                    queue.append((full_redirect, depth))

        if "www-authenticate" in resp.headers:
            auth_required = True
            result.add_auth_boundary(
                AuthBoundary(
                    url=url,
                    boundary_type="auth_challenge",
                    status_code=status_code,
                    detail=f"WWW-Authenticate challenge header present: {resp.headers.get('www-authenticate')}"
                )
            )

        # 5. Record Discovered Endpoint
        endpoint = DiscoveredEndpoint(
            url=url,
            method="GET",
            source="crawler",
            parameters=params,
            authentication_required=auth_required,
            content_type=content_type.split(";")[0].strip() or "text/html",
            status_code=status_code,
            headers=dict(resp.headers),
            discovered_at=utcnow(),
        )
        result.add_endpoint(endpoint)

        # 6. Parse Content according to Content-Type
        if "text/html" in content_type:
            self._parse_html(url, resp.text, result, queue, depth)
        elif "application/json" in content_type or "application/problem+json" in content_type:
            result.add_route(urlparse(url).path)
            if endpoint not in result.api_endpoints:
                result.api_endpoints.append(endpoint)

    def _inspect_headers(self, headers: httpx.Headers, result: DiscoveryResult):
        """Analyzes HTTP headers for security posture and fingerprinting."""
        key_security_headers = [
            "strict-transport-security",
            "content-security-policy",
            "x-frame-options",
            "x-content-type-options",
            "referrer-policy",
            "permissions-policy",
            "cache-control",
        ]
        for h in key_security_headers:
            if h in headers:
                result.security_headers[h] = headers[h]
            elif h not in result.security_headers:
                result.security_headers[h] = None

        # Fingerprint technology
        if "server" in headers:
            result.technologies["Server"] = headers["server"]
        if "x-powered-by" in headers:
            result.technologies["Powered-By"] = headers["x-powered-by"]
        if "x-aspnet-version" in headers or "x-aspnetmvc-version" in headers:
            result.technologies["Framework"] = "ASP.NET"
        if "x-generator" in headers:
            result.technologies["CMS/Generator"] = headers["x-generator"]

    def _inspect_cookies(self, resp: httpx.Response, result: DiscoveryResult):
        """Extracts and evaluates cookie security attributes."""
        # Using raw Set-Cookie headers for accurate flag inspection
        set_cookie_headers = resp.headers.get_list("set-cookie") if hasattr(resp.headers, "get_list") else []
        if not set_cookie_headers and "set-cookie" in resp.headers:
            set_cookie_headers = [resp.headers["set-cookie"]]

        for cookie_str in set_cookie_headers:
            parts = [p.strip() for p in cookie_str.split(";")]
            if not parts or "=" not in parts[0]:
                continue

            name_val = parts[0].split("=", 1)
            name = name_val[0].strip()
            raw_val = name_val[1].strip() if len(name_val) > 1 else ""
            val_preview = (raw_val[:6] + "..." + raw_val[-4:]) if len(raw_val) > 10 else "***"

            cookie_model = DiscoveredCookie(
                name=name,
                value_preview=val_preview,
                is_session=any(s in name.lower() for s in ("session", "token", "jwt", "sid", "auth", "connect.sid")),
            )

            for flag in parts[1:]:
                flag_lower = flag.lower()
                if flag_lower == "secure":
                    cookie_model.secure = True
                elif flag_lower == "httponly":
                    cookie_model.httponly = True
                elif flag_lower.startswith("samesite="):
                    cookie_model.samesite = flag.split("=", 1)[1].strip()
                elif flag_lower.startswith("domain="):
                    cookie_model.domain = flag.split("=", 1)[1].strip()
                elif flag_lower.startswith("path="):
                    cookie_model.path = flag.split("=", 1)[1].strip()
                elif flag_lower.startswith("expires=") or flag_lower.startswith("max-age="):
                    cookie_model.expires = flag.split("=", 1)[1].strip()

            result.add_cookie(cookie_model)

    def _extract_url_parameters(self, url: str) -> Dict[str, Any]:
        """Safely parses query parameters from URL."""
        parsed = urlparse(url)
        params_dict = {}
        if parsed.query:
            qs = parse_qs(parsed.query, keep_blank_values=True)
            params_dict["query"] = [
                {"name": k, "type": "query", "sample_values": v}
                for k, v in qs.items()
            ]
        return params_dict

    def _parse_html(
        self,
        current_url: str,
        html_text: str,
        result: DiscoveryResult,
        queue: List[tuple[str, int]],
        depth: int
    ):
        """Parses HTML DOM for links, forms, scripts, stylesheets, and embedded route indicators."""
        try:
            soup = BeautifulSoup(html_text, "html.parser")
        except Exception:
            return

        # Fingerprint framework traces in HTML
        if "fastapi" in html_text.lower() or "swagger-ui" in html_text.lower():
            result.technologies["API Framework"] = "FastAPI / OpenAPI"
        if "__next" in html_text or "/_next/static/" in html_text:
            result.technologies["Frontend"] = "Next.js"
        if "ng-version" in html_text:
            result.technologies["Frontend"] = "Angular"
        if "react" in html_text.lower():
            result.technologies.setdefault("Frontend", "React")

        # 1. Extract Links (application pages and routes)
        for a in soup.find_all("a", href=True):
            raw_href = a["href"].strip()
            if not raw_href or raw_href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                continue

            full_url = urljoin(current_url, raw_href)
            parsed = urlparse(full_url)
            clean_url = parsed._replace(fragment="").geturl()

            if self.scope_guard.safe_check(clean_url):
                result.add_page(clean_url)
                result.add_route(parsed.path or "/")

                # Extract query parameters if present
                if parsed.query:
                    qs_params = self._extract_url_parameters(clean_url)
                    result.add_endpoint(
                        DiscoveredEndpoint(
                            url=clean_url,
                            method="GET",
                            source="crawler",
                            parameters=qs_params,
                            authentication_required=False,
                            content_type="text/html",
                            status_code=200,
                            discovered_at=utcnow(),
                        )
                    )

                if clean_url not in [q[0] for q in queue]:
                    queue.append((clean_url, depth + 1))

        # 2. Extract Forms and Input Fields
        for form in soup.find_all("form"):
            action = form.get("action", "")
            action_url = urljoin(current_url, action) if action else current_url
            method = form.get("method", "GET").upper()

            inputs: List[DiscoveredInputField] = []
            has_csrf = False
            csrf_param = None
            is_auth = False

            # Inspect form attributes
            form_text = str(form).lower()
            if any(p in form_text for p in self.AUTH_PATTERNS):
                is_auth = True

            for inp in form.find_all(["input", "textarea", "select", "button"]):
                name = inp.get("name") or inp.get("id")
                if not name:
                    continue

                field_type = inp.get("type", "text").lower() if inp.name == "input" else inp.name
                val = inp.get("value")
                required = inp.has_attr("required")
                placeholder = inp.get("placeholder")

                if field_type == "password":
                    is_auth = True

                name_lower = name.lower()
                if any(p in name_lower for p in self.CSRF_PATTERNS):
                    has_csrf = True
                    csrf_param = name

                inputs.append(
                    DiscoveredInputField(
                        name=name,
                        field_type=field_type,
                        value=val,
                        required=required,
                        placeholder=placeholder,
                    )
                )

            discovered_form = DiscoveredForm(
                action=action_url,
                method=method,
                inputs=inputs,
                has_csrf_token=has_csrf,
                csrf_param_name=csrf_param,
                is_auth_related=is_auth,
                source_page=current_url,
            )
            result.add_form(discovered_form)

            # Record the form action as a discovered endpoint
            form_params = {
                "body_fields": [
                    {"name": i.name, "type": i.field_type, "required": i.required}
                    for i in inputs
                ]
            }
            form_endpoint = DiscoveredEndpoint(
                url=action_url,
                method=method,
                source="form_action",
                parameters=form_params,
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
                        detail=f"Detected authentication/credential form at {current_url} targeting {action_url}"
                    )
                )

        # 3. Extract Client-Side Resources (Scripts, Stylesheets, Manifests)
        for script in soup.find_all("script", src=True):
            src = script["src"].strip()
            if src:
                script_url = urljoin(current_url, src)
                result.add_resource(
                    DiscoveredResource(
                        url=script_url,
                        resource_type="script",
                        initiator=current_url,
                    )
                )

        for link in soup.find_all("link", href=True):
            rel = " ".join(link.get("rel", [])).lower()
            href = link["href"].strip()
            if not href:
                continue
            res_url = urljoin(current_url, href)

            if "stylesheet" in rel:
                res_type = "stylesheet"
            elif "manifest" in rel:
                res_type = "manifest"
            elif "icon" in rel:
                res_type = "image"
            else:
                res_type = "other"

            result.add_resource(
                DiscoveredResource(
                    url=res_url,
                    resource_type=res_type,
                    initiator=current_url,
                )
            )

        # 4. Extract Next.js / React Router / SPA route indicators from DOM scripts
        next_data_tag = soup.find("script", id="__NEXT_DATA__")
        if next_data_tag and next_data_tag.string:
            try:
                next_data = json.loads(next_data_tag.string)
                page_route = next_data.get("page")
                if page_route:
                    result.add_route(page_route)
            except Exception:
                pass

    async def _probe_common_endpoints(
        self,
        base_url: str,
        client: httpx.AsyncClient,
        visited: Set[str],
        result: DiscoveryResult
    ):
        """Safely probes standard well-known API endpoints and auth boundaries."""
        parsed = urlparse(base_url)
        origin = f"{parsed.scheme}://{parsed.netloc}"

        for path in self.COMMON_PROBE_PATHS:
            probe_url = urljoin(origin, path)
            if probe_url in visited or not self.scope_guard.safe_check(probe_url):
                continue

            visited.add(probe_url)

            try:
                probe_resp = await client.get(probe_url, follow_redirects=False)
            except Exception:
                continue

            status = probe_resp.status_code
            content_type = probe_resp.headers.get("content-type", "").lower()

            # Record if endpoint responds with valid HTTP status
            if status in (200, 201, 204, 301, 302, 307, 308, 400, 401, 403, 405):
                auth_req = status in (401, 403)
                if status in (301, 302, 307, 308):
                    loc = probe_resp.headers.get("location", "")
                    if any(p in loc.lower() for p in self.AUTH_PATTERNS):
                        auth_req = True

                endpoint = DiscoveredEndpoint(
                    url=probe_url,
                    method="GET",
                    source="api_probe",
                    parameters=self._extract_url_parameters(probe_url),
                    authentication_required=auth_req,
                    content_type=content_type.split(";")[0].strip() or "text/html",
                    status_code=status,
                    headers=dict(probe_resp.headers),
                    discovered_at=utcnow(),
                )
                result.add_endpoint(endpoint)
                result.add_route(path)

                if "application/json" in content_type or "api" in path or "docs" in path:
                    result.api_endpoints.append(endpoint)

                if auth_req:
                    result.add_auth_boundary(
                        AuthBoundary(
                            url=probe_url,
                            boundary_type=f"status_{status}" if status in (401, 403) else "login_redirect",
                            status_code=status,
                            detail=f"Probing standard path {path} encountered authentication boundary ({status})"
                        )
                    )
