"""
Safe Surface Discovery Crawler
Maps endpoints, forms, input parameters, and technology fingerprints strictly within authorized scope.
"""
from typing import List, Set, Dict, Any, Optional
from urllib.parse import urljoin, urlparse
import httpx
from bs4 import BeautifulSoup
from pydantic import BaseModel, Field

from assessment_engine.core.scope_guard import ScopeGuard


class DiscoveredForm(BaseModel):
    action: str
    method: str = "GET"
    inputs: List[str] = Field(default_factory=list)
    has_csrf_token: bool = False


class DiscoveredSurface(BaseModel):
    base_url: str
    discovered_urls: List[str] = Field(default_factory=list)
    forms: List[DiscoveredForm] = Field(default_factory=list)
    technologies: Dict[str, str] = Field(default_factory=dict)
    api_endpoints: List[str] = Field(default_factory=list)
    initial_headers: Dict[str, str] = Field(default_factory=dict)


class SurfaceCrawler:
    COMMON_API_PATHS = [
        "/api",
        "/api/v1",
        "/api/v2",
        "/docs",
        "/openapi.json",
        "/swagger.json",
        "/graphql",
        "/health",
        "/status",
        "/.well-known/security.txt",
    ]

    def __init__(self, scope_guard: ScopeGuard, max_depth: int = 2, max_urls: int = 30):
        self.scope_guard = scope_guard
        self.max_depth = max_depth
        self.max_urls = max_urls

    async def discover(self, target_url: str, client: httpx.AsyncClient) -> DiscoveredSurface:
        """Runs non-destructive surface discovery starting from target_url."""
        surface = DiscoveredSurface(base_url=target_url)
        visited: Set[str] = set()
        queue: List[tuple] = [(target_url, 0)]

        # Fetch base response first
        try:
            resp = await client.get(target_url, follow_redirects=True, timeout=8.0)
            surface.initial_headers = dict(resp.headers)
            self._fingerprint_technologies(resp, surface)
        except Exception:
            # Fallback if connection has initial hiccup
            pass

        while queue and len(visited) < self.max_urls:
            current_url, depth = queue.pop(0)
            if current_url in visited or depth > self.max_depth:
                continue

            if not self.scope_guard.safe_check(current_url):
                continue

            visited.add(current_url)
            surface.discovered_urls.append(current_url)

            try:
                response = await client.get(current_url, follow_redirects=True, timeout=6.0)
            except Exception:
                continue

            content_type = response.headers.get("content-type", "").lower()
            if "text/html" in content_type:
                self._extract_html_surface(response.text, current_url, queue, depth, surface)
            elif "application/json" in content_type:
                surface.api_endpoints.append(current_url)

        # Proactively check standard non-destructive discovery probes (API & security.txt)
        parsed = urlparse(target_url)
        base_origin = f"{parsed.scheme}://{parsed.netloc}"
        for probe_path in self.COMMON_API_PATHS:
            probe_url = urljoin(base_origin, probe_path)
            if probe_url not in visited and self.scope_guard.safe_check(probe_url):
                try:
                    probe_resp = await client.get(probe_url, follow_redirects=False, timeout=4.0)
                    if probe_resp.status_code in (200, 301, 302, 401, 403):
                        surface.api_endpoints.append(probe_url)
                        if probe_resp.status_code == 200 and probe_url not in surface.discovered_urls:
                            surface.discovered_urls.append(probe_url)
                except Exception:
                    continue

        return surface

    def _extract_html_surface(
        self,
        html: str,
        current_url: str,
        queue: List[tuple],
        depth: int,
        surface: DiscoveredSurface
    ):
        """Safely parses HTML to find links, forms, and anti-CSRF protections."""
        try:
            soup = BeautifulSoup(html, "html.parser")
        except Exception:
            return

        # Extract links
        for a_tag in soup.find_all("a", href=True):
            raw_href = a_tag["href"].strip()
            if not raw_href or raw_href.startswith(("#", "javascript:", "mailto:", "tel:")):
                continue
            full_url = urljoin(current_url, raw_href)
            # Remove hash fragment
            parsed = urlparse(full_url)
            clean_url = parsed._replace(fragment="").geturl()

            if clean_url not in [q[0] for q in queue] and self.scope_guard.safe_check(clean_url):
                queue.append((clean_url, depth + 1))

        # Extract forms
        csrf_pattern = ("csrf", "token", "xsrf", "_csrf", "authenticity_token")
        for form in soup.find_all("form"):
            action = form.get("action", "")
            action_url = urljoin(current_url, action) if action else current_url
            method = form.get("method", "GET").upper()

            inputs = []
            has_csrf = False
            for inp in form.find_all(["input", "textarea", "select"]):
                name = inp.get("name") or inp.get("id")
                if name:
                    inputs.append(name)
                    if any(p in name.lower() for p in csrf_pattern):
                        has_csrf = True

            surface.forms.append(
                DiscoveredForm(
                    action=action_url,
                    method=method,
                    inputs=inputs,
                    has_csrf_token=has_csrf
                )
            )

    def _fingerprint_technologies(self, response: httpx.Response, surface: DiscoveredSurface):
        """Identifies technology stack from passive headers."""
        headers = response.headers
        if "server" in headers:
            surface.technologies["Server"] = headers["server"]
        if "x-powered-by" in headers:
            surface.technologies["Powered-By"] = headers["x-powered-by"]
        if "x-aspnet-version" in headers or "x-aspnetmvc-version" in headers:
            surface.technologies["Framework"] = "ASP.NET"
        if "x-generator" in headers:
            surface.technologies["CMS/Generator"] = headers["x-generator"]
        if "fastapi" in response.text.lower() or "uvicorn" in headers.get("server", "").lower():
            surface.technologies["Backend"] = "FastAPI / Uvicorn"
        if "__next" in response.text or "next" in headers.get("x-powered-by", "").lower():
            surface.technologies["Frontend"] = "Next.js"
