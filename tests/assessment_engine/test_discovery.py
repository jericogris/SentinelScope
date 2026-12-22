"""
Unit Tests for Passive Application Discovery Engine
Tests DiscoveryResult data model, PassiveHttpInspector, PlaywrightBrowserCrawler,
Authentication Boundary detection, and Database Endpoint persistence.
"""
import pytest
import pytest_asyncio
from datetime import datetime
import httpx
from sqlalchemy import select

from shared.enums import EndpointSource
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
from assessment_engine.discovery.http_inspector import PassiveHttpInspector
from assessment_engine.discovery.browser_crawler import PlaywrightBrowserCrawler
from assessment_engine.discovery.engine import DiscoveryEngine
from backend.app.models.endpoint import Endpoint


# ---------------------------------------------------------------------------
# 1. DiscoveryResult Data Model Tests (Decoupled from UI & Database)
# ---------------------------------------------------------------------------

def test_discovery_result_data_model_independence():
    """Verifies DiscoveryResult is fully serializable and independent of DB."""
    result = DiscoveryResult(base_url="https://app.example.com")
    assert result.base_url == "https://app.example.com"
    assert result.endpoints == []
    assert result.pages == []
    assert result.forms == []
    assert result.auth_boundaries == []

    # Add page
    result.add_page("https://app.example.com/dashboard#section1")
    assert len(result.pages) == 1
    assert result.pages[0] == "https://app.example.com/dashboard"  # Fragment stripped

    # Duplicate page check
    result.add_page("https://app.example.com/dashboard")
    assert len(result.pages) == 1

    # Add Route
    result.add_route("/dashboard")
    result.add_route("/dashboard")
    assert len(result.routes) == 1
    assert result.routes[0] == "/dashboard"

    # Add Endpoint with required attributes
    ep1 = DiscoveredEndpoint(
        url="https://app.example.com/api/v1/users",
        method="GET",
        source="crawler",
        parameters={"query": [{"name": "page", "type": "query"}]},
        authentication_required=True,
        content_type="application/json",
        status_code=200,
    )
    result.add_endpoint(ep1)
    assert len(result.endpoints) == 1
    assert "GET" in result.http_methods

    # Duplicate endpoint with new parameter should merge
    ep1_dup = DiscoveredEndpoint(
        url="https://app.example.com/api/v1/users",
        method="GET",
        source="playwright",
        parameters={"filter": "active"},
        authentication_required=True,
        content_type="application/json",
        status_code=200,
    )
    result.add_endpoint(ep1_dup)
    assert len(result.endpoints) == 1
    assert "filter" in result.endpoints[0].parameters
    assert "query" in result.endpoints[0].parameters

    # Add Form
    form1 = DiscoveredForm(
        action="https://app.example.com/login",
        method="POST",
        inputs=[
            DiscoveredInputField(name="username", field_type="text", required=True),
            DiscoveredInputField(name="password", field_type="password", required=True),
            DiscoveredInputField(name="csrf_token", field_type="hidden", value="xyz123"),
        ],
        has_csrf_token=True,
        csrf_param_name="csrf_token",
        is_auth_related=True,
    )
    result.add_form(form1)
    assert len(result.forms) == 1
    assert result.forms[0].is_auth_related is True
    assert result.forms[0].has_csrf_token is True

    # Add Cookie
    cookie1 = DiscoveredCookie(
        name="session_id",
        value_preview="abc1234***",
        secure=True,
        httponly=True,
        samesite="Lax",
        is_session=True,
    )
    result.add_cookie(cookie1)
    assert len(result.cookies) == 1
    assert result.cookies[0].httponly is True

    # Add Client Resource
    res1 = DiscoveredResource(
        url="https://app.example.com/static/js/main.bundle.js",
        resource_type="script"
    )
    result.add_resource(res1)
    assert len(result.client_resources) == 1

    # Add Auth Boundary
    boundary1 = AuthBoundary(
        url="https://app.example.com/admin",
        boundary_type="login_redirect",
        status_code=302,
        redirect_url="https://app.example.com/login",
        detail="Redirected to login"
    )
    result.add_auth_boundary(boundary1)
    assert len(result.auth_boundaries) == 1

    # Check Summary
    summary = result.get_summary()
    assert summary["total_endpoints"] == 1
    assert summary["total_pages"] == 1
    assert summary["total_routes"] == 1
    assert summary["total_forms"] == 1
    assert summary["total_cookies"] == 1
    assert summary["total_client_resources"] == 1
    assert summary["total_auth_boundaries"] == 1

    # Check JSON serializability
    dumped = result.model_dump(mode="json")
    assert dumped["base_url"] == "https://app.example.com"
    assert len(dumped["endpoints"]) == 1
    assert dumped["endpoints"][0]["method"] == "GET"


# ---------------------------------------------------------------------------
# 2. PassiveHttpInspector Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_passive_http_inspector_extracts_all_surface_elements():
    """Tests passive inspection of HTML, forms, inputs, scripts, headers, cookies, query parameters."""
    guard = ScopeGuard(allowed_domains=["target.local"], authorization_confirmed=True)
    inspector = PassiveHttpInspector(scope_guard=guard, max_depth=1, max_urls=10)

    html_content = """
    <!DOCTYPE html>
    <html>
    <head>
        <title>Target Local Portal</title>
        <link rel="stylesheet" href="/static/style.css">
        <script src="/static/app.js"></script>
        <script id="__NEXT_DATA__" type="application/json">{"page": "/dashboard"}</script>
    </head>
    <body>
        <h1>Welcome</h1>
        <a href="/profile?tab=security&view=compact">Profile Settings</a>
        <a href="/api/v1/data?format=json">API Data</a>
        <a href="https://external.com/logout">External Link (Out of Scope)</a>

        <!-- Search Form -->
        <form action="/search" method="GET">
            <input type="text" name="q" placeholder="Search..." required />
            <select name="category">
                <option value="all">All</option>
                <option value="security">Security</option>
            </select>
        </form>

        <!-- Login Auth Boundary Form -->
        <form action="/auth/login" method="POST">
            <input type="text" name="username" required />
            <input type="password" name="password" required />
            <input type="hidden" name="_csrf_token" value="secret_csrf_123" />
            <button type="submit">Sign In</button>
        </form>
    </body>
    </html>
    """

    async def mock_handler(request: httpx.Request):
        url_str = str(request.url)
        if url_str == "https://target.local/":
            return httpx.Response(
                200,
                text=html_content,
                headers={
                    "Content-Type": "text/html; charset=utf-8",
                    "Server": "Uvicorn / FastAPI",
                    "Set-Cookie": "session_token=xyz987654321; Secure; HttpOnly; SameSite=Strict; Path=/",
                    "X-Content-Type-Options": "nosniff",
                    "X-Frame-Options": "DENY",
                }
            )
        elif "profile" in url_str:
            return httpx.Response(
                200,
                text="<html><body>Profile Page</body></html>",
                headers={"Content-Type": "text/html"}
            )
        elif "api/v1/data" in url_str:
            return httpx.Response(
                200,
                json={"status": "ok", "items": []},
                headers={"Content-Type": "application/json"}
            )
        elif "/admin" in url_str:
            # Auth boundary (403 Forbidden)
            return httpx.Response(
                403,
                text="Access Denied",
                headers={"Content-Type": "text/plain"}
            )
        return httpx.Response(404, text="Not Found")

    transport = httpx.MockTransport(mock_handler)
    async with httpx.AsyncClient(transport=transport, base_url="https://target.local") as client:
        result = await inspector.inspect("https://target.local/", client=client)

    # 1. Verify Pages and Routes
    assert "https://target.local/" in result.pages
    assert "https://target.local/profile?tab=security&view=compact" in result.pages
    assert "/dashboard" in result.routes  # Extracted from __NEXT_DATA__
    assert "/profile" in result.routes

    # 2. Verify Forms and Inputs
    assert len(result.forms) >= 2
    auth_form = next(f for f in result.forms if f.action == "https://target.local/auth/login")
    assert auth_form.method == "POST"
    assert auth_form.has_csrf_token is True
    assert auth_form.csrf_param_name == "_csrf_token"
    assert auth_form.is_auth_related is True
    input_names = [inp.name for inp in auth_form.inputs]
    assert "username" in input_names
    assert "password" in input_names

    # 3. Verify Query Parameters
    search_ep = next(ep for ep in result.endpoints if "profile" in ep.url)
    assert "query" in search_ep.parameters
    param_names = [p["name"] for p in search_ep.parameters["query"]]
    assert "tab" in param_names
    assert "view" in param_names

    # 4. Verify Cookies
    assert len(result.cookies) >= 1
    session_cookie = next(c for c in result.cookies if c.name == "session_token")
    assert session_cookie.secure is True
    assert session_cookie.httponly is True
    assert session_cookie.samesite == "Strict"
    assert session_cookie.is_session is True

    # 5. Verify Security Headers & Fingerprinting
    assert result.security_headers.get("x-frame-options") == "DENY"
    assert result.security_headers.get("x-content-type-options") == "nosniff"
    assert result.technologies.get("Server") == "Uvicorn / FastAPI"

    # 6. Verify Client Resources
    resource_urls = [r.url for r in result.client_resources]
    assert "https://target.local/static/app.js" in resource_urls
    assert "https://target.local/static/style.css" in resource_urls

    # 7. Verify Auth Boundaries
    auth_boundary_urls = [b.url for b in result.auth_boundaries]
    assert "https://target.local/auth/login" in auth_boundary_urls


@pytest.mark.asyncio
async def test_passive_http_inspector_detects_auth_boundary_redirects():
    """Tests identification of 401/403 and login redirects as authentication boundaries."""
    guard = ScopeGuard(allowed_domains=["portal.internal"], authorization_confirmed=True)
    inspector = PassiveHttpInspector(scope_guard=guard, max_depth=1, max_urls=5)

    async def redirect_mock_handler(request: httpx.Request):
        url_str = str(request.url)
        if url_str == "https://portal.internal/":
            return httpx.Response(
                302,
                headers={"Location": "/auth/signin?next=%2F"}
            )
        elif "signin" in url_str:
            return httpx.Response(
                200,
                text="<html><body><h1>Sign In</h1></body></html>",
                headers={"Content-Type": "text/html"}
            )
        return httpx.Response(401, headers={"WWW-Authenticate": "Bearer realm=sentinel"})

    transport = httpx.MockTransport(redirect_mock_handler)
    async with httpx.AsyncClient(transport=transport, base_url="https://portal.internal") as client:
        result = await inspector.inspect("https://portal.internal/", client=client)

    # Check detected redirect boundary
    redirect_boundaries = [b for b in result.auth_boundaries if b.boundary_type == "login_redirect"]
    assert len(redirect_boundaries) >= 1
    assert "signin" in redirect_boundaries[0].redirect_url


# ---------------------------------------------------------------------------
# 3. Playwright Browser Crawler Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_playwright_crawler_dom_and_network_discovery():
    """Tests live browser DOM inspection using Playwright on rendered HTML content."""
    guard = ScopeGuard(allowed_domains=["example.local"], authorization_confirmed=True)
    crawler = PlaywrightBrowserCrawler(scope_guard=guard, headless=True)

    assert crawler.is_available() is True

    # Test crawling with simulated Playwright session
    from playwright.async_api import async_playwright

    result = DiscoveryResult(base_url="https://example.local")

    async with async_playwright() as p:
        browser = await p.chromium.launch(headless=True)
        context = await browser.new_context()

        # Add cookie
        await context.add_cookies([
            {
                "name": "browser_session",
                "value": "secret_browser_val_123",
                "domain": "example.local",
                "path": "/",
                "httpOnly": True,
                "secure": True,
                "sameSite": "Lax",
            }
        ])

        page = await context.new_page()
        # Set rendered HTML DOM
        await page.set_content("""
        <!DOCTYPE html>
        <html>
        <head>
            <title>Dynamic App</title>
            <script src="https://example.local/app.bundle.js"></script>
            <link rel="stylesheet" href="https://example.local/theme.css">
        </head>
        <body>
            <a href="/dashboard">Dashboard</a>
            <a href="/settings?tab=general">Settings</a>
            <form action="/api/v1/auth" method="POST">
                <input type="text" name="email" required />
                <input type="password" name="password" required />
                <input type="hidden" name="csrf" value="playwright_token" />
            </form>
        </body>
        </html>
        """)

        # Extract DOM elements
        await crawler._extract_cookies(context, result)
        discovered_links = await crawler._extract_dom_elements(page, "https://example.local/", result)

        await browser.close()

    # Verify extracted cookies
    assert len(result.cookies) >= 1
    cookie = result.cookies[0]
    assert cookie.name == "browser_session"
    assert cookie.httponly is True
    assert cookie.secure is True

    # Verify extracted forms
    assert len(result.forms) >= 1
    form = result.forms[0]
    assert form.action == "https://example.local/api/v1/auth"
    assert form.method == "POST"
    assert form.is_auth_related is True
    assert form.has_csrf_token is True

    # Verify extracted resources
    res_urls = [r.url for r in result.client_resources]
    assert "https://example.local/app.bundle.js" in res_urls
    assert "https://example.local/theme.css" in res_urls

    # Verify auth boundary from password form
    auth_boundary_types = [b.boundary_type for b in result.auth_boundaries]
    assert "auth_form" in auth_boundary_types


# ---------------------------------------------------------------------------
# 4. Unified DiscoveryEngine Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_discovery_engine_orchestrates_and_enforces_safety():
    """Verifies DiscoveryEngine coordinates discovery safely and outputs all required endpoint fields."""
    guard = ScopeGuard(allowed_domains=["safe.test"], authorization_confirmed=True)
    engine = DiscoveryEngine(
        scope_guard=guard,
        enable_browser=False,  # Test purely passive HTTP phase synchronously
        max_depth=1,
        max_urls=5
    )

    async def mock_handler(request: httpx.Request):
        return httpx.Response(
            200,
            text="""
            <html>
                <body>
                    <a href="/api/v1/status?verbose=true">Status</a>
                    <form action="/feedback" method="POST">
                        <input type="text" name="comment" />
                    </form>
                </body>
            </html>
            """,
            headers={"Content-Type": "text/html", "Server": "nginx"}
        )

    transport = httpx.MockTransport(mock_handler)
    async with httpx.AsyncClient(transport=transport, base_url="https://safe.test") as client:
        result = await engine.run("https://safe.test/", client=client)

    assert result.base_url == "https://safe.test/"
    assert result.duration_seconds >= 0.0
    assert len(result.endpoints) >= 1

    # Verify each endpoint contains strictly required attributes:
    # URL, method, source, parameters, authentication_required, content_type, status_code, discovered_at
    for ep in result.endpoints:
        assert isinstance(ep.url, str)
        assert isinstance(ep.method, str)
        assert isinstance(ep.source, str)
        assert isinstance(ep.parameters, dict)
        assert isinstance(ep.authentication_required, bool)
        assert isinstance(ep.content_type, str)
        assert isinstance(ep.status_code, int)
        assert isinstance(ep.discovered_at, datetime)


# ---------------------------------------------------------------------------
# 5. Database Endpoint Storage Tests
# ---------------------------------------------------------------------------

@pytest.mark.asyncio
async def test_database_endpoint_persistence(db_session):
    """Verifies that discovered endpoints are correctly persisted with all attributes in SQLite DB."""
    from backend.app.models.user import User
    from backend.app.models.project import Project
    from backend.app.models.target import Target

    # Setup User, Project and Target
    user = User(
        name="Security Tester",
        email="discovery_tester@sentinel.internal",
        password_hash="hashed_dummy_pw",
        role="SECURITY_ANALYST"
    )
    db_session.add(user)
    await db_session.flush()

    project = Project(name="Discovery Test Project", owner_id=user.id)
    db_session.add(project)
    await db_session.flush()

    target = Target(
        project_id=project.id,
        name="Discovery App",
        base_url="https://discover.test",
        environment="staging",
        authorization_status="APPROVED",
        allowed_domains=["discover.test"],
    )
    db_session.add(target)
    await db_session.flush()

    # Discovered Endpoint to persist
    endpoint_data = DiscoveredEndpoint(
        url="https://discover.test/api/v1/users",
        method="GET",
        source=EndpointSource.CRAWLER.value,
        parameters={"query": [{"name": "limit", "type": "query"}]},
        authentication_required=True,
        content_type="application/json",
        status_code=200,
        discovered_at=utcnow(),
    )

    db_endpoint = Endpoint(
        target_id=target.id,
        url=endpoint_data.url,
        http_method=endpoint_data.method,
        source=endpoint_data.source,
        parameters=endpoint_data.parameters,
        authentication_required=endpoint_data.authentication_required,
        content_type=endpoint_data.content_type,
        status_code=endpoint_data.status_code,
        discovered_at=endpoint_data.discovered_at,
    )
    db_session.add(db_endpoint)
    await db_session.commit()

    # Query back from database
    stmt = select(Endpoint).where(Endpoint.target_id == target.id)
    saved_ep = (await db_session.execute(stmt)).scalar_one()

    assert saved_ep.url == "https://discover.test/api/v1/users"
    assert saved_ep.http_method == "GET"
    assert saved_ep.method == "GET"  # hybrid property
    assert saved_ep.source == "crawler"
    assert saved_ep.parameters == {"query": [{"name": "limit", "type": "query"}]}
    assert saved_ep.authentication_required is True
    assert saved_ep.content_type == "application/json"
    assert saved_ep.status_code == 200
    assert isinstance(saved_ep.discovered_at, datetime)
