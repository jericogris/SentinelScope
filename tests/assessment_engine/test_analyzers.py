"""
Security Analyzers Tests with Mock HTTP Responses
"""
import pytest
import httpx
# pyrefly: ignore [missing-import]
from assessment_engine.analyzers.security_headers import SecurityHeadersAnalyzer
from assessment_engine.analyzers.cors_analyzer import CORSAnalyzer
from assessment_engine.analyzers.cookie_flags import CookieFlagsAnalyzer
from assessment_engine.core.scope_guard import ScopeGuard


@pytest.mark.asyncio
async def test_security_headers_analyzer_detects_missing():
    analyzer = SecurityHeadersAnalyzer()
    guard = ScopeGuard(allowed_domains=["example.com"], authorization_confirmed=True)

    # Mock response without security headers
    def handler(request):
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<html><body>App</body></html>")

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await analyzer.analyze("https://example.com/", client, guard, {})

    titles = [f.title for f in findings]
    assert any("HSTS" in t for t in titles)
    assert any("Content Security Policy" in t for t in titles)
    assert any("Clickjacking" in t for t in titles)
    assert any("X-Content-Type-Options" in t for t in titles)


@pytest.mark.asyncio
async def test_cors_analyzer_detects_reflection():
    analyzer = CORSAnalyzer()
    guard = ScopeGuard(allowed_domains=["example.com"], authorization_confirmed=True)

    def handler(request):
        origin = request.headers.get("origin")
        # Echoes back whatever origin was passed
        return httpx.Response(
            200,
            headers={
                "Access-Control-Allow-Origin": origin or "*",
                "Access-Control-Allow-Credentials": "true"
            },
            text='{"status":"ok"}'
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await analyzer.analyze("https://example.com/api/data", client, guard, {})

    assert len(findings) >= 1
    assert "Origin Reflection" in findings[0].title


@pytest.mark.asyncio
async def test_cookie_flags_analyzer_detects_insecure_flags():
    analyzer = CookieFlagsAnalyzer()
    guard = ScopeGuard(allowed_domains=["example.com"], authorization_confirmed=True)

    def handler(request):
        return httpx.Response(
            200,
            headers=[
                ("Set-Cookie", "session_token=secret123; Path=/") # Lacks HttpOnly, Secure, SameSite
            ],
            text="Logged in"
        )

    transport = httpx.MockTransport(handler)
    async with httpx.AsyncClient(transport=transport) as client:
        findings = await analyzer.analyze("https://example.com/login", client, guard, {})

    titles = [f.title for f in findings]
    assert any("HttpOnly" in t for t in titles)
    assert any("Secure" in t for t in titles)
    assert any("SameSite" in t for t in titles)
