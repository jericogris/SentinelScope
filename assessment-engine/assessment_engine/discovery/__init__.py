"""
Discovery Module
Provides passive HTTP inspection, Playwright browser crawling, and the DiscoveryResult data model.
"""
from assessment_engine.discovery.models import (
    DiscoveryResult,
    DiscoveredEndpoint,
    DiscoveredForm,
    DiscoveredInputField,
    DiscoveredCookie,
    DiscoveredResource,
    AuthBoundary,
    DiscoveredParameter,
)
from assessment_engine.discovery.http_inspector import PassiveHttpInspector
from assessment_engine.discovery.browser_crawler import PlaywrightBrowserCrawler
from assessment_engine.discovery.engine import DiscoveryEngine

__all__ = [
    "DiscoveryResult",
    "DiscoveredEndpoint",
    "DiscoveredForm",
    "DiscoveredInputField",
    "DiscoveredCookie",
    "DiscoveredResource",
    "AuthBoundary",
    "DiscoveredParameter",
    "PassiveHttpInspector",
    "PlaywrightBrowserCrawler",
    "DiscoveryEngine",
]
