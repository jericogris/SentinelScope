"""
DiscoveryEngine Orchestrator
Coordinates Passive HTTP Inspection and Playwright Browser-Based Discovery.
Produces fully populated, decoupled DiscoveryResult data models.
Strictly non-destructive and scope-enforced.
"""
from typing import Optional, Dict, Any
from datetime import datetime, timezone
import time
import logging
import httpx

from assessment_engine.core.scope_guard import ScopeGuard
from assessment_engine.discovery.models import (
    DiscoveryResult,
    DiscoveredEndpoint,
    utcnow,
)
from assessment_engine.discovery.http_inspector import PassiveHttpInspector
from assessment_engine.discovery.browser_crawler import PlaywrightBrowserCrawler

logger = logging.getLogger("sentinelscope.discovery.engine")


class DiscoveryEngine:
    """
    Main passive application discovery engine.
    Orchestrates:
    1. Passive HTTP Inspection (headers, cookies, links, forms, parameters, APIs, auth boundaries).
    2. Playwright Browser-Based Discovery (SPA dynamic DOM, XHR/Fetch network interception, dynamic forms).
    3. Unified Attack Surface Mapping into DiscoveryResult.
    """

    def __init__(
        self,
        scope_guard: ScopeGuard,
        enable_browser: bool = True,
        max_depth: int = 2,
        max_urls: int = 35,
        timeout_seconds: float = 10.0,
        user_agent: str = "SentinelScope-DiscoveryEngine/1.0 (+authorized-security-assessment)"
    ):
        self.scope_guard = scope_guard
        self.enable_browser = enable_browser
        self.max_depth = max_depth
        self.max_urls = max_urls
        self.timeout_seconds = timeout_seconds
        self.user_agent = user_agent

        self.http_inspector = PassiveHttpInspector(
            scope_guard=scope_guard,
            max_depth=max_depth,
            max_urls=max_urls,
            timeout=timeout_seconds,
            user_agent=user_agent
        )

        self.browser_crawler = PlaywrightBrowserCrawler(
            scope_guard=scope_guard,
            max_pages=min(max_urls, 15),
            timeout_ms=int(timeout_seconds * 1000),
            user_agent=user_agent
        )

    async def run(
        self,
        target_url: str,
        target_id: Optional[str] = None,
        scan_id: Optional[str] = None,
        client: Optional[httpx.AsyncClient] = None
    ) -> DiscoveryResult:
        """
        Executes unified non-destructive discovery against authorized target_url.
        """
        self.scope_guard.validate_url(target_url)

        start_time = utcnow()
        start_mono = time.monotonic()

        result = DiscoveryResult(
            target_id=target_id,
            base_url=target_url,
            scan_id=scan_id,
            start_time=start_time,
        )

        logger.info(f"Starting passive HTTP surface discovery for {target_url}...")
        # Phase 1: Passive HTTP Inspection
        try:
            await self.http_inspector.inspect(
                target_url=target_url,
                client=client,
                result=result
            )
        except Exception as e:
            logger.error(f"Passive HTTP inspection error on {target_url}: {e}")

        # Phase 2: Playwright Browser Discovery (if enabled and available)
        if self.enable_browser and self.browser_crawler.is_available():
            logger.info(f"Starting browser-based discovery via Playwright for {target_url}...")
            try:
                await self.browser_crawler.crawl(
                    target_url=target_url,
                    result=result
                )
            except Exception as e:
                logger.warning(f"Browser-based discovery error for {target_url}: {e}")
        else:
            logger.info("Playwright browser crawling skipped (disabled or unavailable).")

        # Phase 3: Finalize and Calculate Duration
        end_time = utcnow()
        duration = round(time.monotonic() - start_mono, 3)

        result.end_time = end_time
        result.duration_seconds = duration
        result.metadata["summary"] = result.get_summary()

        logger.info(
            f"Discovery completed for {target_url} in {duration}s: "
            f"{len(result.endpoints)} endpoints, {len(result.forms)} forms, "
            f"{len(result.cookies)} cookies, {len(result.auth_boundaries)} auth boundaries."
        )

        return result
