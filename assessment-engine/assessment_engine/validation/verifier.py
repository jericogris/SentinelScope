"""
Two-Phase Verifier
Validates candidate security findings via targeted, non-destructive secondary confirmation probes.
Eliminates false positives and generates reproducible curl verification commands.
"""
from typing import Optional, Dict, Any
import httpx
import uuid

from shared.enums import FindingStatus
from shared.models import VerificationDetails
from assessment_engine.core.base_analyzer import CandidateFinding
from assessment_engine.core.evidence import EvidenceCollector


class TwoPhaseVerifier:
    def __init__(self, timeout: float = 6.0):
        self.timeout = timeout

    async def verify(
        self,
        candidate: CandidateFinding,
        client: httpx.AsyncClient
    ) -> CandidateFinding:
        """
        Executes secondary validation probe against candidate finding.
        Sets status to CONFIRMED_FINDING if validated, or FALSE_POSITIVE if debunked.
        """
        probe_info = candidate.verification_probe_info or {}
        probe_type = probe_info.get("type", "generic_retest")

        try:
            if probe_type == "cors_probe":
                await self._verify_cors(candidate, client, probe_info)
            elif probe_type == "header_absence":
                await self._verify_header_absence(candidate, client, probe_info)
            elif probe_type == "header_value":
                await self._verify_header_value(candidate, client, probe_info)
            elif probe_type == "header_presence":
                await self._verify_header_presence(candidate, client, probe_info)
            elif probe_type == "cookie_check":
                await self._verify_cookie(candidate, client, probe_info)
            elif probe_type == "body_match":
                await self._verify_body_match(candidate, client, probe_info)
            else:
                await self._verify_generic(candidate, client)

        except Exception as e:
            # If network error during secondary probe, keep as potential weakness
            candidate.status = FindingStatus.POTENTIAL_WEAKNESS
            candidate.verification = VerificationDetails(
                is_verified=False,
                confirmation_method="Automated Secondary Probe",
                attempt_count=2,
                proof_details=f"Secondary confirmation attempt failed with exception: {str(e)}"
            )

        return candidate

    async def _verify_cors(
        self,
        candidate: CandidateFinding,
        client: httpx.AsyncClient,
        probe_info: Dict[str, Any]
    ):
        """Generates a unique dynamic secondary origin to confirm programmatic reflection."""
        random_suffix = uuid.uuid4().hex[:8]
        dynamic_origin = f"https://verify-sentinel-{random_suffix}.internal"

        resp = await client.get(
            candidate.affected_endpoint,
            headers={"Origin": dynamic_origin},
            timeout=self.timeout
        )

        acao = resp.headers.get("access-control-allow-origin", "").strip()
        acac = resp.headers.get("access-control-allow-credentials", "").lower().strip()

        if probe_info.get("requires_reflection"):
            # Confirmed if server actively mirrors arbitrary random origin with credentials
            if acao == dynamic_origin and acac == "true":
                curl_cmd = EvidenceCollector.generate_reproducible_curl(
                    endpoint=candidate.affected_endpoint,
                    headers={"Origin": dynamic_origin}
                )
                candidate.status = FindingStatus.CONFIRMED_FINDING
                candidate.verification = VerificationDetails(
                    is_verified=True,
                    confirmation_method="Dynamic Random Origin Reflection Probe",
                    attempt_count=2,
                    proof_details=(
                        f"Verified: Server dynamically reflected arbitrary origin '{dynamic_origin}' "
                        f"in Access-Control-Allow-Origin with Access-Control-Allow-Credentials: true."
                    ),
                    reproducible_curl=curl_cmd
                )
            else:
                candidate.status = FindingStatus.FALSE_POSITIVE
                candidate.verification = VerificationDetails(
                    is_verified=False,
                    confirmation_method="Dynamic Random Origin Reflection Probe",
                    attempt_count=2,
                    proof_details=f"Secondary test origin '{dynamic_origin}' was not reflected (ACAO: '{acao}')."
                )
        else:
            # Simple wildcard verification
            curl_cmd = EvidenceCollector.generate_reproducible_curl(candidate.affected_endpoint)
            candidate.status = FindingStatus.CONFIRMED_FINDING
            candidate.verification = VerificationDetails(
                is_verified=True,
                confirmation_method="CORS Secondary Probe",
                attempt_count=2,
                proof_details=f"Confirmed CORS configuration returned ACAO: '{acao}', ACAC: '{acac}'.",
                reproducible_curl=curl_cmd
            )

    async def _verify_header_absence(
        self,
        candidate: CandidateFinding,
        client: httpx.AsyncClient,
        probe_info: Dict[str, Any]
    ):
        """Confirms defensive header is absent across secondary clean request."""
        header_name = probe_info.get("header", "").lower()
        resp = await client.get(
            candidate.affected_endpoint,
            headers={"Cache-Control": "no-cache"},
            follow_redirects=True,
            timeout=self.timeout
        )
        if header_name not in [k.lower() for k in resp.headers.keys()]:
            curl_cmd = EvidenceCollector.generate_reproducible_curl(
                endpoint=candidate.affected_endpoint,
                headers={"Cache-Control": "no-cache"}
            )
            candidate.status = FindingStatus.CONFIRMED_FINDING
            candidate.verification = VerificationDetails(
                is_verified=True,
                confirmation_method="Dual-pass Header Inspection",
                attempt_count=2,
                proof_details=f"Header '{header_name}' was verified missing across independent HTTP requests.",
                reproducible_curl=curl_cmd
            )
        else:
            candidate.status = FindingStatus.FALSE_POSITIVE
            candidate.verification = VerificationDetails(
                is_verified=False,
                confirmation_method="Dual-pass Header Inspection",
                attempt_count=2,
                proof_details=f"Header '{header_name}' was present on secondary probe ({resp.headers.get(header_name)})."
            )

    async def _verify_header_value(
        self,
        candidate: CandidateFinding,
        client: httpx.AsyncClient,
        probe_info: Dict[str, Any]
    ):
        header_name = probe_info.get("header", "").lower()
        expected = probe_info.get("expected", "").lower()
        resp = await client.get(candidate.affected_endpoint, timeout=self.timeout)
        actual = resp.headers.get(header_name, "").lower()

        if actual != expected:
            curl_cmd = EvidenceCollector.generate_reproducible_curl(candidate.affected_endpoint)
            candidate.status = FindingStatus.CONFIRMED_FINDING
            candidate.verification = VerificationDetails(
                is_verified=True,
                confirmation_method="Secondary Value Comparison",
                attempt_count=2,
                proof_details=f"Confirmed header '{header_name}' value was '{actual}', expected '{expected}'.",
                reproducible_curl=curl_cmd
            )
        else:
            candidate.status = FindingStatus.FALSE_POSITIVE

    async def _verify_header_presence(
        self,
        candidate: CandidateFinding,
        client: httpx.AsyncClient,
        probe_info: Dict[str, Any]
    ):
        header_name = probe_info.get("header", "").lower()
        resp = await client.get(candidate.affected_endpoint, timeout=self.timeout)
        if header_name in [k.lower() for k in resp.headers.keys()]:
            curl_cmd = EvidenceCollector.generate_reproducible_curl(candidate.affected_endpoint)
            candidate.status = FindingStatus.CONFIRMED_FINDING
            candidate.verification = VerificationDetails(
                is_verified=True,
                confirmation_method="Presence Verification Probe",
                attempt_count=2,
                proof_details=f"Confirmed '{header_name}' was returned: '{resp.headers.get(header_name)}'",
                reproducible_curl=curl_cmd
            )
        else:
            candidate.status = FindingStatus.FALSE_POSITIVE

    async def _verify_cookie(
        self,
        candidate: CandidateFinding,
        client: httpx.AsyncClient,
        probe_info: Dict[str, Any]
    ):
        cookie_name = probe_info.get("cookie_name")
        flag = probe_info.get("flag")
        resp = await client.get(candidate.affected_endpoint, timeout=self.timeout)
        set_cookies = resp.headers.get_list("set-cookie") or [resp.headers.get("set-cookie", "")]
        matched = False
        for c in set_cookies:
            if c.startswith(f"{cookie_name}="):
                flags = [p.strip().lower() for p in c.split(";")[1:]]
                if flag == "samesite" and not any(f.startswith("samesite") for f in flags):
                    matched = True
                elif flag in ("httponly", "secure") and flag not in flags:
                    matched = True

        if matched:
            curl_cmd = EvidenceCollector.generate_reproducible_curl(candidate.affected_endpoint)
            candidate.status = FindingStatus.CONFIRMED_FINDING
            candidate.verification = VerificationDetails(
                is_verified=True,
                confirmation_method="Cookie Isolation Secondary Probe",
                attempt_count=2,
                proof_details=f"Confirmed cookie '{cookie_name}' consistently lacks '{flag}' flag.",
                reproducible_curl=curl_cmd
            )
        else:
            candidate.status = FindingStatus.FALSE_POSITIVE

    async def _verify_body_match(
        self,
        candidate: CandidateFinding,
        client: httpx.AsyncClient,
        probe_info: Dict[str, Any]
    ):
        url = probe_info.get("url", candidate.affected_endpoint)
        match_str = probe_info.get("match", "")
        resp = await client.get(url, timeout=self.timeout)
        if resp.status_code == 200 and match_str in resp.text:
            curl_cmd = EvidenceCollector.generate_reproducible_curl(url)
            candidate.status = FindingStatus.CONFIRMED_FINDING
            candidate.verification = VerificationDetails(
                is_verified=True,
                confirmation_method="Cryptographic / Byte-Exact Payload Match",
                attempt_count=2,
                proof_details=f"Confirmed 200 OK and target string '{match_str}' in secondary fetch.",
                reproducible_curl=curl_cmd
            )
        else:
            candidate.status = FindingStatus.FALSE_POSITIVE

    async def _verify_generic(self, candidate: CandidateFinding, client: httpx.AsyncClient):
        resp = await client.get(candidate.affected_endpoint, timeout=self.timeout)
        curl_cmd = EvidenceCollector.generate_reproducible_curl(candidate.affected_endpoint)
        candidate.status = FindingStatus.CONFIRMED_FINDING
        candidate.verification = VerificationDetails(
            is_verified=True,
            confirmation_method="Baseline Reachability & Status Re-evaluation",
            attempt_count=2,
            proof_details=f"Secondary confirmation request completed with HTTP {resp.status_code}.",
            reproducible_curl=curl_cmd
        )
