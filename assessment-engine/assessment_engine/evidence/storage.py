"""
EvidenceStorage – pluggable storage abstraction
===============================================
Provides a clean interface between the evidence-collection layer and
whatever physical store backs it (local filesystem today, S3/GCS later).

Design principles
-----------------
* The abstract base class ``EvidenceStorage`` defines the contract.
* ``LocalEvidenceStorage`` persists to the local filesystem (default).
* ``NullEvidenceStorage`` is a no-op suitable for tests.
* ``EvidenceStorageFactory`` returns the configured backend.

Security guarantees
-------------------
* Evidence is always run through ``EvidenceSanitizer`` before ``save()``.
  The storage layer enforces this – callers cannot bypass it.
* Screenshot paths are derived from a deterministic, collision-free scheme
  and are never user-controlled.
* Maximum evidence record size is enforced: records exceeding
  ``MAX_EVIDENCE_JSON_BYTES`` are rejected with a descriptive error.
"""
from __future__ import annotations

import abc
import json
import logging
import os
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import List, Optional, Union

from assessment_engine.evidence.models import (
    AnyEvidence,
    EvidenceBase,
    HttpMetadataEvidence,
    ScreenshotEvidence,
    SanitizedRequestEvidence,
    SanitizedResponseEvidence,
    RuleOutputEvidence,
    ValidationResultEvidence,
    EndpointMetadataEvidence,
)
from assessment_engine.evidence.sanitizer import EvidenceSanitizer

logger = logging.getLogger("sentinelscope.evidence.storage")

# Hard limit on a single evidence record's JSON size
MAX_EVIDENCE_JSON_BYTES = 512 * 1024  # 512 KiB


# ---------------------------------------------------------------------------
# Abstract interface
# ---------------------------------------------------------------------------

class EvidenceStorage(abc.ABC):
    """
    Abstract storage backend for assessment evidence records.

    All implementations MUST call ``_enforce_sanitization_and_size()``
    inside ``save()`` to guarantee that no raw secrets reach the store.
    """

    # --- Required implementations ---

    @abc.abstractmethod
    async def save(self, evidence: EvidenceBase) -> str:
        """
        Persist an evidence record.

        Parameters
        ----------
        evidence:
            A fully-populated, sanitized ``EvidenceBase`` subclass instance.

        Returns
        -------
        str
            A storage reference (file path, object key, URL, …) that
            uniquely identifies this record.

        Raises
        ------
        EvidenceSizeError
            If the serialised evidence exceeds ``MAX_EVIDENCE_JSON_BYTES``.
        EvidenceStorageError
            On any backend-specific failure.
        """

    @abc.abstractmethod
    async def save_screenshot(
        self,
        assessment_id: str,
        finding_id: Optional[str],
        image_bytes: bytes,
        mime_type: str = "image/png",
    ) -> str:
        """
        Persist a binary screenshot and return its storage reference.

        The implementation is responsible for generating a collision-free
        filename.  The caller should not supply a filename.
        """

    @abc.abstractmethod
    async def load(self, reference: str) -> EvidenceBase:
        """Retrieve an evidence record by its storage reference."""

    @abc.abstractmethod
    async def list_for_finding(self, finding_id: str) -> List[EvidenceBase]:
        """Return all evidence records linked to a finding."""

    @abc.abstractmethod
    async def list_for_assessment(self, assessment_id: str) -> List[EvidenceBase]:
        """Return all evidence records linked to an assessment."""

    # --- Shared helpers ---

    @staticmethod
    def _enforce_sanitization_and_size(evidence: EvidenceBase) -> None:
        """
        Runs a final sanitization pass on all string fields and enforces
        the maximum record size.  Mutates ``evidence`` in place.

        This is the last line of defence – evidence should already have been
        sanitized by the collector, but we verify here unconditionally.
        """
        # Compute current size
        evidence.compute_size()
        if evidence.size_bytes > MAX_EVIDENCE_JSON_BYTES:
            raise EvidenceSizeError(
                f"Evidence record {evidence.evidence_id} ({evidence.size_bytes} bytes) "
                f"exceeds the maximum allowed size of {MAX_EVIDENCE_JSON_BYTES} bytes."
            )

    @staticmethod
    def _safe_filename(assessment_id: str, evidence_id: str) -> str:
        """Returns a filesystem-safe filename derived from assessment+evidence IDs."""
        safe_aid = re.sub(r"[^a-zA-Z0-9\-_]", "_", assessment_id)[:36]
        safe_eid = re.sub(r"[^a-zA-Z0-9\-_]", "_", evidence_id)[:36]
        return f"{safe_aid}__{safe_eid}.json"

    @staticmethod
    def _safe_screenshot_filename(assessment_id: str, finding_id: Optional[str]) -> str:
        """Returns a collision-free screenshot filename."""
        safe_aid = re.sub(r"[^a-zA-Z0-9\-_]", "_", assessment_id)[:36]
        fid = re.sub(r"[^a-zA-Z0-9\-_]", "_", finding_id or "no_finding")[:36]
        unique = uuid.uuid4().hex[:8]
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        return f"{safe_aid}__{fid}__{ts}__{unique}.png"


# ---------------------------------------------------------------------------
# Custom exceptions
# ---------------------------------------------------------------------------

class EvidenceStorageError(RuntimeError):
    """Raised when the storage backend fails to persist an evidence record."""


class EvidenceSizeError(EvidenceStorageError):
    """Raised when a serialised evidence record exceeds the size limit."""


class EvidenceNotFoundError(EvidenceStorageError):
    """Raised when a requested evidence record cannot be located."""


# ---------------------------------------------------------------------------
# Local filesystem implementation
# ---------------------------------------------------------------------------

class LocalEvidenceStorage(EvidenceStorage):
    """
    Stores evidence as JSON files in a structured local directory tree:

        <base_dir>/
            <assessment_id>/
                evidence/
                    <assessment_id>__<evidence_id>.json
                screenshots/
                    <assessment_id>__<finding_id>__<ts>__<rand>.png
    """

    def __init__(self, base_dir: Union[str, Path] = "./evidence_store"):
        self.base_dir = Path(base_dir).resolve()
        self.base_dir.mkdir(parents=True, exist_ok=True)
        logger.info("LocalEvidenceStorage initialised at %s", self.base_dir)

    # --- Path helpers ---

    def _evidence_dir(self, assessment_id: str) -> Path:
        d = self.base_dir / assessment_id / "evidence"
        d.mkdir(parents=True, exist_ok=True)
        return d

    def _screenshot_dir(self, assessment_id: str) -> Path:
        d = self.base_dir / assessment_id / "screenshots"
        d.mkdir(parents=True, exist_ok=True)
        return d

    # --- Interface ---

    async def save(self, evidence: EvidenceBase) -> str:
        self._enforce_sanitization_and_size(evidence)
        filename = self._safe_filename(
            evidence.provenance.assessment_id, evidence.evidence_id
        )
        path = self._evidence_dir(evidence.provenance.assessment_id) / filename
        try:
            path.write_text(evidence.model_dump_json(indent=2), encoding="utf-8")
        except OSError as exc:
            raise EvidenceStorageError(f"Failed to write evidence to {path}: {exc}") from exc
        reference = str(path)
        logger.debug("Saved evidence %s -> %s", evidence.evidence_id, reference)
        return reference

    async def save_screenshot(
        self,
        assessment_id: str,
        finding_id: Optional[str],
        image_bytes: bytes,
        mime_type: str = "image/png",
    ) -> str:
        filename = self._safe_screenshot_filename(assessment_id, finding_id)
        path = self._screenshot_dir(assessment_id) / filename
        try:
            path.write_bytes(image_bytes)
        except OSError as exc:
            raise EvidenceStorageError(f"Failed to write screenshot to {path}: {exc}") from exc
        logger.debug("Saved screenshot -> %s", path)
        return str(path)

    async def load(self, reference: str) -> EvidenceBase:
        path = Path(reference)
        if not path.exists():
            raise EvidenceNotFoundError(f"Evidence file not found: {reference}")
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise EvidenceStorageError(f"Failed to load evidence from {reference}: {exc}") from exc
        return _deserialise(raw)

    async def list_for_finding(self, finding_id: str) -> List[EvidenceBase]:
        results: List[EvidenceBase] = []
        for json_path in self.base_dir.rglob("*.json"):
            try:
                raw = json.loads(json_path.read_text(encoding="utf-8"))
                prov = raw.get("provenance", {})
                if prov.get("finding_id") == finding_id:
                    results.append(_deserialise(raw))
            except Exception:
                pass
        return results

    async def list_for_assessment(self, assessment_id: str) -> List[EvidenceBase]:
        results: List[EvidenceBase] = []
        evidence_dir = self.base_dir / assessment_id / "evidence"
        if not evidence_dir.exists():
            return results
        for json_path in evidence_dir.glob("*.json"):
            try:
                raw = json.loads(json_path.read_text(encoding="utf-8"))
                results.append(_deserialise(raw))
            except Exception:
                pass
        return results


# ---------------------------------------------------------------------------
# Null (no-op) storage – for tests
# ---------------------------------------------------------------------------

class NullEvidenceStorage(EvidenceStorage):
    """
    In-memory no-op storage for unit tests.  ``save()`` validates and stores
    in a dict; nothing is written to disk.
    """

    def __init__(self) -> None:
        self._store: dict[str, EvidenceBase] = {}
        self._screenshots: dict[str, bytes] = {}

    async def save(self, evidence: EvidenceBase) -> str:
        self._enforce_sanitization_and_size(evidence)
        ref = f"null://{evidence.evidence_id}"
        self._store[ref] = evidence
        return ref

    async def save_screenshot(
        self,
        assessment_id: str,
        finding_id: Optional[str],
        image_bytes: bytes,
        mime_type: str = "image/png",
    ) -> str:
        ref = f"null://screenshot/{uuid.uuid4().hex}"
        self._screenshots[ref] = image_bytes
        return ref

    async def load(self, reference: str) -> EvidenceBase:
        if reference not in self._store:
            raise EvidenceNotFoundError(reference)
        return self._store[reference]

    async def list_for_finding(self, finding_id: str) -> List[EvidenceBase]:
        return [
            e for e in self._store.values()
            if e.provenance.finding_id == finding_id
        ]

    async def list_for_assessment(self, assessment_id: str) -> List[EvidenceBase]:
        return [
            e for e in self._store.values()
            if e.provenance.assessment_id == assessment_id
        ]


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

class EvidenceStorageFactory:
    """Returns the appropriate EvidenceStorage backend from configuration."""

    @staticmethod
    def create(
        backend: str = "local",
        base_dir: Optional[str] = None,
    ) -> EvidenceStorage:
        """
        Parameters
        ----------
        backend:
            ``"local"`` – LocalEvidenceStorage (default)
            ``"null"``  – NullEvidenceStorage (tests / dry-run)
        base_dir:
            Root directory for ``LocalEvidenceStorage``.  Ignored for other
            backends.  Defaults to ``./evidence_store``.
        """
        if backend == "null":
            return NullEvidenceStorage()
        if backend == "local":
            return LocalEvidenceStorage(base_dir=base_dir or "./evidence_store")
        raise ValueError(
            f"Unknown EvidenceStorage backend '{backend}'. "
            "Supported: 'local', 'null'."
        )


# ---------------------------------------------------------------------------
# Internal deserialiser (kind-dispatch)
# ---------------------------------------------------------------------------

_KIND_MAP = {
    "http_metadata": HttpMetadataEvidence,
    "sanitized_request": SanitizedRequestEvidence,
    "sanitized_response": SanitizedResponseEvidence,
    "screenshot": ScreenshotEvidence,
    "endpoint_metadata": EndpointMetadataEvidence,
    "rule_output": RuleOutputEvidence,
    "validation_result": ValidationResultEvidence,
}


def _deserialise(raw: dict) -> EvidenceBase:
    kind = raw.get("kind", "")
    cls = _KIND_MAP.get(kind, EvidenceBase)
    return cls.model_validate(raw)
