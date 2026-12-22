"""
Core security boundaries, evidence collection, and base analyzer abstractions.
"""
from assessment_engine.core.scope_guard import ScopeGuard, ScopeViolationError
from assessment_engine.core.evidence import EvidenceCollector
from assessment_engine.core.base_analyzer import BaseAnalyzer, CandidateFinding
from assessment_engine.core.target_scope_validator import TargetScopeValidator, TargetScopeValidationError

__all__ = [
    "ScopeGuard",
    "ScopeViolationError",
    "EvidenceCollector",
    "BaseAnalyzer",
    "CandidateFinding",
    "TargetScopeValidator",
    "TargetScopeValidationError",
]
