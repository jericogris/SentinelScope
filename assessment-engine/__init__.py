"""
SentinelScope Assessment Engine
Modular, non-destructive security evaluation and validation engine.
"""

from assessment_engine.core.scope_guard import ScopeGuard
from assessment_engine.orchestrator import AssessmentOrchestrator

__all__ = ["ScopeGuard", "AssessmentOrchestrator"]
