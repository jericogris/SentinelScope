"""
RuleRegistry
Central catalog and execution engine for SecurityRules.
Supports rule registration, category/OWASP filtering, configuration overrides,
and batch evaluation.
"""
from typing import List, Dict, Type, Optional, Union
import logging

from shared.enums import (
    SeverityLevel,
    OWASPCategory,
    RuleStatus,
)
from assessment_engine.rules.base import SecurityRule
from assessment_engine.rules.models import (
    AssessmentContext,
    RuleEvaluationResult,
    RuleMetadata,
    RuleConfiguration,
)
from assessment_engine.core.base_analyzer import CandidateFinding

logger = logging.getLogger("sentinelscope.rules.registry")


class RuleRegistry:
    """
    Registry for managing and executing SecurityRule instances.
    Maintains rules independently, allowing dynamic extension and configuration.
    """

    def __init__(self):
        self._rules: Dict[str, SecurityRule] = {}

    def register(self, rule: Union[Type[SecurityRule], SecurityRule]) -> None:
        """Registers a rule instance or rule class."""
        instance = rule() if isinstance(rule, type) else rule
        if not hasattr(instance, "rule_id"):
            raise ValueError(f"Rule {instance} must define a 'rule_id' attribute.")
        self._rules[instance.rule_id] = instance
        logger.debug(f"Registered security rule: {instance.rule_id} ({instance.name})")

    def unregister(self, rule_id: str) -> None:
        """Removes a rule by rule_id."""
        if rule_id in self._rules:
            del self._rules[rule_id]

    def get_rule(self, rule_id: str) -> Optional[SecurityRule]:
        """Retrieves a rule by its unique identifier."""
        return self._rules.get(rule_id)

    def get_all_rules(self) -> List[SecurityRule]:
        """Returns all registered rules in insertion order."""
        return list(self._rules.values())

    def get_metadata_list(self) -> List[RuleMetadata]:
        """Returns metadata for all registered rules."""
        return [rule.get_metadata() for rule in self._rules.values()]

    def filter_by_category(self, category: str) -> List[SecurityRule]:
        """Filters rules by vulnerability category."""
        return [r for r in self._rules.values() if r.category.lower() == category.lower()]

    def filter_by_owasp(self, owasp_category: OWASPCategory) -> List[SecurityRule]:
        """Filters rules by OWASP Top 10 category."""
        return [r for r in self._rules.values() if r.owasp_category == owasp_category]

    def filter_by_severity(self, min_severity: SeverityLevel) -> List[SecurityRule]:
        """Filters rules matching or exceeding a minimum severity."""
        severity_order = {
            SeverityLevel.INFORMATIONAL: 0,
            SeverityLevel.LOW: 1,
            SeverityLevel.MEDIUM: 2,
            SeverityLevel.HIGH: 3,
            SeverityLevel.CRITICAL: 4,
        }
        min_weight = severity_order.get(min_severity, 0)
        return [
            r for r in self._rules.values()
            if severity_order.get(r.severity, 0) >= min_weight
        ]

    def get_enabled_rules(self, config: Optional[RuleConfiguration] = None) -> List[SecurityRule]:
        """Returns active rules according to configuration."""
        if config is None:
            return list(self._rules.values())
        return [
            r for r in self._rules.values()
            if config.is_rule_enabled(r.rule_id, r.enabled_by_default)
        ]

    def execute_all(
        self,
        context: AssessmentContext,
        config: Optional[RuleConfiguration] = None
    ) -> List[RuleEvaluationResult]:
        """
        Executes all enabled rules against the given AssessmentContext.
        Guarantees that each rule produces a RuleEvaluationResult (PASS, FAIL, NOT_APPLICABLE, or ERROR).
        Candidate findings created from FAIL results are strictly POTENTIAL_WEAKNESS.
        """
        active_rules = self.get_enabled_rules(config)
        results: List[RuleEvaluationResult] = []

        for rule in active_rules:
            # Apply runtime severity override if configured
            orig_severity = rule.severity
            if config:
                rule.severity = config.get_severity(rule.rule_id, orig_severity)

            try:
                res = rule.evaluate(context)
                results.append(res)
            except Exception as e:
                logger.exception(f"Unexpected error executing rule {rule.rule_id}: {e}")
                err_res = rule._create_result(
                    status=RuleStatus.ERROR,
                    message=f"Error evaluating rule {rule.rule_id}: {str(e)}",
                    error_detail=str(e),
                )
                results.append(err_res)
                if config and config.fail_on_error:
                    raise
            finally:
                rule.severity = orig_severity

        return results

    def execute_rule(
        self,
        rule_id: str,
        context: AssessmentContext,
        config: Optional[RuleConfiguration] = None
    ) -> Optional[RuleEvaluationResult]:
        """Executes a single rule by rule_id."""
        rule = self.get_rule(rule_id)
        if not rule:
            return None
        return rule.evaluate(context)

    @classmethod
    def create_default(cls) -> "RuleRegistry":
        """Factory method preloading all 8 builtin safe/passive rules."""
        from assessment_engine.rules.builtin import ALL_BUILTIN_RULES
        registry = cls()
        for rule_cls in ALL_BUILTIN_RULES:
            registry.register(rule_cls)
        return registry
