"""
Vulnerability Taxonomy Manager
Loads versioned OWASP/ASVS configuration files and provides rule mapping resolution.
"""
from typing import Dict, Optional, List, Any
import os
import json
import logging

from shared.enums import SeverityLevel, FindingConfidence
from shared.taxonomy.models import (
    OWASPCategory,
    SecurityRuleMapping,
    ASVSControl,
    TaxonomyCategory,
    TaxonomyVersionConfig,
)

logger = logging.getLogger("sentinelscope.taxonomy")

TAXONOMY_DIR = os.path.dirname(os.path.abspath(__file__))
DEFAULT_VERSIONS_DIR = os.path.join(TAXONOMY_DIR, "versions")


class TaxonomyManager:
    """
    Manages versioned vulnerability taxonomies and maps security rules to
    OWASP Top 10 categories, OWASP ASVS verification requirements, and CWEs.
    """

    def __init__(self, version: str = "2021", config_dir: Optional[str] = None):
        self.config_dir = config_dir or DEFAULT_VERSIONS_DIR
        self.active_version = version
        self.categories: Dict[str, TaxonomyCategory] = {}
        self.asvs_controls: Dict[str, ASVSControl] = {}
        self.rule_mappings: Dict[str, SecurityRuleMapping] = {}
        self.raw_config: Optional[TaxonomyVersionConfig] = None

        self.load_version(version)

    @property
    def current_version(self) -> str:
        """Returns the currently active taxonomy version."""
        return self.active_version

    def list_available_versions(self) -> List[str]:
        """Discovers available taxonomy versions in the configurations directory."""
        versions = []
        if os.path.isdir(self.config_dir):
            for fname in os.listdir(self.config_dir):
                if fname.startswith("owasp_") and fname.endswith(".json"):
                    ver = fname[len("owasp_"):-len(".json")]
                    versions.append(ver)
        return versions or [self.active_version]

    def load_version(self, version: str) -> None:
        """Loads taxonomy mappings from a versioned configuration file (e.g. '2021')."""
        filename = f"owasp_{version}.json"
        filepath = os.path.join(self.config_dir, filename)

        if not os.path.isfile(filepath):
            raise FileNotFoundError(
                f"Taxonomy version configuration not found: {filepath}. "
                f"Available versions can be placed in {self.config_dir}"
            )

        with open(filepath, "r", encoding="utf-8") as f:
            data = json.load(f)

        config = TaxonomyVersionConfig.model_validate(data)
        self.raw_config = config
        self.active_version = version

        # 1. Load Categories
        self.categories = {c.code: c for c in config.categories}

        # 2. Load ASVS Controls
        self.asvs_controls = config.asvs_controls

        # 3. Load Rule Mappings
        self.rule_mappings = {}
        for r_id, r_data in config.rule_mappings.items():
            owasp_code = r_data.get("owasp_code") or r_data.get("owasp_category", "A05")
            if isinstance(owasp_code, str) and ":" in owasp_code:
                owasp_code = owasp_code.split(":")[0]
            owasp_cat = OWASPCategory.from_code(str(owasp_code))
            asvs_id = r_data.get("asvs_control")
            asvs_obj = self.asvs_controls.get(asvs_id) if asvs_id else None

            mapping = SecurityRuleMapping(
                rule_id=r_id,
                name=r_data.get("name", ""),
                owasp_category=owasp_cat,
                owasp_code=owasp_code,
                asvs_control=asvs_id,
                asvs_details=asvs_obj,
                cwe_id=r_data.get("cwe_id"),
                default_severity=SeverityLevel(r_data.get("default_severity", SeverityLevel.LOW.value)),
                default_confidence=FindingConfidence(r_data.get("default_confidence", FindingConfidence.HIGH.value)),
                description=r_data.get("description", ""),
                remediation_guidance=r_data.get("remediation") or r_data.get("remediation_guidance", ""),
                version=config.taxonomy_version,
            )
            self.rule_mappings[r_id] = mapping

        logger.info(
            f"Loaded OWASP taxonomy version {config.taxonomy_version} "
            f"({len(self.categories)} categories, {len(self.asvs_controls)} ASVS controls, "
            f"{len(self.rule_mappings)} rule mappings)."
        )

    def get_mapping(self, rule_id: str) -> Optional[SecurityRuleMapping]:
        """Retrieves taxonomy mapping for a specific rule ID."""
        return self.rule_mappings.get(rule_id)

    def get_rule_mapping(self, rule_id: str) -> Optional[SecurityRuleMapping]:
        """Alias for get_mapping."""
        return self.get_mapping(rule_id)

    def get_mappings_by_owasp(self, owasp_code: str) -> List[SecurityRuleMapping]:
        """Retrieves all rule mappings associated with an OWASP category code (e.g. 'A05')."""
        clean = owasp_code.strip().upper()
        if not clean.startswith("A"):
            clean = f"A{clean}"
        if len(clean) == 2 and clean[1].isdigit():
            clean = f"A0{clean[1]}"

        results = []
        for m in self.rule_mappings.values():
            if m.owasp_code.upper().startswith(clean) or m.owasp_category.value.upper().startswith(clean):
                results.append(m)
        return results

    def get_asvs_control(self, control_id: str) -> Optional[ASVSControl]:
        """Retrieves details of an authentic ASVS control requirement."""
        return self.asvs_controls.get(control_id)

    def get_asvs_controls(self) -> List[ASVSControl]:
        """Returns all configured authentic ASVS controls."""
        return list(self.asvs_controls.values())

    def get_category_by_code(self, code: str) -> Optional[TaxonomyCategory]:
        """Retrieves category details by short code (e.g. 'A01')."""
        clean = code.strip().upper()
        if not clean.startswith("A"):
            clean = f"A{clean}"
        if len(clean) == 2 and clean[1].isdigit():
            clean = f"A0{clean[1]}"
        return self.categories.get(clean)

    def get_category(self, code: str) -> Optional[TaxonomyCategory]:
        """Alias for get_category_by_code."""
        return self.get_category_by_code(code)

    def list_categories(self) -> List[TaxonomyCategory]:
        """Returns all categories defined in the active taxonomy."""
        return list(self.categories.values())

    def get_categories(self) -> List[TaxonomyCategory]:
        """Alias for list_categories."""
        return self.list_categories()

    def list_rule_mappings(self) -> List[SecurityRuleMapping]:
        """Returns all rule mappings defined in the active taxonomy."""
        return list(self.rule_mappings.values())

    def enrich_finding(self, finding: Any) -> Any:
        """
        Enriches a candidate finding or finding dictionary with:
        - OWASP category
        - rule ID
        - ASVS control
        - description
        - affected endpoint
        - severity
        - confidence
        - remediation
        """
        rule_id = getattr(finding, "rule_id", None) or (finding.get("rule_id") if isinstance(finding, dict) else None)
        if not rule_id:
            return finding

        mapping = self.get_mapping(rule_id)
        if not mapping:
            return finding

        if isinstance(finding, dict):
            finding.setdefault("owasp_category", mapping.owasp_category.value)
            finding.setdefault("category", mapping.owasp_category.value)
            finding.setdefault("asvs_control", mapping.asvs_control)
            if not finding.get("remediation"):
                finding["remediation"] = mapping.remediation_guidance
            if not finding.get("remediation_advice"):
                finding["remediation_advice"] = mapping.remediation_guidance
        else:
            if hasattr(finding, "owasp_category") and not getattr(finding, "owasp_category"):
                finding.owasp_category = mapping.owasp_category
            if hasattr(finding, "asvs_control") and not getattr(finding, "asvs_control"):
                finding.asvs_control = mapping.asvs_control
            if hasattr(finding, "remediation_advice") and not getattr(finding, "remediation_advice"):
                finding.remediation_advice = mapping.remediation_guidance
            if hasattr(finding, "remediation") and not getattr(finding, "remediation"):
                finding.remediation = mapping.remediation_guidance

        return finding


# Default global taxonomy instance
default_taxonomy = TaxonomyManager(version="2021")


def get_taxonomy_manager(version: str = "2021") -> TaxonomyManager:
    """Returns the default or requested version taxonomy manager."""
    if version == "2021" or version == default_taxonomy.active_version:
        return default_taxonomy
    return TaxonomyManager(version=version)
