"""
Vulnerability Taxonomy Models
Defines OWASPCategory, SecurityRuleMapping, ASVSControl, and versioned taxonomy schema.
"""
from typing import Optional, Dict, Any, List, Union
from enum import Enum
from pydantic import BaseModel, Field, ConfigDict, model_validator

from shared.enums import SeverityLevel, FindingConfidence


class OWASPCategory(str, Enum):
    """
    Standard OWASP Top 10 Classification Categories.
    Primary classification system for SentinelScope vulnerability findings.
    """
    A01_BROKEN_ACCESS_CONTROL = "A01:2021-Broken Access Control"
    A02_CRYPTOGRAPHIC_FAILURES = "A02:2021-Cryptographic Failures"
    A03_INJECTION = "A03:2021-Injection"
    A04_INSECURE_DESIGN = "A04:2021-Insecure Design"
    A05_SECURITY_MISCONFIGURATION = "A05:2021-Security Misconfiguration"
    A06_VULNERABLE_OUTDATED_COMPONENTS = "A06:2021-Vulnerable and Outdated Components"
    A07_IDENTIFICATION_AUTH_FAILURES = "A07:2021-Identification and Authentication Failures"
    A08_SOFTWARE_DATA_INTEGRITY_FAILURES = "A08:2021-Software and Data Integrity Failures"
    A09_SECURITY_LOGGING_FAILURES = "A09:2021-Security Logging and Monitoring Failures"
    A10_SSRF = "A10:2021-Server-Side Request Forgery"

    @property
    def code(self) -> str:
        """Returns the category code (e.g. 'A01', 'A05')."""
        return self.value.split(":")[0]

    @property
    def title(self) -> str:
        """Returns the human-friendly category title without the code."""
        parts = self.value.split("-", 1)
        return parts[1] if len(parts) > 1 else self.value

    @property
    def year(self) -> str:
        """Returns the release year (e.g. '2021')."""
        val = self.value.split(":")[1] if ":" in self.value else ""
        return val.split("-")[0] if "-" in val else "2021"

    @classmethod
    def from_code(cls, code: str) -> "OWASPCategory":
        """
        Resolves an OWASP category enum from a code like 'A01', 'A1', 'a01', or 'A01:2021'.
        """
        clean = code.strip().upper()
        if not clean.startswith("A"):
            clean = f"A{clean}"
        if len(clean) == 2 and clean[1].isdigit():
            clean = f"A0{clean[1]}"

        # Match exact code prefix
        for member in cls:
            prefix = member.value.split(":")[0]
            if clean.startswith(prefix) or prefix.startswith(clean[:3]):
                return member

        for member in cls:
            if member.value.upper() == clean or member.name.upper() == clean:
                return member

        raise ValueError(f"Unknown OWASP category code: '{code}'")

    @classmethod
    def list_all_codes(cls) -> List[str]:
        """Returns ordered list of all 10 OWASP category codes ['A01', ..., 'A10']."""
        return [f"A{i:02d}" for i in range(1, 11)]

    @classmethod
    def _missing_(cls, value):
        if isinstance(value, str):
            val_clean = value.strip().upper()
            for member in cls:
                if member.value.upper() == val_clean or member.name.upper() == val_clean:
                    return member
                if val_clean.startswith(member.value.split(":")[0]):
                    return member
                if val_clean in member.value.upper():
                    return member
        return super()._missing_(value)


class ASVSControl(BaseModel):
    """
    Standard OWASP Application Security Verification Standard (ASVS) Control.
    Mapped strictly to authentic ASVS v4.0.3 items (no invented mappings).
    """
    model_config = ConfigDict(frozen=True)

    chapter_id: str  # e.g. "V14", "V9", "V3", "V4", "V7"
    chapter_name: str  # e.g. "Configuration", "Communications", "Session Management"
    item_id: str  # e.g. "V14.4.1", "V9.1.2", "V3.4.1"
    title: str
    description: str
    level: int = 1  # ASVS Verification Level: 1, 2, or 3

    @property
    def requirement_id(self) -> str:
        """Alias for item_id (e.g. 'V14.4.1')."""
        return self.item_id

    @property
    def chapter(self) -> str:
        """Alias for chapter_id (e.g. 'V14')."""
        return self.chapter_id


class SecurityRuleMapping(BaseModel):
    """
    Taxonomy mapping connecting a SentinelScope security rule to
    OWASP Top 10 categories, OWASP ASVS verification controls, and CWE identifiers.
    """
    rule_id: str
    name: str = ""
    owasp_category: OWASPCategory
    owasp_code: str = ""
    asvs_control: Optional[str] = None  # e.g. "V14.4.1"
    asvs_details: Optional[ASVSControl] = None
    cwe_id: Optional[Union[str, int]] = None  # e.g. "CWE-693" or 693
    default_severity: SeverityLevel = SeverityLevel.LOW
    default_confidence: FindingConfidence = FindingConfidence.HIGH
    description: str = ""
    remediation_guidance: str = ""
    version: str = "2021.1"

    @property
    def remediation(self) -> str:
        """Alias for remediation_guidance."""
        return self.remediation_guidance


class TaxonomyCategory(BaseModel):
    """Represents an OWASP category loaded from a versioned configuration file."""
    code: str
    id: Optional[str] = None
    name: str
    title: Optional[str] = None
    year: Optional[str] = None
    description: str = ""
    cwe_examples: List[Union[str, int]] = Field(default_factory=list)

    @model_validator(mode="before")
    @classmethod
    def set_defaults(cls, data: Any) -> Any:
        if isinstance(data, dict):
            if not data.get("id") and data.get("code"):
                data["id"] = data["code"]
            if not data.get("title") and data.get("name"):
                name = data["name"]
                data["title"] = name.split("-", 1)[1] if "-" in name else name
        return data


class TaxonomyVersionConfig(BaseModel):
    """Schema for a versioned OWASP taxonomy configuration file."""
    taxonomy_version: str = "2021"
    name: str = ""
    owasp_standard: str = "OWASP Top 10"
    asvs_version: str = "4.0.3"
    categories: List[TaxonomyCategory] = Field(default_factory=list)
    asvs_controls: Dict[str, ASVSControl] = Field(default_factory=dict)
    rule_mappings: Dict[str, Dict[str, Any]] = Field(default_factory=dict)

    @property
    def version(self) -> str:
        return self.taxonomy_version

    @model_validator(mode="before")
    @classmethod
    def normalize_fields(cls, data: Any) -> Any:
        if isinstance(data, dict):
            # Support version alias
            if "version" in data and "taxonomy_version" not in data:
                data["taxonomy_version"] = data["version"]

            # If asvs_controls is a list, convert to dict keyed by item_id/requirement_id
            if isinstance(data.get("asvs_controls"), list):
                ctrls_dict = {}
                for item in data["asvs_controls"]:
                    cid = item.get("item_id") or item.get("requirement_id") or item.get("id")
                    if cid:
                        ctrls_dict[cid] = item
                data["asvs_controls"] = ctrls_dict

            # If rule_mappings is a list, convert to dict keyed by rule_id
            if isinstance(data.get("rule_mappings"), list):
                mappings_dict = {}
                for item in data["rule_mappings"]:
                    rid = item.get("rule_id")
                    if rid:
                        mappings_dict[rid] = item
                data["rule_mappings"] = mappings_dict
        return data
