from pydantic import BaseModel
from typing import Dict, List

class TimeSeriesData(BaseModel):
    date: str
    count: int

class DashboardMetricsResponse(BaseModel):
    risk_overview: Dict[str, int]
    severity_distribution: Dict[str, int]
    owasp_distribution: Dict[str, int]
    validation_distribution: Dict[str, int] # confirmed vs rejected vs needs review
    remediation_distribution: Dict[str, int] # open vs resolved vs in_remediation etc
    retest_distribution: Dict[str, int] # fixed vs still_present etc
    assessment_history: List[TimeSeriesData]
