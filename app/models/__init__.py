"""Modelos de dominio y contratos de datos Pydantic."""

from app.models.agent import AgentDecision, ReActStep, ScanSummary
from app.models.api import (
    HealthResponse,
    ScanCreateRequest,
    ScanCreateResponse,
    ScanJobRecord,
    ScanJobState,
    ScanStatusResponse,
)
from app.models.baseline import BaselineMetrics, HttpResponseSnapshot, WafStatus
from app.models.context import (
    ApiContextSpec,
    AuthDependency,
    DependencyEdge,
    EndpointDefinition,
    ParameterDefinition,
)
from app.models.enums import AuthType, HttpMethod, ParameterLocation, SourceFormat
from app.models.findings import (
    AffectedParameter,
    ConfidenceLevel,
    ConfidenceScore,
    SeverityLevel,
    VerificationEvidence,
    VerificationOutcome,
    VulnerabilityFinding,
    VulnerabilityType,
)

__all__ = [
    "AffectedParameter",
    "AgentDecision",
    "ApiContextSpec",
    "AuthDependency",
    "AuthType",
    "BaselineMetrics",
    "ConfidenceLevel",
    "ConfidenceScore",
    "DependencyEdge",
    "EndpointDefinition",
    "HealthResponse",
    "HttpMethod",
    "HttpResponseSnapshot",
    "ParameterDefinition",
    "ParameterLocation",
    "ReActStep",
    "ScanCreateRequest",
    "ScanCreateResponse",
    "ScanJobRecord",
    "ScanJobState",
    "ScanStatusResponse",
    "ScanSummary",
    "SeverityLevel",
    "SourceFormat",
    "VerificationEvidence",
    "VerificationOutcome",
    "VulnerabilityFinding",
    "VulnerabilityType",
    "WafStatus",
]
