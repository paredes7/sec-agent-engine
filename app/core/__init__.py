"""Módulo 2: Motor HTTP asíncrono, calibración de línea base y detección de WAF."""

from app.core.baseline_collector import (
    BaselineCollector,
    build_benign_param_values,
    generate_benign_value,
)
from app.core.body_normalizer import compute_body_hash, normalize_response_body
from app.core.exceptions import CoreModuleError, HttpTransportError, RequestBuildError
from app.core.http_client import AsyncSecurityHttpClient, HttpExecutionResult
from app.core.request_builder import PreparedHttpRequest, build_http_request
from app.core.waf_detector import WafDetector, compute_backoff_delay

__all__ = [
    "AsyncSecurityHttpClient",
    "BaselineCollector",
    "CoreModuleError",
    "HttpExecutionResult",
    "HttpTransportError",
    "PreparedHttpRequest",
    "RequestBuildError",
    "WafDetector",
    "build_benign_param_values",
    "build_http_request",
    "compute_backoff_delay",
    "compute_body_hash",
    "generate_benign_value",
    "normalize_response_body",
]
