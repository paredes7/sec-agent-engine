"""Utilidades compartidas de sondeo seguro para verificadores SQLi."""

from typing import Tuple

from app.core import (
    AsyncSecurityHttpClient,
    HttpExecutionResult,
    build_benign_param_values,
    build_http_request,
)
from app.models import EndpointDefinition, ParameterDefinition
from app.verifiers.curl_builder import build_reproduction_curl
from app.verifiers.guardrails import validate_sqli_payload


async def send_sqli_probe(
    client: AsyncSecurityHttpClient,
    endpoint: EndpointDefinition,
    base_url: str,
    target_param: ParameterDefinition,
    payload: str,
) -> Tuple[HttpExecutionResult, str]:
    """Valida el payload con guardrails, envía la sonda y retorna resultado + curl."""
    safe_payload = validate_sqli_payload(payload)
    values = build_benign_param_values(endpoint, overrides={target_param.name: safe_payload})

    result = await client.send_endpoint(
        endpoint=endpoint,
        base_url=base_url,
        param_values=values,
    )
    auth_hint = {"Authorization": "<REDACTED>"} if endpoint.auth_required else None
    prepared = build_http_request(
        endpoint=endpoint,
        base_url=base_url,
        param_values=values,
        auth_headers=auth_hint,
    )
    curl_cmd = build_reproduction_curl(prepared, redact_auth=True)
    return result, curl_cmd
