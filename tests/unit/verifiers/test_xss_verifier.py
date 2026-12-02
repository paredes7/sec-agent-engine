"""Pruebas unitarias para app/verifiers/xss/."""

import json
from typing import Dict, Optional

import httpx
import pytest

from app.core import AsyncSecurityHttpClient, BaselineCollector
from app.models import (
    ConfidenceLevel,
    EndpointDefinition,
    HttpMethod,
    ParameterDefinition,
    ParameterLocation,
    VulnerabilityType,
)
from app.verifiers import CrossSiteScriptingVerifier
from app.verifiers.xss import (
    DomExecutionResult,
    XssSyntaxContext,
    analyze_reflection_context,
)

pytestmark = pytest.mark.unit


class _FakeDomRunner:
    """Doble de prueba para simular Playwright en memoria."""

    def __init__(self, executed: bool = True, csp_blocked: bool = False) -> None:
        self._executed = executed
        self._csp_blocked = csp_blocked

    async def verify_url(
        self, url: str, token: str, headers: Optional[Dict[str, str]] = None
    ) -> DomExecutionResult:
        if self._csp_blocked:
            return DomExecutionResult(
                executed=False,
                csp_blocked=True,
                console_errors=["Refused to execute inline script because of Content Security Policy"],
            )
        if self._executed:
            return DomExecutionResult(executed=True, evidence=f"JS dialog ejecutado: {token}")
        return DomExecutionResult(executed=False)


def test_context_analyzer_distinguishes_html_attr_js_textarea_and_json() -> None:
    """Clasifica correctamente cada contexto sintáctico y evita falsos positivos."""
    canary = "secagnt1122"
    probe = f"{canary}<>\"'()/:"

    res_body = analyze_reflection_context(f"<div>{probe}</div>", "text/html", canary)
    assert res_body.context == XssSyntaxContext.HTML_BODY
    assert res_body.is_potentially_exploitable is True

    # Aunque '<' y '>' se eliminen, en atributo con '"' sobreviviente sigue siendo explotable
    res_attr = analyze_reflection_context(f'<input value="{canary}"\'()/:">', "text/html", canary)
    assert res_attr.context == XssSyntaxContext.HTML_ATTRIBUTE_DOUBLE
    assert res_attr.is_potentially_exploitable is True

    res_js = analyze_reflection_context(f'<script>const x = "{probe}";</script>', "text/html", canary)
    assert res_js.context == XssSyntaxContext.JS_STRING_DOUBLE
    assert res_js.is_potentially_exploitable is True

    res_textarea = analyze_reflection_context(f"<textarea>{probe}</textarea>", "text/html", canary)
    assert res_textarea.context == XssSyntaxContext.NON_EXECUTABLE_TAG
    assert res_textarea.is_potentially_exploitable is False

    res_json = analyze_reflection_context(f'{{"msg": "{probe}"}}', "application/json", canary)
    assert res_json.context == XssSyntaxContext.JSON_API
    assert res_json.is_potentially_exploitable is False


async def test_xss_verifier_confirms_attribute_xss_and_respects_csp() -> None:
    """Confirma XSS en atributo sin '< >' y descarta si CSP bloquea la ejecución."""
    ep = EndpointDefinition(
        path="/profile",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="name", location=ParameterLocation.QUERY, data_type="string")],
    )

    def handler(request: httpx.Request) -> httpx.Response:
        filtered = request.url.params.get("name", "").replace("<", "").replace(">", "")
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text=f'<input value="{filtered}">')

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(handler)) as client:
        base = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=1)
        out_ok = await CrossSiteScriptingVerifier(client, dom_runner=_FakeDomRunner(executed=True)).verify_parameter(
            ep, ep.parameters[0], "http://app.local", base
        )
        out_csp = await CrossSiteScriptingVerifier(
            client, dom_runner=_FakeDomRunner(executed=False, csp_blocked=True)
        ).verify_parameter(ep, ep.parameters[0], "http://app.local", base)

    assert out_ok.vulnerable is True
    assert out_ok.finding is not None
    assert out_ok.finding.confidence.level == ConfidenceLevel.CONFIRMED
    assert out_ok.finding.evidence.details["context"] == "html_attr_double"
    assert out_csp.vulnerable is False
    assert "CSP" in out_csp.notes


async def test_xss_verifier_detects_stored_xss_across_post_and_get_sinks() -> None:
    """Valida Stored XSS escribiendo en POST y comprobando ejecución en el GET asociado."""
    stored_items: list[str] = []
    ep_post = EndpointDefinition(
        path="/api/comments",
        method=HttpMethod.POST,
        parameters=[ParameterDefinition(name="content", location=ParameterLocation.BODY, data_type="string")],
        stored_sink_targets=["GET /api/comments"],
    )
    ep_get = EndpointDefinition(path="/api/comments", method=HttpMethod.GET)

    def handler(request: httpx.Request) -> httpx.Response:
        if request.method == "POST":
            data = json.loads(request.content)
            stored_items.append(data.get("content", ""))
            return httpx.Response(201, json={"saved": True})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, text="<ul>" + "".join(stored_items) + "</ul>")

    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(handler)) as client:
        base = await BaselineCollector(client).collect_endpoint_baseline(ep_post, "http://app.local", samples=1)
        outcome = await CrossSiteScriptingVerifier(client, dom_runner=_FakeDomRunner(executed=True)).verify_parameter(
            ep_post,
            ep_post.parameters[0],
            "http://app.local",
            base,
            sink_endpoints={"GET /api/comments": ep_get},
        )

    assert outcome.vulnerable is True
    assert outcome.finding is not None
    assert outcome.finding.vulnerability_type == VulnerabilityType.XSS_STORED
    assert outcome.finding.cwe_id == "CWE-79"
    assert outcome.finding.confidence.level == ConfidenceLevel.CONFIRMED


async def test_xss_verifier_skips_numeric_parameters() -> None:
    """Omite parámetros numéricos/booleanos sin enviar sondas XSS innecesarias."""
    ep = EndpointDefinition(
        path="/api/orders/{id}",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="id", location=ParameterLocation.PATH, data_type="integer", required=True)],
    )
    async with AsyncSecurityHttpClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, text="ok"))
    ) as client:
        base = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=1)
        outcome = await CrossSiteScriptingVerifier(client).verify_parameter(ep, ep.parameters[0], "http://app.local", base)

    assert outcome.vulnerable is False
    assert outcome.probes_sent == 0
