"""Pruebas unitarias para app/agent/tools/ y app/agent/llm/."""

import httpx
import pytest

from app.agent import (
    AgentLLMError,
    GeminiLLMAdapter,
    HeuristicLLMAdapter,
    OllamaLLMAdapter,
    REACT_SYSTEM_PROMPT,
    SecurityToolRegistry,
    SessionMemory,
    build_parameter_prompt,
    create_llm_adapter,
)
from app.agent.llm import parse_agent_decision_json
from app.config import Settings
from app.core import AsyncSecurityHttpClient, BaselineCollector
from app.models import EndpointDefinition, HttpMethod, ParameterDefinition, ParameterLocation

pytestmark = pytest.mark.unit


def test_parse_agent_decision_json_handles_fences_and_errors() -> None:
    """Limpia bloques markdown opcionales y rechaza JSON malformado."""
    decision = parse_agent_decision_json(
        '```json\n{"thought": "T1", "tool_name": "test_sqli_error", "tool_args": {}, "done": false}\n```'
    )
    assert decision.tool_name == "test_sqli_error"

    with pytest.raises(AgentLLMError):
        parse_agent_decision_json("respuesta sin json")

    with pytest.raises(AgentLLMError, match="GEMINI_API_KEY"):
        GeminiLLMAdapter(api_key="")


async def test_ollama_and_heuristic_adapters() -> None:
    """Valida adaptador Ollama vía MockTransport y fábrica heurística."""
    def ollama_handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "message": {
                    "content": '{"thought": "Probar XSS", "tool_name": "test_xss_contextual", "tool_args": {}, "done": false}'
                }
            },
        )

    ollama = OllamaLLMAdapter(transport=httpx.MockTransport(ollama_handler))
    dec = await ollama.decide_next_action(REACT_SYSTEM_PROMPT, "prompt", [])
    assert dec.tool_name == "test_xss_contextual"

    heur = create_llm_adapter(Settings(llm_provider="heuristic"))
    assert isinstance(heur, HeuristicLLMAdapter)
    dec_h = await heur.decide_next_action(REACT_SYSTEM_PROMPT, "Tipo: integer", [])
    assert dec_h.tool_name == "test_sqli_error"


async def test_tool_registry_enforces_guardrails_and_updates_memory() -> None:
    """Bloquea payloads peligrosos, registra WAF y guarda hallazgos en SessionMemory."""
    ep = EndpointDefinition(
        path="/api/search",
        method=HttpMethod.GET,
        parameters=[ParameterDefinition(name="q", location=ParameterLocation.QUERY, data_type="string")],
    )
    param = ep.parameters[0]

    def handler(request: httpx.Request) -> httpx.Response:
        q = request.url.params.get("q", "")
        if "WAF_TRIGGER" in q:
            return httpx.Response(403, text="mod_security block")
        if "'" in q:
            return httpx.Response(500, text="You have an error in your SQL syntax")
        return httpx.Response(200, json={"items": []})

    mem = SessionMemory("scan-reg")
    async with AsyncSecurityHttpClient(transport=httpx.MockTransport(handler)) as client:
        base = await BaselineCollector(client).collect_endpoint_baseline(ep, "http://app.local", samples=1)
        prompt = build_parameter_prompt(ep, param, base, mem, [])
        assert "GET /api/search" in prompt

        registry = SecurityToolRegistry(client, mem)
        blocked = await registry.execute(
            "send_custom_sqli_probe", {"payload": "'; DROP TABLE users;--"},
            ep, param, "http://app.local", base
        )
        assert "BLOQUEADO POR GUARDRAIL" in blocked.observation

        waf_res = await registry.execute(
            "send_custom_sqli_probe", {"payload": "WAF_TRIGGER"},
            ep, param, "http://app.local", base
        )
        assert "WAF" in waf_res.observation
        assert mem.waf_active is True

        sqli_res = await registry.execute("test_sqli_error", {}, ep, param, "http://app.local", base)
        assert sqli_res.vulnerable_found is True
        assert mem.detected_dbms == "MySQL"
        assert len(mem.findings) == 1
