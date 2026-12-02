"""Pruebas unitarias para los modelos del Módulo 4 en app/models/agent/."""

import pytest

from app.models import AgentDecision, ReActStep, ScanSummary

pytestmark = pytest.mark.unit


def test_agent_decision_react_step_and_scan_summary() -> None:
    """Valida modelos de decisión ReAct, trazabilidad y resumen final."""
    decision = AgentDecision(
        thought="Evaluar SQLi en parámetro de búsqueda",
        tool_name="test_sqli_error",
        tool_args={},
        done=False,
    )
    step = ReActStep(
        step_number=1,
        operation_key="GET /api/search",
        parameter_name="q",
        thought=decision.thought,
        tool_name=decision.tool_name,
        tool_args=decision.tool_args,
        observation="VULNERABLE (PostgreSQL)",
        vulnerable_found=True,
    )
    summary = ScanSummary(
        scan_id="scan-123",
        target_url="http://localhost:3000",
        api_title="Test API",
        endpoints_analyzed=1,
        parameters_tested=1,
        total_probes_sent=2,
        detected_dbms="PostgreSQL",
        reasoning_trace=[step],
    )

    assert summary.scan_id == "scan-123"
    assert summary.detected_dbms == "PostgreSQL"
    assert summary.reasoning_trace[0].vulnerable_found is True
