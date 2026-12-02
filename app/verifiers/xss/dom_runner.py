"""Adaptador de navegador headless (Playwright) para validación dinámica de XSS."""

import asyncio
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Protocol

from app.verifiers.exceptions import VerifierModuleError


@dataclass(slots=True)
class DomExecutionResult:
    """Resultado observado en el motor DOM/V8 durante la carga de la URL."""

    executed: bool
    evidence: str = ""
    csp_blocked: bool = False
    console_errors: List[str] = field(default_factory=list)


class DomExecutionPort(Protocol):
    """Puerto hexagonal para desacoplar el verificador XSS del driver de navegador."""

    async def verify_url(
        self,
        url: str,
        token: str,
        headers: Optional[Dict[str, str]] = None,
    ) -> DomExecutionResult:
        """Carga la URL objetivo y comprueba si se disparó el marcador JavaScript."""
        ...


class PlaywrightDomRunner:
    """Ejecuta validación real en Chromium headless usando Playwright."""

    def __init__(self, wait_ms: int = 1200, navigation_timeout_ms: int = 8000) -> None:
        self._wait_ms = wait_ms
        self._navigation_timeout_ms = navigation_timeout_ms

    async def verify_url(
        self,
        url: str,
        token: str,
        headers: Optional[Dict[str, str]] = None,
    ) -> DomExecutionResult:
        """Abre la URL en Chromium aislado y escucha eventos dialog/CSP."""
        try:
            from playwright.async_api import async_playwright
        except ImportError as exc:
            raise VerifierModuleError("La librería 'playwright' no está instalada.") from exc

        executed = False
        evidence = ""
        csp_blocked = False
        console_errors: List[str] = []

        try:
            async with async_playwright() as p:
                browser = await p.chromium.launch(headless=True)
                context = await browser.new_context(
                    extra_http_headers=headers or {},
                    ignore_https_errors=True,
                )
                page = await context.new_page()

                async def _on_dialog(dialog: object) -> None:
                    nonlocal executed, evidence
                    msg = getattr(dialog, "message", "")
                    if token in str(msg):
                        executed = True
                        evidence = f"JS dialog ejecutado en DOM: {msg}"
                    await dialog.dismiss()  # type: ignore[attr-defined]

                def _on_console(msg: object) -> None:
                    nonlocal csp_blocked
                    text = str(getattr(msg, "text", ""))
                    msg_type = str(getattr(msg, "type", ""))
                    if msg_type == "error":
                        console_errors.append(text)
                    if "content security policy" in text.lower():
                        csp_blocked = True

                page.on("dialog", _on_dialog)
                page.on("console", _on_console)

                await page.expose_function(
                    "__sec_agent_xss",
                    lambda val: _mark_trigger(str(val)),
                )

                def _mark_trigger(val: str) -> None:
                    nonlocal executed, evidence
                    if token in val:
                        executed = True
                        evidence = f"Hook V8 ejecutado en DOM: {val}"

                await page.goto(
                    url,
                    wait_until="domcontentloaded",
                    timeout=self._navigation_timeout_ms,
                )
                await asyncio.sleep(self._wait_ms / 1000.0)
                await context.close()
                await browser.close()
        except Exception as exc:
            raise VerifierModuleError(
                f"Error ejecutando Chromium en Playwright: {exc}"
            ) from exc

        return DomExecutionResult(
            executed=executed,
            evidence=evidence,
            csp_blocked=csp_blocked,
            console_errors=console_errors,
        )
