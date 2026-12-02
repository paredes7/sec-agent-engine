"""Cliente HTTP asíncrono resiliente basado en HTTPX con control WAF y latencia."""

import asyncio
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

import httpx

from app.core.exceptions import HttpTransportError
from app.core.request_builder import PreparedHttpRequest, build_http_request
from app.core.waf_detector import WafDetector
from app.models import EndpointDefinition, HttpResponseSnapshot, WafStatus


@dataclass(slots=True)
class HttpExecutionResult:
    """Resultado de ejecutar una petición HTTP junto con su análisis WAF."""

    snapshot: HttpResponseSnapshot
    waf_status: WafStatus


class AsyncSecurityHttpClient:
    """Wrapper asíncrono sobre httpx.AsyncClient con semáforos, métricas y backoff."""

    def __init__(
        self,
        timeout_seconds: float = 10.0,
        max_concurrency: int = 5,
        max_retries: int = 2,
        verify_ssl: bool = False,
        respect_waf_backoff: bool = True,
        waf_detector: Optional[WafDetector] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self._timeout = timeout_seconds
        self._semaphore = asyncio.Semaphore(max(1, max_concurrency))
        self._max_retries = max(0, max_retries)
        self._verify_ssl = verify_ssl
        self._respect_waf_backoff = respect_waf_backoff
        self._waf_detector = waf_detector or WafDetector()
        self._transport = transport
        self._auth_headers: Dict[str, str] = {}
        self._client: Optional[httpx.AsyncClient] = None

    async def __aenter__(self) -> "AsyncSecurityHttpClient":
        """Inicializa el pool de conexiones HTTPX al entrar en el contexto asíncrono."""
        self._client = httpx.AsyncClient(
            timeout=self._timeout,
            verify=self._verify_ssl,
            follow_redirects=True,
            transport=self._transport,
        )
        return self

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        """Cierra limpiamente las sesiones abiertas de HTTPX."""
        await self.aclose()

    async def aclose(self) -> None:
        """Cierra explícitamente el cliente subyacente si está abierto."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    def set_auth_headers(self, headers: Dict[str, str]) -> None:
        """Configura cabeceras de sesión (ej. Authorization: Bearer ...) para futuras peticiones."""
        self._auth_headers = dict(headers)

    def clear_auth_headers(self) -> None:
        """Limpia las cabeceras de autenticación almacenadas."""
        self._auth_headers.clear()

    async def send_endpoint(
        self,
        endpoint: EndpointDefinition,
        base_url: str,
        param_values: Optional[Dict[str, Any]] = None,
        extra_headers: Optional[Dict[str, str]] = None,
        include_auth: Optional[bool] = None,
    ) -> HttpExecutionResult:
        """Construye y ejecuta una petición HTTP para un EndpointDefinition."""
        use_auth = endpoint.auth_required if include_auth is None else include_auth
        auth_headers = self._auth_headers if use_auth else None
        prepared = build_http_request(
            endpoint=endpoint,
            base_url=base_url,
            param_values=param_values,
            auth_headers=auth_headers,
            extra_headers=extra_headers,
        )
        return await self.send_prepared(prepared)

    async def send_prepared(self, request: PreparedHttpRequest) -> HttpExecutionResult:
        """Despacha una PreparedHttpRequest midiendo latencia y aplicando backoff ante 429."""
        if self._client is None:
            raise HttpTransportError(
                "AsyncSecurityHttpClient debe usarse dentro de un bloque 'async with'."
            )

        last_error: Optional[Exception] = None
        for attempt in range(self._max_retries + 1):
            try:
                result = await self._dispatch_once(request)
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_error = exc
                if attempt >= self._max_retries:
                    raise HttpTransportError(
                        f"Fallo de red ejecutando '{request.method.value} {request.url}': {exc}"
                    ) from exc
                await asyncio.sleep(0.25 * (attempt + 1))
                continue

            if result.waf_status.rate_limited and attempt < self._max_retries:
                if self._respect_waf_backoff and result.waf_status.recommended_delay_seconds > 0:
                    await asyncio.sleep(result.waf_status.recommended_delay_seconds)
                continue

            return result

        raise HttpTransportError(f"Error inesperado al ejecutar petición: {last_error}")

    async def _dispatch_once(self, request: PreparedHttpRequest) -> HttpExecutionResult:
        """Ejecuta una única petición HTTP controlada por semáforo."""
        assert self._client is not None
        async with self._semaphore:
            start = time.perf_counter()
            response = await self._client.request(
                method=request.method.value,
                url=request.url,
                params=request.query_params or None,
                headers=request.headers or None,
                cookies=request.cookies or None,
                json=request.json_body,
                data=request.form_body,
            )
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 3)

        body_text = response.text
        snapshot = HttpResponseSnapshot(
            url=str(response.url),
            method=request.method,
            status_code=response.status_code,
            latency_ms=elapsed_ms,
            headers=dict(response.headers),
            body_text=body_text,
            body_length=len(response.content),
            content_type=response.headers.get("content-type", ""),
        )
        waf_status = self._waf_detector.inspect(snapshot)
        return HttpExecutionResult(snapshot=snapshot, waf_status=waf_status)
