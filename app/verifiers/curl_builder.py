"""Generador de comandos curl reproducibles a partir de PreparedHttpRequest."""

import json
import shlex
from typing import List
from urllib.parse import urlencode

from app.core import PreparedHttpRequest


def build_reproduction_curl(
    request: PreparedHttpRequest, redact_auth: bool = False
) -> str:
    """Construye un comando curl reproducible con escape seguro de payloads."""
    url = request.url
    if request.query_params:
        separator = "&" if "?" in url else "?"
        url = f"{url}{separator}{urlencode(request.query_params, doseq=True)}"

    parts: List[str] = ["curl", "-X", request.method.value, shlex.quote(url)]

    has_content_type = any(k.lower() == "content-type" for k in request.headers)
    for key, value in request.headers.items():
        header_val = "<REDACTED>" if redact_auth and key.lower() in {"authorization", "x-api-key"} else value
        parts.extend(["-H", shlex.quote(f"{key}: {header_val}")])

    if request.cookies:
        cookie_str = "; ".join(f"{k}={v}" for k, v in request.cookies.items())
        parts.extend(["-b", shlex.quote(cookie_str)])

    if request.json_body is not None:
        if not has_content_type:
            parts.extend(["-H", shlex.quote("Content-Type: application/json")])
        parts.extend(["-d", shlex.quote(json.dumps(request.json_body, ensure_ascii=False))])
    elif request.form_body is not None:
        parts.extend(["-d", shlex.quote(urlencode(request.form_body, doseq=True))])

    return " ".join(parts)
