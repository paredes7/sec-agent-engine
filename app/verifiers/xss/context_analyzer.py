"""Analizador sintáctico de reflexión XSS y selección contextual de payloads."""

import re
from dataclasses import dataclass
from enum import Enum
from typing import List, Optional

from app.utils import XSS_CHAR_PROBE_SUFFIX, XSS_CONTEXT_PAYLOADS


class XssSyntaxContext(str, Enum):
    """Contexto sintáctico donde aterriza la entrada reflejada."""

    HTML_BODY = "html_body"
    HTML_ATTRIBUTE_DOUBLE = "html_attr_double"
    HTML_ATTRIBUTE_SINGLE = "html_attr_single"
    JS_STRING_DOUBLE = "js_string_double"
    JS_STRING_SINGLE = "js_string_single"
    URL_HREF = "url_href"
    NON_EXECUTABLE_TAG = "non_executable_tag"
    JSON_API = "json_api"


@dataclass(slots=True)
class ReflectionAnalysis:
    """Resultado del análisis de reflexión y supervivencia de caracteres."""

    reflected: bool
    context: Optional[XssSyntaxContext]
    surviving_chars: str
    is_potentially_exploitable: bool
    reason: str


_NON_EXEC_TAG_RE = re.compile(
    r"<(textarea|title|style|xmp|noscript)[^>]*>$", re.IGNORECASE
)
_SCRIPT_OPEN_RE = re.compile(r"<script[^>]*>[^<]*$", re.IGNORECASE | re.DOTALL)
_URL_ATTR_RE = re.compile(r"""\b(?:href|src|action|formaction)\s*=\s*["']?$""", re.IGNORECASE)
_ATTR_DOUBLE_RE = re.compile(r"""<[^>]*\s[a-zA-Z0-9_-]+\s*=\s*"[^"]*$""")
_ATTR_SINGLE_RE = re.compile(r"""<[^>]*\s[a-zA-Z0-9_-]+\s*=\s*'[^']*$""")


def _detect_context(body_text: str, canary_index: int) -> XssSyntaxContext:
    """Clasifica el contexto HTML/JS/Atributo alrededor de la posición del canario."""
    before = body_text[max(0, canary_index - 400) : canary_index]

    last_comment_open = before.rfind("<!--")
    last_comment_close = before.rfind("-->")
    if last_comment_open > last_comment_close:
        return XssSyntaxContext.NON_EXECUTABLE_TAG

    # Verifica si está dentro de <textarea>, <title>, <style>, etc.
    last_tag_close = before.rfind(">")
    if last_tag_close != -1:
        tag_fragment = before[: last_tag_close + 1]
        if _NON_EXEC_TAG_RE.search(tag_fragment):
            return XssSyntaxContext.NON_EXECUTABLE_TAG

    # Verifica bloque <script> abierto sin cierre
    last_script_open = before.lower().rfind("<script")
    last_script_close = before.lower().rfind("</script")
    if last_script_open > last_script_close and _SCRIPT_OPEN_RE.search(before[last_script_open:]):
        tail = before[last_script_open:]
        dq_count = tail.count('"') - tail.count('\\"')
        sq_count = tail.count("'") - tail.count("\\'")
        if dq_count % 2 == 1:
            return XssSyntaxContext.JS_STRING_DOUBLE
        if sq_count % 2 == 1:
            return XssSyntaxContext.JS_STRING_SINGLE
        return XssSyntaxContext.JS_STRING_DOUBLE

    # Verifica si está dentro de una etiqueta HTML abierta (<tag attr="...CANARY)
    last_lt = before.rfind("<")
    last_gt = before.rfind(">")
    if last_lt > last_gt:
        tag_slice = before[last_lt:]
        if _URL_ATTR_RE.search(tag_slice):
            return XssSyntaxContext.URL_HREF
        if _ATTR_DOUBLE_RE.search(tag_slice):
            return XssSyntaxContext.HTML_ATTRIBUTE_DOUBLE
        if _ATTR_SINGLE_RE.search(tag_slice):
            return XssSyntaxContext.HTML_ATTRIBUTE_SINGLE

    return XssSyntaxContext.HTML_BODY


def _extract_surviving_chars(probe_body: str, canary: str) -> str:
    """Identifica qué caracteres especiales tras el canario sobrevivieron sin escapar."""
    idx = probe_body.find(canary)
    if idx == -1:
        return ""
    window = probe_body[idx + len(canary) : idx + len(canary) + 24]
    return "".join(ch for ch in XSS_CHAR_PROBE_SUFFIX if ch in window)


def analyze_reflection_context(
    probe_body: str,
    content_type: str,
    canary: str,
    nosniff_enabled: bool = False,
) -> ReflectionAnalysis:
    """Evalúa si un canario se refleja en un contexto sintáctico explotable."""
    if not probe_body or canary not in probe_body:
        return ReflectionAnalysis(
            reflected=False,
            context=None,
            surviving_chars="",
            is_potentially_exploitable=False,
            reason="El canario no se reflejó en la respuesta HTTP.",
        )

    lower_ct = (content_type or "").lower()
    if "application/json" in lower_ct and (nosniff_enabled or not lower_ct.startswith("text/html")):
        return ReflectionAnalysis(
            reflected=True,
            context=XssSyntaxContext.JSON_API,
            surviving_chars="",
            is_potentially_exploitable=False,
            reason="La respuesta es JSON puro (application/json); no ejecuta HTML directamente.",
        )

    idx = probe_body.find(canary)
    context = _detect_context(probe_body, idx)
    surviving = _extract_surviving_chars(probe_body, canary)

    if context == XssSyntaxContext.NON_EXECUTABLE_TAG:
        return ReflectionAnalysis(
            reflected=True,
            context=context,
            surviving_chars=surviving,
            is_potentially_exploitable=False,
            reason="Reflejado dentro de comentario HTML o etiqueta no ejecutable (<textarea>/<title>).",
        )

    requirements = {
        XssSyntaxContext.HTML_BODY: lambda s: "<" in s and ">" in s,
        XssSyntaxContext.HTML_ATTRIBUTE_DOUBLE: lambda s: '"' in s,
        XssSyntaxContext.HTML_ATTRIBUTE_SINGLE: lambda s: "'" in s,
        XssSyntaxContext.JS_STRING_DOUBLE: lambda s: '"' in s or ("<" in s and "/" in s),
        XssSyntaxContext.JS_STRING_SINGLE: lambda s: "'" in s or ("<" in s and "/" in s),
        XssSyntaxContext.URL_HREF: lambda s: ":" in s,
    }
    check = requirements.get(context, lambda _: False)
    exploitable = check(surviving)

    return ReflectionAnalysis(
        reflected=True,
        context=context,
        surviving_chars=surviving,
        is_potentially_exploitable=exploitable,
        reason=(
            f"Contexto '{context.value}' con caracteres sin escapar '{surviving}'."
            if exploitable
            else f"Contexto '{context.value}' adecuadamente escapado (supervivientes: '{surviving}')."
        ),
    )


def select_contextual_payloads(context: XssSyntaxContext, token: str) -> List[str]:
    """Retorna los payloads mínimos benignos adaptados al contexto detectado."""
    templates = XSS_CONTEXT_PAYLOADS.get(context.value, ())
    return [tpl.format(token=token) for tpl in templates]
