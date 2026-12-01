"""Modelo de dominio para esquemas y flujos de autenticación."""

from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import AuthType, ParameterLocation


class AuthDependency(BaseModel):
    """Describe un esquema de autenticación y su flujo de obtención de credenciales."""

    model_config = ConfigDict(str_strip_whitespace=True)

    scheme_name: str = Field(..., min_length=1, description="Identificador del esquema de seguridad.")
    auth_type: AuthType = Field(..., description="Tipo de mecanismo de autenticación.")
    header_or_param_name: str = Field(
        default="Authorization", description="Nombre de la cabecera, cookie o query param."
    )
    location: ParameterLocation = Field(
        default=ParameterLocation.HEADER, description="Dónde se transporta la credencial."
    )
    token_prefix: Optional[str] = Field(
        default="Bearer", description="Prefijo de cabecera cuando aplica (ej. Bearer)."
    )
    token_endpoint: Optional[str] = Field(
        default=None, description="Operación que emite el token o sesión (ej. POST /auth/login)."
    )
    token_json_path: Optional[str] = Field(
        default=None, description="Ruta esperada del token en la respuesta JSON (ej. access_token)."
    )
    credential_fields: List[str] = Field(
        default_factory=list, description="Campos requeridos para iniciar sesión."
    )
