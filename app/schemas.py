"""Esquemas Pydantic v2 para validacion estricta de entradas (RNF-01)."""

import re
from typing import Annotated, Any
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator


PASSWORD_POLICY_RE = re.compile(
    r"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{10,128}$"
)
SAFE_NAME_RE = re.compile(r"^[A-Za-zÁÉÍÓÚáéíóúÑñÜü0-9 .,'-]{2,120}$")
STRICT_EMAIL_RE = re.compile(
    r"^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$"
)


def validate_strict_email(value: str) -> str:
    cleaned = value.strip().lower()
    if len(cleaned) > 254 or not STRICT_EMAIL_RE.match(cleaned):
        raise ValueError("Correo electronico invalido.")
    return cleaned


StrictEmail = Annotated[str, AfterValidator(validate_strict_email)]


def validate_password_strength(value: str) -> str:
    if not PASSWORD_POLICY_RE.match(value):
        raise ValueError(
            "La contrasena debe tener entre 10 y 128 caracteres, incluir mayuscula, "
            "minuscula, numero y simbolo."
        )
    return value


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: StrictEmail
    full_name: str = Field(min_length=2, max_length=120)
    password: str = Field(min_length=10, max_length=128)
    captcha_id: str = Field(min_length=8, max_length=128)
    captcha_answer: str = Field(min_length=4, max_length=16)

    @field_validator("full_name")
    @classmethod
    def check_full_name(cls, v: str) -> str:
        cleaned = v.strip()
        if not SAFE_NAME_RE.match(cleaned):
            raise ValueError("El nombre contiene caracteres no permitidos.")
        return cleaned

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: StrictEmail
    password: str = Field(min_length=1, max_length=128)
    captcha_id: str | None = Field(default=None, max_length=128)
    captcha_answer: str | None = Field(default=None, max_length=16)


class TwoFactorVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=6, max_length=16)


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: StrictEmail


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)


class NitQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nit: str = Field(min_length=8, max_length=20)
    captcha_id: str = Field(min_length=8, max_length=128)
    captcha_answer: str = Field(min_length=4, max_length=16)


class ReportVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any]
    integrity: dict[str, Any]
