"""Esquemas Pydantic v2 con validacion estricta en el borde (RNF-01: siempre 422 ante entradas maliciosas)."""

from typing import Annotated, Any
from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator

from app.core.validators import (
    reject_control_and_nulls,
    validate_nit,
    validate_password_strength,
    validate_safe_name,
    validate_strict_email,
)

StrictEmail = Annotated[str, AfterValidator(validate_strict_email)]
StrictNit = Annotated[str, AfterValidator(validate_nit)]
StrictName = Annotated[str, AfterValidator(validate_safe_name)]


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: StrictEmail
    full_name: StrictName
    password: str = Field(min_length=12, max_length=128)
    captcha_id: str | None = Field(default=None, max_length=128)
    captcha_answer: str | None = Field(default=None, max_length=64)
    captcha_token: str | None = Field(default=None, max_length=128)

    @field_validator("password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: StrictEmail
    password: str = Field(min_length=1, max_length=128)
    totp_code: str | None = Field(default=None, max_length=16)
    captcha_id: str | None = Field(default=None, max_length=128)
    captcha_answer: str | None = Field(default=None, max_length=64)
    captcha_token: str | None = Field(default=None, max_length=128)

    @field_validator("password")
    @classmethod
    def check_password_nulls(cls, v: str) -> str:
        return reject_control_and_nulls(v, "contrasena")

    @field_validator("totp_code")
    @classmethod
    def check_totp(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return reject_control_and_nulls(v, "codigo 2FA").strip()


class TwoFactorVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    code: str = Field(min_length=6, max_length=16)

    @field_validator("code")
    @classmethod
    def check_code(cls, v: str) -> str:
        return reject_control_and_nulls(v, "codigo 2FA").strip()


class ForgotPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: StrictEmail


class ResetPasswordRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    token: str = Field(min_length=16, max_length=256)
    new_password: str = Field(min_length=12, max_length=128)

    @field_validator("token")
    @classmethod
    def check_token(cls, v: str) -> str:
        return reject_control_and_nulls(v, "token").strip()

    @field_validator("new_password")
    @classmethod
    def check_password(cls, v: str) -> str:
        return validate_password_strength(v)


class NitQueryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nit: StrictNit
    async_mode: bool = Field(default=False)
    captcha_id: str | None = Field(default=None, max_length=128)
    captcha_answer: str | None = Field(default=None, max_length=64)
    captcha_token: str | None = Field(default=None, max_length=128)


class ReportVerifyRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    payload: dict[str, Any]
    integrity: dict[str, Any]
