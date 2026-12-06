"""Configuracion centralizada de VeriNIT basada en variables de entorno."""

from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "production"
    app_name: str = "VeriNIT"
    public_base_url: str = "https://localhost:8443"
    http_port: int = 8080
    https_port: int = 8443

    database_url: str = "postgresql+psycopg://verinit_app:changeme@db:5432/verinit"

    secret_key: str = "0" * 64
    totp_encryption_key: str = "1" * 64

    tls_cert_path: str = "/app/secrets/tls.crt"
    tls_key_path: str = "/app/secrets/tls.key"
    ed25519_private_key_path: str = "/app/secrets/ed25519_private.pem"
    ed25519_public_key_path: str = "/app/secrets/ed25519_public.pem"

    oauth_provider: str = "local_idp"  # local_idp | google | github
    oauth_client_id: str = "verinit-local-client"
    oauth_client_secret: str = "verinit-local-secret"
    oauth_redirect_uri: str = "https://localhost:8443/auth/oauth/callback"

    demo_outbox: bool = True

    rate_limit_login_max: int = 5
    rate_limit_query_max: int = 10
    rate_limit_window_seconds: int = 60
    rate_limit_general_max: int = 180
    max_request_body_bytes: int = 524288  # 512 KB
    request_timeout_seconds: int = 20

    password_reset_ttl_minutes: int = 15
    captcha_ttl_seconds: int = 180
    lockout_max_attempts: int = 5
    lockout_minutes: int = 15
    session_ttl_hours: int = 8
    session_cookie_name: str = "verinit_session"
    preauth_csrf_cookie_name: str = "verinit_csrf"


@lru_cache
def get_settings() -> Settings:
    return Settings()
