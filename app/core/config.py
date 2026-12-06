"""Configuracion centralizada de VeriNIT (PLAN.md Seccion 4: umbrales leidos por pruebas)."""

from functools import lru_cache
import json
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_env: str = "production"
    app_debug: bool = False
    app_name: str = "VeriNIT"
    public_base_url: str = "https://localhost"
    cors_allowed_origins: str = "https://localhost"

    # Conexiones internas (red `data`)
    database_url: str = "postgresql+psycopg://verinit_app:changeme@db:5432/verinit"
    redis_url: str = "redis://:changeme@redis:6379/0"
    waf_audit_log_path: str = "/var/log/modsecurity/audit/modsec_audit.log"

    # Secretos criptograficos (RNF-05, RNF-23)
    secret_key: str = "0" * 64
    active_encryption_key_id: str = "v1"
    encryption_keys_json: str = '{"v1":"' + ("a" * 64) + '"}'
    blind_index_key: str = "b" * 64

    ed25519_private_key_path: str = "/app/secrets/ed25519_private.pem"
    ed25519_public_key_path: str = "/app/secrets/ed25519_public.pem"

    # OAuth 2.0 + PKCE
    oauth_provider: str = "local_idp"
    oauth_client_id: str = "verinit-local-client"
    oauth_client_secret: str = "verinit-local-secret"
    oauth_redirect_uri: str = "https://localhost/auth/oauth/callback"

    # Demo / Test mode flags
    demo_outbox: bool = True
    captcha_test_mode: bool = False
    captcha_test_token: str = "verinit-test-captcha-pass"

    # Umbrales de seguridad (RNF-02, 03, 04, 08, 15, 17, 18)
    password_min_length: int = 12
    access_token_ttl_minutes: int = 15
    mfa_pending_token_ttl_minutes: int = 5
    password_reset_ttl_minutes: int = 15
    lockout_max_attempts: int = 5
    lockout_ip_max_attempts: int = 20
    lockout_minutes: int = 15

    rate_limit_user_queries_per_min: int = 10
    rate_limit_ip_per_min: int = 60
    rate_limit_window_seconds: int = 60
    max_request_body_bytes: int = 1048576  # 1 MB
    request_timeout_seconds: int = 30

    outbound_timeout_seconds: int = 10
    outbound_max_concurrent: int = 5
    outbound_max_response_bytes: int = 5242880  # 5 MB (APIs JSON datos.gov.co / OAuth)
    ofac_max_response_bytes: int = 52428800  # 50 MB (exclusivo para descarga XML OFAC SDN ~30 MB)
    captcha_ttl_seconds: int = 180

    security_event_alert_threshold: int = 10
    security_event_alert_window_minutes: int = 5

    # Fuentes OSINT y frescura (RNF-17)
    sources_mode: str = "live"  # live | simulated
    source_cache_ttl_seconds: int = 3600
    source_max_stale_seconds: int = 86400
    ofac_sync_interval_hours: int = 12

    session_cookie_name: str = "verinit_session"
    preauth_csrf_cookie_name: str = "verinit_csrf"

    def parsed_encryption_keys(self) -> dict[str, bytes]:
        raw = json.loads(self.encryption_keys_json)
        return {k: bytes.fromhex(v) for k, v in raw.items()}

    def parsed_cors_origins(self) -> list[str]:
        return [o.strip() for o in self.cors_allowed_origins.split(",") if o.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
