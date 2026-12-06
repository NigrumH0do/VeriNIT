-- =============================================================================
-- VeriNIT - Esquema PostgreSQL 16 (PLAN.md: RNF-07, RNF-15, RNF-16, RNF-21, RNF-23)
-- =============================================================================
-- La aplicacion opera exclusivamente con `verinit_app` (minimo privilegio).
-- Todos los datos sensibles en reposo (secreto TOTP, NIT consultado en informes
-- y auditoria, informe completo) se guardan cifrados con AES-256-GCM + AAD y
-- busqueda por blind index HMAC-SHA256.

\getenv app_db_pass APP_DB_PASSWORD

SELECT format(
    'CREATE ROLE verinit_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'app_db_pass'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'verinit_app')
\gexec

REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO verinit_app;

-- =============================================================================
-- Usuarios y sesiones
-- =============================================================================

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    totp_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    totp_secret_encrypted TEXT NOT NULL,
    totp_pending_secret_encrypted TEXT,
    totp_last_timestep BIGINT,
    backup_codes_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_login_ip VARCHAR(64),
    oauth_provider VARCHAR(32),
    oauth_subject VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pwd_reset_user_id ON password_reset_tokens(user_id);

-- =============================================================================
-- Informes cifrados en reposo (RNF-23) + blind index por NIT
-- Cero NITs ni informes en texto plano en la BD
-- =============================================================================

CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nit_blind_index CHAR(64) NOT NULL,
    nit_encrypted TEXT NOT NULL,
    company_name_encrypted TEXT NOT NULL,
    payload_encrypted TEXT NOT NULL,
    encryption_key_id VARCHAR(32) NOT NULL DEFAULT 'v1',
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_level VARCHAR(16) NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH', 'UNVERIFIED')),
    payload_sha256 CHAR(64) NOT NULL,
    signature_b64 TEXT NOT NULL,
    public_key_fingerprint CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_reports_owner_id ON reports(owner_id);
CREATE INDEX IF NOT EXISTS idx_reports_nit_blind_index ON reports(nit_blind_index);

-- Trabajos de consulta en segundo plano (polling asincrono)
CREATE TABLE IF NOT EXISTS query_jobs (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nit_blind_index CHAR(64) NOT NULL,
    nit_encrypted TEXT NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('pending', 'running', 'completed', 'failed')),
    report_id UUID REFERENCES reports(id) ON DELETE SET NULL,
    error_message VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_query_jobs_owner_id ON query_jobs(owner_id);

-- =============================================================================
-- Auditoria append-only con encadenamiento SHA-256 y NIT cifrado (RNF-07, RNF-16, RNF-23)
-- =============================================================================

CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_id UUID NOT NULL UNIQUE,
    event_timestamp VARCHAR(40) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    user_id UUID,
    actor_email VARCHAR(255),
    ip_address VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    resource VARCHAR(255),
    nit_blind_index CHAR(64),
    nit_encrypted TEXT,
    outcome VARCHAR(16) NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED')),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_logs_nit_blind_index ON audit_logs(nit_blind_index);

-- =============================================================================
-- Deteccion de intrusion y avisos a actores (RNF-15, RNF-21)
-- =============================================================================

CREATE TABLE IF NOT EXISTS security_events (
    id BIGSERIAL PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL')),
    ip_address VARCHAR(64) NOT NULL,
    user_id UUID,
    actor_email VARCHAR(255),
    path VARCHAR(255),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    alert_triggered BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_security_events_ip_time ON security_events(ip_address, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_type ON security_events(event_type);

CREATE TABLE IF NOT EXISTS user_notifications (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    event_type VARCHAR(64) NOT NULL,
    severity VARCHAR(16) NOT NULL CHECK (severity IN ('INFO', 'WARNING', 'CRITICAL')),
    message TEXT NOT NULL,
    is_read BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_user_notifications_user_read ON user_notifications(user_id, is_read);

-- =============================================================================
-- Listas sancionatorias sincronizadas localmente (OFAC SDN) e integridad (RNF-16)
-- =============================================================================

CREATE TABLE IF NOT EXISTS source_sync_runs (
    id BIGSERIAL PRIMARY KEY,
    source_name VARCHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('SUCCESS', 'REJECTED', 'FAILED')),
    checksum_sha256 CHAR(64),
    record_count INTEGER NOT NULL DEFAULT 0,
    byte_size BIGINT NOT NULL DEFAULT 0,
    reason TEXT,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_source_sync_runs_source ON source_sync_runs(source_name, synced_at DESC);

CREATE TABLE IF NOT EXISTS sanctions_entries (
    id BIGSERIAL PRIMARY KEY,
    source_name VARCHAR(64) NOT NULL,
    external_id VARCHAR(128) NOT NULL,
    entity_type VARCHAR(64) NOT NULL,
    name VARCHAR(512) NOT NULL,
    normalized_name VARCHAR(512) NOT NULL,
    id_numbers JSONB NOT NULL DEFAULT '[]'::jsonb,
    programs JSONB NOT NULL DEFAULT '[]'::jsonb,
    remarks TEXT,
    source_url TEXT NOT NULL,
    synced_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sanctions_source ON sanctions_entries(source_name);
CREATE INDEX IF NOT EXISTS idx_sanctions_norm_name ON sanctions_entries(normalized_name);
CREATE UNIQUE INDEX IF NOT EXISTS uq_sanctions_source_external_id ON sanctions_entries(source_name, external_id);

-- =============================================================================
-- Tablas auxiliares OAuth 2.0 + PKCE y Demo Outbox
-- =============================================================================

CREATE TABLE IF NOT EXISTS oauth_states (
    state VARCHAR(128) PRIMARY KEY,
    provider VARCHAR(32) NOT NULL,
    code_verifier VARCHAR(256) NOT NULL,
    binding_nonce VARCHAR(128) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS oauth_codes (
    code VARCHAR(128) PRIMARY KEY,
    client_id VARCHAR(128) NOT NULL,
    redirect_uri TEXT NOT NULL,
    code_challenge VARCHAR(256) NOT NULL,
    code_challenge_method VARCHAR(16) NOT NULL DEFAULT 'S256',
    user_email VARCHAR(255) NOT NULL,
    user_name VARCHAR(150) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS oauth_access_tokens (
    token_hash CHAR(64) PRIMARY KEY,
    user_email VARCHAR(255) NOT NULL,
    user_name VARCHAR(150) NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS demo_outbox (
    id BIGSERIAL PRIMARY KEY,
    recipient_email VARCHAR(255) NOT NULL,
    subject VARCHAR(255) NOT NULL,
    reset_url TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- Trigger de inmutabilidad sobre audit_logs (bloquea UPDATE, DELETE y TRUNCATE)
-- =============================================================================

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Operacion bloqueada: audit_logs es inmutable (no se permite % sobre registros de auditoria).', TG_OP
        USING ERRCODE = 'insufficient_privilege';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_immutable_row ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable_row
    BEFORE UPDATE OR DELETE ON audit_logs
    FOR EACH ROW
    EXECUTE FUNCTION prevent_audit_log_mutation();

DROP TRIGGER IF EXISTS trg_audit_logs_immutable_truncate ON audit_logs;
CREATE TRIGGER trg_audit_logs_immutable_truncate
    BEFORE TRUNCATE ON audit_logs
    FOR EACH STATEMENT
    EXECUTE FUNCTION prevent_audit_log_mutation();

-- =============================================================================
-- Privilegios minimos para verinit_app (RNF-07)
-- =============================================================================

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, verinit_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, verinit_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    users,
    password_reset_tokens,
    reports,
    query_jobs,
    security_events,
    user_notifications,
    source_sync_runs,
    sanctions_entries,
    oauth_states,
    oauth_codes,
    oauth_access_tokens,
    demo_outbox
TO verinit_app;

GRANT USAGE, SELECT ON SEQUENCE
    security_events_id_seq,
    source_sync_runs_id_seq,
    sanctions_entries_id_seq,
    demo_outbox_id_seq
TO verinit_app;

-- Solo SELECT e INSERT sobre audit_logs (prohibido UPDATE, DELETE, TRUNCATE)
REVOKE ALL ON TABLE audit_logs FROM PUBLIC, verinit_app;
GRANT SELECT, INSERT ON TABLE audit_logs TO verinit_app;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO verinit_app;
