-- =============================================================================
-- VeriNIT - Inicializacion segura de PostgreSQL 16 (RNF-02, RNF-09, Seccion 4)
-- =============================================================================
-- Ejecutado con el usuario administrador solo durante la creacion del cluster.
-- La aplicacion se conecta exclusivamente como el rol de minimo privilegio
-- `verinit_app` (sin SUPERUSER, sin CREATEDB, sin CREATEROLE, sin DDL).

\getenv app_db_pass APP_DB_PASSWORD

SELECT format(
    'CREATE ROLE verinit_app LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT PASSWORD %L',
    :'app_db_pass'
)
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'verinit_app')
\gexec

-- Endurecer esquema public
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
GRANT USAGE ON SCHEMA public TO verinit_app;

-- =============================================================================
-- Tablas de la aplicacion
-- =============================================================================

CREATE TABLE IF NOT EXISTS users (
    id UUID PRIMARY KEY,
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(150) NOT NULL,
    password_hash TEXT NOT NULL,
    role VARCHAR(20) NOT NULL DEFAULT 'user' CHECK (role IN ('user', 'admin')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret_encrypted TEXT,
    totp_pending_secret_encrypted TEXT,
    totp_last_timestep BIGINT,
    backup_codes_hashes JSONB NOT NULL DEFAULT '[]'::jsonb,
    failed_login_attempts INTEGER NOT NULL DEFAULT 0,
    locked_until TIMESTAMPTZ,
    oauth_provider VARCHAR(32),
    oauth_subject VARCHAR(255),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sessions (
    id UUID PRIMARY KEY,
    token_hash CHAR(64) NOT NULL UNIQUE,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token CHAR(64) NOT NULL,
    status VARCHAR(20) NOT NULL CHECK (status IN ('pending_2fa', 'active')),
    ip_address VARCHAR(64),
    user_agent VARCHAR(255),
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_sessions_user_id ON sessions(user_id);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);

CREATE TABLE IF NOT EXISTS companies (
    nit VARCHAR(20) PRIMARY KEY,
    legal_name VARCHAR(255) NOT NULL,
    sector VARCHAR(120) NOT NULL,
    city VARCHAR(100) NOT NULL,
    registration_status VARCHAR(60) NOT NULL,
    founded_year INTEGER NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_level VARCHAR(16) NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    summary TEXT NOT NULL,
    sources_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS reports (
    id UUID PRIMARY KEY,
    owner_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    nit VARCHAR(20) NOT NULL,
    company_name VARCHAR(255) NOT NULL,
    risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
    risk_level VARCHAR(16) NOT NULL CHECK (risk_level IN ('LOW', 'MEDIUM', 'HIGH')),
    payload_json JSONB NOT NULL,
    canonical_payload TEXT NOT NULL,
    payload_sha256 CHAR(64) NOT NULL,
    signature_b64 TEXT NOT NULL,
    public_key_fingerprint CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_reports_owner_id ON reports(owner_id);
CREATE INDEX IF NOT EXISTS idx_reports_nit ON reports(nit);

-- Tabla inmutable de auditoria con encadenamiento SHA-256 (RNF-02)
-- Intencionalmente sin ON DELETE CASCADE para impedir borrado en cascada.
CREATE TABLE IF NOT EXISTS audit_logs (
    id BIGSERIAL PRIMARY KEY,
    event_timestamp VARCHAR(40) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    user_id UUID,
    actor_email VARCHAR(255),
    ip_address VARCHAR(64) NOT NULL,
    action VARCHAR(64) NOT NULL,
    resource VARCHAR(255),
    outcome VARCHAR(16) NOT NULL CHECK (outcome IN ('SUCCESS', 'FAILURE', 'DENIED')),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash CHAR(64) NOT NULL,
    entry_hash CHAR(64) NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_audit_logs_action ON audit_logs(action);
CREATE INDEX IF NOT EXISTS idx_audit_logs_created_at ON audit_logs(created_at DESC);

CREATE TABLE IF NOT EXISTS password_reset_tokens (
    id UUID PRIMARY KEY,
    user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash CHAR(64) NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_pwd_reset_user_id ON password_reset_tokens(user_id);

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
-- Privilegios minimos para verinit_app
-- =============================================================================

REVOKE ALL ON ALL TABLES IN SCHEMA public FROM PUBLIC, verinit_app;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA public FROM PUBLIC, verinit_app;

GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE
    users,
    sessions,
    companies,
    reports,
    password_reset_tokens,
    oauth_states,
    oauth_codes,
    oauth_access_tokens,
    demo_outbox
TO verinit_app;

GRANT USAGE, SELECT ON SEQUENCE demo_outbox_id_seq TO verinit_app;

-- Solo SELECT e INSERT sobre audit_logs (prohibido UPDATE, DELETE, TRUNCATE)
REVOKE ALL ON TABLE audit_logs FROM PUBLIC, verinit_app;
GRANT SELECT, INSERT ON TABLE audit_logs TO verinit_app;
GRANT USAGE, SELECT ON SEQUENCE audit_logs_id_seq TO verinit_app;
