BEGIN;
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE TABLE accounts (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username varchar(32) UNIQUE NOT NULL,
    email varchar(254) UNIQUE NOT NULL,
    password_hash text NOT NULL,
    role text NOT NULL CHECK (role IN ('CUSTOMER', 'ADMIN')),
    enabled boolean NOT NULL DEFAULT true,
    session_version bigint NOT NULL DEFAULT 0
);
CREATE TABLE records (
    id uuid PRIMARY KEY,
    customer_id bigint UNIQUE NOT NULL REFERENCES accounts(id),
    key_id text NOT NULL,
    nonce bytea NOT NULL CHECK (length(nonce) = 12),
    ciphertext bytea NOT NULL CHECK (length(ciphertext) >= 16)
);
CREATE TABLE audit_events (
    id bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    occurred_at timestamptz NOT NULL DEFAULT now(),
    actor_id bigint,
    event_type text NOT NULL,
    request_id uuid NOT NULL,
    target_id bigint
);
GRANT USAGE ON SCHEMA public TO securefin_app;
GRANT SELECT ON accounts TO securefin_app;
GRANT INSERT (username, email, password_hash) ON accounts TO securefin_app;
ALTER TABLE accounts ALTER COLUMN role SET DEFAULT 'CUSTOMER';
GRANT UPDATE (enabled, session_version) ON accounts TO securefin_app;
GRANT SELECT, INSERT ON records TO securefin_app;
GRANT UPDATE (key_id, nonce, ciphertext) ON records TO securefin_app;
GRANT SELECT ON audit_events TO securefin_app;
GRANT INSERT (actor_id, event_type, target_id, request_id) ON audit_events TO securefin_app;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO securefin_app;
COMMIT;
