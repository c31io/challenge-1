CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

CREATE TYPE subject_role AS ENUM ('member', 'community_staff', 'platform_staff');

CREATE TABLE subjects (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    role subject_role NOT NULL,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT,
    totp_secret TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE passkey_credentials (
    id UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
    subject_id UUID NOT NULL REFERENCES subjects(id) ON DELETE CASCADE,
    credential_id TEXT NOT NULL,
    passkey_json TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_passkey_subject ON passkey_credentials(subject_id);
