-- One prefill account, shared by every prefill product.
--
-- Zero-knowledge: the browser derives two keys from the password with Argon2id. The server
-- only ever receives the *auth key* (and hashes it again); the *encryption key* never leaves
-- the browser. Everything below that looks like a key is public or ciphertext the server
-- can't open.
--
-- Plans, billing, storage and each product's data are not here. Each product keeps those in
-- its own schema, keyed by the user's id.

CREATE TABLE users (
    id                            UUID PRIMARY KEY,
    email                         TEXT NOT NULL,
    email_verified_at             TIMESTAMPTZ,

    -- Login: Argon2id hash of the client-derived auth key (server-side salt).
    auth_salt                     BYTEA NOT NULL,
    auth_hash                     BYTEA NOT NULL,

    -- How the browser turns the password into keys. Public, returned before login.
    kdf_salt                      BYTEA NOT NULL,
    kdf_opslimit                  INTEGER NOT NULL CHECK (kdf_opslimit BETWEEN 2 AND 10),
    kdf_memlimit_kib              INTEGER NOT NULL CHECK (kdf_memlimit_kib BETWEEN 32768 AND 524288),

    -- Key bundle. The account key is random and encrypts everything else, in every product; it
    -- is stored wrapped by the password key and, separately, by the recovery key.
    wrapped_account_key           BYTEA NOT NULL,
    recovery_wrapped_account_key  BYTEA NOT NULL,
    -- User keypair, for sharing later without a key migration. The private half is encrypted
    -- with the account key.
    public_key                    BYTEA NOT NULL,
    wrapped_private_key           BYTEA NOT NULL,

    -- Proof of the recovery key: an Argon2id hash of a subkey the browser derives from it.
    recovery_auth_salt            BYTEA,
    recovery_auth_hash            BYTEA,

    created_at                    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT users_email_key UNIQUE (email)
);

-- Signed-in devices. The cookie token stays secret; only its SHA-256 is stored, so a database
-- leak doesn't leak sessions. `id` is the public handle used to sign a device out. The label
-- ("Chrome on macOS") comes from the User-Agent. No IP address is kept.
CREATE TABLE sessions (
    token_hash    BYTEA PRIMARY KEY,
    id            UUID NOT NULL DEFAULT gen_random_uuid(),
    user_id       UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    device        TEXT NOT NULL DEFAULT 'Unknown device',
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at    TIMESTAMPTZ NOT NULL
);
CREATE UNIQUE INDEX sessions_id_idx ON sessions (id);
CREATE INDEX sessions_user_id_idx ON sessions (user_id);
CREATE INDEX sessions_expires_at_idx ON sessions (expires_at);

-- Email verification links. Unverified accounts are deleted after a week.
CREATE TABLE email_verifications (
    token_hash  BYTEA PRIMARY KEY,
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX email_verifications_user_id_idx ON email_verifications (user_id);
CREATE INDEX email_verifications_expires_at_idx ON email_verifications (expires_at);

-- A requested change of address, waiting for the link sent to the NEW address to be opened.
-- One pending change per user; a newer request replaces it.
CREATE TABLE email_changes (
    user_id     UUID PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    new_email   TEXT NOT NULL,
    token_hash  BYTEA NOT NULL UNIQUE,
    expires_at  TIMESTAMPTZ NOT NULL
);
