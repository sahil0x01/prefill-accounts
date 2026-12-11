-- One prefill plan for every app.
--
-- Billing lives with the account because both belong to the person, not to a product. A
-- subscription unlocks every prefill app at once; each app asks this service which plan
-- someone is on and how much room they have left.
--
-- Plans differ only in storage, counted across every app together. Polar (the merchant of
-- record) holds the real prices and any trial; the prices here are only for showing in the apps.
-- The paid plan's price isn't decided yet, so it shows as 0 until a later migration sets it.
CREATE TABLE plans (
    id                   TEXT PRIMARY KEY,
    name                 TEXT NOT NULL,
    storage_limit_bytes  BIGINT NOT NULL CHECK (storage_limit_bytes > 0),
    price_monthly_cents  INTEGER NOT NULL DEFAULT 0 CHECK (price_monthly_cents >= 0),
    price_yearly_cents   INTEGER NOT NULL DEFAULT 0 CHECK (price_yearly_cents >= 0)
);

INSERT INTO plans (id, name, storage_limit_bytes) VALUES
    ('free',    'Free',      104857600),   -- 100 MB, every feature
    ('prefill', 'prefill', 107374182400);  -- 100 GB, placeholder until the plan is decided

ALTER TABLE users
    ADD COLUMN plan_id                  TEXT NOT NULL DEFAULT 'free' REFERENCES plans (id),
    ADD COLUMN plan_interval            TEXT CHECK (plan_interval IN ('month', 'year')),
    ADD COLUMN billing_status           TEXT,
    ADD COLUMN plan_renews_at           TIMESTAMPTZ,
    ADD COLUMN plan_cancels             BOOLEAN NOT NULL DEFAULT false,
    ADD COLUMN billing_customer_id      TEXT UNIQUE,
    ADD COLUMN billing_subscription_id  TEXT,
    -- Provider events can arrive out of order; an event older than this (ms) is ignored.
    ADD COLUMN billing_event_at         BIGINT NOT NULL DEFAULT 0;

-- What each app stores for someone, in bytes of ciphertext. The plan's limit covers the sum.
CREATE TABLE storage_usage (
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    app         TEXT NOT NULL,
    bytes       BIGINT NOT NULL DEFAULT 0 CHECK (bytes >= 0),
    -- Last reservation. A recount leaves recently changed counts alone, so a write still in
    -- flight in the product is never undone by a count taken a moment before it landed.
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app)
);

-- Every webhook delivery applied, by its id, so a retried or repeated delivery is applied once.
-- Written in the same transaction as its effect: a delivery that fails is retried in full.
CREATE TABLE billing_events (
    id           TEXT PRIMARY KEY,
    kind         TEXT NOT NULL,
    received_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX billing_events_received_at_idx ON billing_events (received_at);

-- Usage changes already applied, so a product that retries a call after a timeout is counted
-- once. Kept for a week.
CREATE TABLE usage_ops (
    user_id     UUID NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    op_id       UUID NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, op_id)
);
CREATE INDEX usage_ops_created_at_idx ON usage_ops (created_at);
