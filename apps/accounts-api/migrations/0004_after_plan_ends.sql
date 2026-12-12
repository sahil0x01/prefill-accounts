-- What happens to someone who stores more than the free plan holds after their paid plan ends:
-- they are warned, and after 60 days their files are deleted (see `lapse.rs`). All four are
-- cleared as soon as they are paying again or fit the free plan.
ALTER TABLE users
    -- When the clock started. NULL means there is nothing to count down.
    ADD COLUMN over_since        TIMESTAMPTZ,
    -- How many of the three warnings have gone out, and when the last one did.
    ADD COLUMN over_notices      SMALLINT NOT NULL DEFAULT 0 CHECK (over_notices BETWEEN 0 AND 3),
    ADD COLUMN over_noticed_at   TIMESTAMPTZ,
    ADD COLUMN files_deleted_at  TIMESTAMPTZ;
