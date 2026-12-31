-- Day 11: record which policy made each decision. Safe to run again.
\set ON_ERROR_STOP on
SET ROLE lsg_owner;
ALTER TABLE audit.events ADD COLUMN IF NOT EXISTS policy_id text;
ALTER TABLE audit.events ADD COLUMN IF NOT EXISTS policy_version text;
CREATE INDEX IF NOT EXISTS events_policy ON audit.events (policy_version, ts);
RESET ROLE;
