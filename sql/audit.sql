-- Audit log (Day 10). Run once as the Postgres superuser via scripts/db_setup.sh.
-- Roles: lsg_owner owns the tables (no login); the gateway may only INSERT; the dashboard may
-- only SELECT (and INSERT its own admin actions). Nobody but the superuser can UPDATE or DELETE.
\set ON_ERROR_STOP on
DO $$ BEGIN
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lsg_owner') THEN CREATE ROLE lsg_owner NOLOGIN; END IF;
  IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'lsg_dashboard') THEN CREATE ROLE lsg_dashboard LOGIN; END IF;
END $$;
ALTER ROLE lsg_dashboard PASSWORD :'dash_pw';

CREATE SCHEMA IF NOT EXISTS audit AUTHORIZATION lsg_owner;
SET ROLE lsg_owner;

CREATE TABLE IF NOT EXISTS audit.events (
    id              uuid PRIMARY KEY,
    ts              timestamptz NOT NULL,
    user_id         text,
    role            text,
    status          int  NOT NULL,
    decision        text NOT NULL,       -- allow | flag | block | refused | error
    blocked_at      text,                -- input | output | null
    stream          boolean,
    latency_ms      int,
    model           text,
    codes           text[],
    owasp           text[],
    classifier_score real,
    findings        jsonb,
    risk            jsonb,
    documents       jsonb,
    masked          jsonb,
    prompt_sha256   text,
    excerpt         text                 -- first 200 characters, personal data masked
);
CREATE INDEX IF NOT EXISTS events_ts ON audit.events (ts DESC);
CREATE INDEX IF NOT EXISTS events_user_ts ON audit.events (user_id, ts DESC);

CREATE TABLE IF NOT EXISTS audit.admin_actions (
    id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    ts      timestamptz NOT NULL DEFAULT now(),
    actor   text NOT NULL,
    action  text NOT NULL,
    target  text,
    detail  jsonb
);

RESET ROLE;
REVOKE ALL ON SCHEMA audit FROM PUBLIC;
GRANT USAGE ON SCHEMA audit TO gateway, lsg_dashboard;
GRANT INSERT ON audit.events, audit.admin_actions TO gateway;
GRANT SELECT ON audit.events, audit.admin_actions TO lsg_dashboard;
GRANT INSERT ON audit.admin_actions TO lsg_dashboard;
