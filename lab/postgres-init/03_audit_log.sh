#!/bin/sh
# Shared append-only audit log (H-11, SRS M01-06, stretch E04-01) and the console's login role. Owner: Hamza.
# Runs on the first Postgres start after 02_roles.sh. Safe to run again on an existing database:
#   docker compose exec -T postgres sh /docker-entrypoint-initdb.d/03_audit_log.sh
#
# common.audit_log: who (actor, role), what (action, target), why (reason), when (set by the database), which page or
# service wrote it (source). Every service role and console_svc may INSERT and SELECT, nobody may UPDATE or DELETE
# (privileges and a trigger). Each row stores the hash of the previous row; common.audit_verify() finds any edit.
set -eu

: "${CONSOLE_DB_PASSWORD:?is empty. Set it in .env (see .env.example)}"

psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v db="$POSTGRES_DB" -v console_pw="$CONSOLE_DB_PASSWORD" <<'SQL'
-- Console login role (D-004): no schema of its own, only the audit log in common.
SELECT format('CREATE ROLE console_svc LOGIN PASSWORD %L', :'console_pw')
WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'console_svc') \gexec
GRANT CONNECT ON DATABASE :"db" TO console_svc;
GRANT USAGE ON SCHEMA common TO console_svc;
ALTER ROLE console_svc SET search_path = common, public;

CREATE SEQUENCE IF NOT EXISTS common.audit_log_id_seq;
CREATE TABLE IF NOT EXISTS common.audit_log (
    id          bigint PRIMARY KEY,          -- set by the trigger, in the order rows are chained
    occurred_at timestamptz NOT NULL,        -- set by the trigger: a writer cannot back-date a row
    actor       text NOT NULL,               -- synthetic user, e.g. s.analyst
    role        text NOT NULL,               -- red_operator, soc_analyst, ciso, admin, or a service name
    action      text NOT NULL,               -- e.g. containment.approve, risk.signoff, red.run.start
    target      text NOT NULL DEFAULT '',    -- what it acted on: incident ID, run ID, asset, IP
    reason      text NOT NULL DEFAULT '',
    details     jsonb NOT NULL DEFAULT '{}',
    source      text NOT NULL,               -- which page or service wrote the row
    prev_hash   text NOT NULL,
    row_hash    text NOT NULL
);
CREATE INDEX IF NOT EXISTS audit_log_occurred ON common.audit_log (occurred_at);

-- sha256 over the previous hash and every field, separated by the unit separator (0x1f).
CREATE OR REPLACE FUNCTION common.audit_row_hash(prev text, at timestamptz, actor text, role text, action text,
                                                 target text, reason text, details jsonb, source text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
    SELECT encode(sha256(convert_to(concat_ws(chr(31), prev,
        to_char(at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"'),
        actor, role, action, target, reason, details::text, source), 'UTF8')), 'hex')
$$;

CREATE OR REPLACE FUNCTION common.audit_chain() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    PERFORM pg_advisory_xact_lock(hashtext('common.audit_log'));   -- one writer at a time: a single chain
    NEW.id := nextval('common.audit_log_id_seq');
    NEW.occurred_at := clock_timestamp();
    NEW.prev_hash := coalesce((SELECT row_hash FROM common.audit_log ORDER BY id DESC LIMIT 1), repeat('0', 64));
    NEW.row_hash := common.audit_row_hash(NEW.prev_hash, NEW.occurred_at, NEW.actor, NEW.role, NEW.action,
                                          NEW.target, NEW.reason, NEW.details, NEW.source);
    RETURN NEW;
END $$;

CREATE OR REPLACE FUNCTION common.audit_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    RAISE EXCEPTION 'common.audit_log is append-only (% refused)', TG_OP;
END $$;

DROP TRIGGER IF EXISTS audit_chain ON common.audit_log;
CREATE TRIGGER audit_chain BEFORE INSERT ON common.audit_log FOR EACH ROW EXECUTE FUNCTION common.audit_chain();
DROP TRIGGER IF EXISTS audit_no_change ON common.audit_log;
CREATE TRIGGER audit_no_change BEFORE UPDATE OR DELETE ON common.audit_log
    FOR EACH ROW EXECUTE FUNCTION common.audit_append_only();
DROP TRIGGER IF EXISTS audit_no_truncate ON common.audit_log;
CREATE TRIGGER audit_no_truncate BEFORE TRUNCATE ON common.audit_log
    FOR EACH STATEMENT EXECUTE FUNCTION common.audit_append_only();

-- Returns one row per problem; no rows = the chain is intact.
CREATE OR REPLACE FUNCTION common.audit_verify() RETURNS TABLE (bad_id bigint, problem text)
LANGUAGE plpgsql STABLE AS $$
DECLARE r record; expected_prev text := repeat('0', 64);
BEGIN
    FOR r IN SELECT * FROM common.audit_log ORDER BY id LOOP
        IF r.prev_hash <> expected_prev THEN
            bad_id := r.id; problem := 'prev_hash does not match the row before (row removed or inserted)'; RETURN NEXT;
        END IF;
        IF r.row_hash <> common.audit_row_hash(r.prev_hash, r.occurred_at, r.actor, r.role, r.action, r.target,
                                               r.reason, r.details, r.source) THEN
            bad_id := r.id; problem := 'row content changed after it was written'; RETURN NEXT;
        END IF;
        expected_prev := r.row_hash;
    END LOOP;
END $$;

-- Read and append only, for every platform role.
REVOKE ALL ON common.audit_log FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON common.audit_log FROM red_svc, blue_svc, grc_svc;
GRANT SELECT, INSERT ON common.audit_log TO red_svc, blue_svc, grc_svc, console_svc;
GRANT USAGE ON SEQUENCE common.audit_log_id_seq TO red_svc, blue_svc, grc_svc, console_svc;
GRANT EXECUTE ON FUNCTION common.audit_verify() TO red_svc, blue_svc, grc_svc, console_svc;
SQL

echo "TRIAD: common.audit_log ready (append-only, hash-chained); role console_svc"
