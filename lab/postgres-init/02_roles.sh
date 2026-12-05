#!/bin/sh
# Runs once, on the first Postgres start (empty pgdata volume), after 01_schemas.sql. Owner: Hamza (H-02).
# One login role per service, limited to its own schema (D-004):
#   red_svc -> schema red, blue_svc -> schema blue, grc_svc -> schema grc.
# Every role can also use schema common (shared tables) and public (the pgvector type).
# A role cannot see another service's schema.
set -eu

: "${RED_DB_PASSWORD:?is empty. Set it in .env, then reset the volume: docker compose --profile base down -v}"
: "${BLUE_DB_PASSWORD:?is empty. Set it in .env, then reset the volume: docker compose --profile base down -v}"
: "${GRC_DB_PASSWORD:?is empty. Set it in .env, then reset the volume: docker compose --profile base down -v}"

# The quoted 'SQL' stops the shell from expanding anything; psql fills in the :'name' variables safely.
psql -v ON_ERROR_STOP=1 --username "$POSTGRES_USER" --dbname "$POSTGRES_DB" \
    -v db="$POSTGRES_DB" \
    -v red_pw="$RED_DB_PASSWORD" -v blue_pw="$BLUE_DB_PASSWORD" -v grc_pw="$GRC_DB_PASSWORD" <<'SQL'
CREATE ROLE red_svc  LOGIN PASSWORD :'red_pw';
CREATE ROLE blue_svc LOGIN PASSWORD :'blue_pw';
CREATE ROLE grc_svc  LOGIN PASSWORD :'grc_pw';

-- Only the platform roles may connect to the database.
REVOKE ALL ON DATABASE :"db" FROM PUBLIC;
GRANT CONNECT ON DATABASE :"db" TO red_svc, blue_svc, grc_svc;

-- Each service owns its own schema and nothing else.
ALTER SCHEMA red  OWNER TO red_svc;
ALTER SCHEMA blue OWNER TO blue_svc;
ALTER SCHEMA grc  OWNER TO grc_svc;

ALTER ROLE red_svc  SET search_path = red, common, public;
ALTER ROLE blue_svc SET search_path = blue, common, public;
ALTER ROLE grc_svc  SET search_path = grc, common, public;

-- Shared tables in common (for example the dead-letter table, H-08) are created by the admin role;
-- every service may read and write their rows but not drop or change the tables.
GRANT USAGE ON SCHEMA common TO red_svc, blue_svc, grc_svc;
ALTER DEFAULT PRIVILEGES IN SCHEMA common GRANT SELECT, INSERT, UPDATE ON TABLES TO red_svc, blue_svc, grc_svc;
ALTER DEFAULT PRIVILEGES IN SCHEMA common GRANT USAGE, SELECT ON SEQUENCES TO red_svc, blue_svc, grc_svc;
SQL

echo "TRIAD: created roles red_svc, blue_svc, grc_svc"
