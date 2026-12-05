-- Created on first Postgres start (docker-entrypoint-initdb.d). Owner: Hamza (H-02).
CREATE EXTENSION IF NOT EXISTS vector;
CREATE SCHEMA IF NOT EXISTS common;
CREATE SCHEMA IF NOT EXISTS red;
CREATE SCHEMA IF NOT EXISTS blue;
CREATE SCHEMA IF NOT EXISTS grc;
-- Login roles per service (D-004): 02_roles.sh.
