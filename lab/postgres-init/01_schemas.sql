-- Created on first Postgres start (docker-entrypoint-initdb.d). INF-04 owner: Hamza.
CREATE EXTENSION IF NOT EXISTS vector;
CREATE SCHEMA IF NOT EXISTS common;
CREATE SCHEMA IF NOT EXISTS red;
CREATE SCHEMA IF NOT EXISTS blue;
CREATE SCHEMA IF NOT EXISTS grc;
-- TODO INF-04: create one login role per service limited to its schema (D-004).
