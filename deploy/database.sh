#!/bin/sh
# Runs once, when the database is new. Besfort gets a normal role, because an administrator
# would skip the rules that keep organizations apart.
set -eu
psql -v ON_ERROR_STOP=1 --username "${POSTGRES_USER:-postgres}" --dbname postgres <<'SQL'
\getenv password BESFORT_DB_PASSWORD
CREATE ROLE besfort LOGIN PASSWORD :'password';
CREATE DATABASE besfort OWNER besfort;
SQL
