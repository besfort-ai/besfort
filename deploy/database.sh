#!/bin/sh
# Makes the database and its two roles, or what is missing of them, and gives the roles the passwords
# from .env. It runs before every start. The role besfort owns the tables, and besfort_app is the one
# the app works with. Both are normal roles, because an administrator would skip the rules that keep
# organizations apart.
set -eu
psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres <<'SQL'
\getenv password BESFORT_DB_PASSWORD
\getenv app_password BESFORT_DB_APP_PASSWORD
SELECT 'CREATE ROLE besfort' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'besfort') \gexec
SELECT 'CREATE ROLE besfort_app' WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = 'besfort_app') \gexec
ALTER ROLE besfort LOGIN PASSWORD :'password';
ALTER ROLE besfort_app LOGIN PASSWORD :'app_password';
SELECT 'CREATE DATABASE besfort OWNER besfort' WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = 'besfort') \gexec
SQL
