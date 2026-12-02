-- Passwords are injected by Compose from .env and are never committed here.
-- This script is executed only when the PostgreSQL data volume is first created.
\getenv kc_db_password KC_DB_PASSWORD
\getenv portal_db_password PORTAL_DB_PASSWORD

SELECT format('CREATE USER keycloak WITH LOGIN PASSWORD %L', :'kc_db_password')
WHERE :'kc_db_password' <> ''
\gexec
SELECT format('CREATE DATABASE keycloak OWNER keycloak')
\gexec

SELECT format('CREATE USER portal WITH LOGIN PASSWORD %L', :'portal_db_password')
WHERE :'portal_db_password' <> ''
\gexec
SELECT format('CREATE DATABASE portal OWNER portal')
\gexec
