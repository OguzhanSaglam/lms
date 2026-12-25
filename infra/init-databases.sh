#!/bin/sh
# Servis başına ayrı PostgreSQL kullanıcısı ve veritabanı oluşturur (docs/01 ADR-05).
# Yeniden çalıştırılabilir: var olan kullanıcı ve veritabanına dokunmaz.
set -e
: "${APP_DB_PASSWORD:?APP_DB_PASSWORD gerekli}"

for db in ${LMS_DATABASES:?LMS_DATABASES gerekli}; do
  psql -v ON_ERROR_STOP=1 -v db="$db" -v pw="$APP_DB_PASSWORD" --username "${POSTGRES_USER:-postgres}" --dbname "${POSTGRES_DB:-postgres}" <<-'EOSQL'
    SELECT format('CREATE ROLE %I LOGIN PASSWORD %L', :'db', :'pw') WHERE NOT EXISTS (SELECT FROM pg_roles WHERE rolname = :'db')\gexec
    SELECT format('CREATE DATABASE %I OWNER %I', :'db', :'db') WHERE NOT EXISTS (SELECT FROM pg_database WHERE datname = :'db')\gexec
    SELECT format('REVOKE CONNECT ON DATABASE %I FROM PUBLIC', :'db')\gexec
EOSQL
done
