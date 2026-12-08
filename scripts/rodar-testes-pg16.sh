#!/usr/bin/env bash
set -euo pipefail

if [[ -z "${DATABASE_URL:-}" ]]; then
  echo "Erro: defina DATABASE_URL apontando para um PostgreSQL 16 de teste." >&2
  exit 1
fi

echo "==> 1/5 Configurando roles mock do Supabase (anon, authenticated, auth.uid)"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f tests/setup_mock_supabase_auth.sql

echo "==> 2/5 Aplicando schema multi-tenant (sql/01_schema.sql)"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/01_schema.sql

echo "==> 3/5 Aplicando helpers SECURITY DEFINER (sql/02_rls_helpers.sql)"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/02_rls_helpers.sql

echo "==> 4/5 Aplicando políticas RLS e views security_invoker (03 + 04)"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/03_policies.sql
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f sql/04_views_security_invoker.sql

echo "==> 5/5 Executando suíte de isolamento cross-tenant e RBAC (tests/test_rls_isolation.sql)"
psql "$DATABASE_URL" -v ON_ERROR_STOP=1 -f tests/test_rls_isolation.sql

echo "OK: Suíte PostgreSQL 16 concluída com 0 vazamentos."
