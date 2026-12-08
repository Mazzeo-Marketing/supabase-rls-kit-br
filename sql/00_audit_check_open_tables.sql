-- =============================================================================
-- 00_audit_check_open_tables.sql
-- Auditoria rápida de segurança no schema public do Supabase / PostgreSQL 16
-- =============================================================================

-- 1. Tabelas no schema public com RLS DESLIGADO (risco crítico)
SELECT
  schemaname,
  tablename,
  rowsecurity AS rls_ativado
FROM pg_tables
WHERE schemaname = 'public'
  AND rowsecurity = false
ORDER BY tablename;

-- 2. Tabelas com RLS ligado, mas SEM nenhuma política criada
SELECT
  t.tablename,
  COUNT(p.policyname) AS total_policies
FROM pg_tables t
LEFT JOIN pg_policies p
  ON p.schemaname = t.schemaname
 AND p.tablename = t.tablename
WHERE t.schemaname = 'public'
  AND t.rowsecurity = true
GROUP BY t.tablename
HAVING COUNT(p.policyname) = 0
ORDER BY t.tablename;

-- 3. Políticas permissivas demais: USING (true) em SELECT/UPDATE/DELETE
SELECT
  tablename,
  policyname,
  cmd,
  roles,
  qual AS expressao_using
FROM pg_policies
WHERE schemaname = 'public'
  AND cmd IN ('SELECT', 'UPDATE', 'DELETE', 'ALL')
  AND lower(coalesce(qual, '')) IN ('true', '(true)')
ORDER BY tablename, policyname;

-- 4. Views no schema public sem security_invoker = true
SELECT
  c.relname AS view_name,
  coalesce(c.reloptions, ARRAY[]::text[]) AS opcoes
FROM pg_class c
JOIN pg_namespace n ON n.oid = c.relnamespace
WHERE n.nspname = 'public'
  AND c.relkind = 'v'
  AND NOT ('security_invoker=true' = ANY(coalesce(c.reloptions, ARRAY[]::text[])))
ORDER BY c.relname;
