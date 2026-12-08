-- =============================================================================
-- 04_views_security_invoker.sql
-- Views com security_invoker = true (obedecem 100% ao RLS de quem consulta)
-- =============================================================================

CREATE OR REPLACE VIEW public.resumo_clientes_org
WITH (security_invoker = true) AS
SELECT
  c.org_id,
  c.id AS cliente_id,
  c.nome,
  c.origem,
  COUNT(a.id) AS total_atendimentos,
  MAX(a.criado_em) AS ultimo_atendimento_em
FROM public.clientes AS c
LEFT JOIN public.atendimentos AS a
  ON a.cliente_id = c.id
 AND a.org_id = c.org_id
GROUP BY c.org_id, c.id, c.nome, c.origem;

CREATE OR REPLACE VIEW public.resumo_cobrancas_org
WITH (security_invoker = true) AS
SELECT
  cp.org_id,
  cp.status,
  COUNT(*) AS quantidade,
  SUM(cp.valor_centavos) AS total_centavos
FROM public.cobrancas_pix AS cp
GROUP BY cp.org_id, cp.status;

REVOKE ALL ON public.resumo_clientes_org FROM anon;
REVOKE ALL ON public.resumo_cobrancas_org FROM anon;

GRANT SELECT ON public.resumo_clientes_org TO authenticated;
GRANT SELECT ON public.resumo_cobrancas_org TO authenticated;
