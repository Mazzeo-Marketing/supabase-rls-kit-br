-- =============================================================================
-- 02_rls_helpers.sql
-- Funções auxiliares SECURITY DEFINER com search_path travado
-- =============================================================================

CREATE OR REPLACE FUNCTION public.minhas_organizacoes()
RETURNS SETOF UUID
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT m.org_id
  FROM public.membros_organizacao AS m
  WHERE m.user_id = (SELECT auth.uid())
    AND m.ativo = true;
$$;

CREATE OR REPLACE FUNCTION public.eh_membro_org(p_org_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.membros_organizacao AS m
    WHERE m.org_id = p_org_id
      AND m.user_id = (SELECT auth.uid())
      AND m.ativo = true
  );
$$;

CREATE OR REPLACE FUNCTION public.tem_papel_org(p_org_id UUID, p_papeis TEXT[])
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = ''
AS $$
  SELECT EXISTS (
    SELECT 1
    FROM public.membros_organizacao AS m
    WHERE m.org_id = p_org_id
      AND m.user_id = (SELECT auth.uid())
      AND m.ativo = true
      AND m.papel = ANY(p_papeis)
  );
$$;

REVOKE ALL ON FUNCTION public.minhas_organizacoes() FROM PUBLIC;
REVOKE ALL ON FUNCTION public.eh_membro_org(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION public.tem_papel_org(UUID, TEXT[]) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION public.minhas_organizacoes() TO authenticated;
GRANT EXECUTE ON FUNCTION public.eh_membro_org(UUID) TO authenticated;
GRANT EXECUTE ON FUNCTION public.tem_papel_org(UUID, TEXT[]) TO authenticated;
