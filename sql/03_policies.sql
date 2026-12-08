-- =============================================================================
-- 03_policies.sql
-- Ativação obrigatória de RLS, revogação de anon e políticas RBAC por tabela
-- =============================================================================

-- 1. Ativar e forçar RLS em 100% das tabelas do schema public
ALTER TABLE public.organizacoes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.organizacoes FORCE ROW LEVEL SECURITY;

ALTER TABLE public.membros_organizacao ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.membros_organizacao FORCE ROW LEVEL SECURITY;

ALTER TABLE public.clientes ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.clientes FORCE ROW LEVEL SECURITY;

ALTER TABLE public.atendimentos ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.atendimentos FORCE ROW LEVEL SECURITY;

ALTER TABLE public.prontuarios_lgpd ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.prontuarios_lgpd FORCE ROW LEVEL SECURITY;

ALTER TABLE public.cobrancas_pix ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.cobrancas_pix FORCE ROW LEVEL SECURITY;

ALTER TABLE public.leads_publicos ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.leads_publicos FORCE ROW LEVEL SECURITY;

-- 2. Privilégios mínimos: bloquear role anon em tabelas privadas
REVOKE ALL ON public.organizacoes FROM anon;
REVOKE ALL ON public.membros_organizacao FROM anon;
REVOKE ALL ON public.clientes FROM anon;
REVOKE ALL ON public.atendimentos FROM anon;
REVOKE ALL ON public.prontuarios_lgpd FROM anon;
REVOKE ALL ON public.cobrancas_pix FROM anon;
REVOKE ALL ON public.leads_publicos FROM anon;

-- Formulário público: anon só pode enviar INSERT (nunca ler, editar ou apagar)
GRANT INSERT ON public.leads_publicos TO anon;

-- Usuários autenticados operam sempre filtrados pelas políticas RLS abaixo
GRANT SELECT, INSERT, UPDATE, DELETE ON public.organizacoes TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.membros_organizacao TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.clientes TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.atendimentos TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.prontuarios_lgpd TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.cobrancas_pix TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.leads_publicos TO authenticated;

-- 3. Políticas: organizacoes
CREATE POLICY organizacoes_select_membro
  ON public.organizacoes FOR SELECT TO authenticated
  USING (public.eh_membro_org(id));

CREATE POLICY organizacoes_update_dono
  ON public.organizacoes FOR UPDATE TO authenticated
  USING (public.tem_papel_org(id, ARRAY['dono']))
  WITH CHECK (public.tem_papel_org(id, ARRAY['dono']));

-- 4. Políticas: membros_organizacao
CREATE POLICY membros_select_mesma_org
  ON public.membros_organizacao FOR SELECT TO authenticated
  USING (public.eh_membro_org(org_id));

CREATE POLICY membros_insert_dono_gestor
  ON public.membros_organizacao FOR INSERT TO authenticated
  WITH CHECK (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

CREATE POLICY membros_update_dono
  ON public.membros_organizacao FOR UPDATE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono']))
  WITH CHECK (public.tem_papel_org(org_id, ARRAY['dono']));

CREATE POLICY membros_delete_dono
  ON public.membros_organizacao FOR DELETE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono']));

-- 5. Políticas: clientes
CREATE POLICY clientes_select_membro
  ON public.clientes FOR SELECT TO authenticated
  USING (public.eh_membro_org(org_id));

CREATE POLICY clientes_insert_membro
  ON public.clientes FOR INSERT TO authenticated
  WITH CHECK (public.eh_membro_org(org_id));

CREATE POLICY clientes_update_membro
  ON public.clientes FOR UPDATE TO authenticated
  USING (public.eh_membro_org(org_id))
  WITH CHECK (public.eh_membro_org(org_id));

CREATE POLICY clientes_delete_dono_gestor
  ON public.clientes FOR DELETE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

-- 6. Políticas: atendimentos
CREATE POLICY atendimentos_select_membro
  ON public.atendimentos FOR SELECT TO authenticated
  USING (public.eh_membro_org(org_id));

CREATE POLICY atendimentos_insert_membro
  ON public.atendimentos FOR INSERT TO authenticated
  WITH CHECK (public.eh_membro_org(org_id));

CREATE POLICY atendimentos_update_membro
  ON public.atendimentos FOR UPDATE TO authenticated
  USING (public.eh_membro_org(org_id))
  WITH CHECK (public.eh_membro_org(org_id));

CREATE POLICY atendimentos_delete_dono_gestor
  ON public.atendimentos FOR DELETE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

-- 7. Políticas: prontuarios_lgpd (dados sensíveis restritos a dono/gestor)
CREATE POLICY prontuarios_select_dono_gestor
  ON public.prontuarios_lgpd FOR SELECT TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

CREATE POLICY prontuarios_insert_dono_gestor
  ON public.prontuarios_lgpd FOR INSERT TO authenticated
  WITH CHECK (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

CREATE POLICY prontuarios_update_dono_gestor
  ON public.prontuarios_lgpd FOR UPDATE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']))
  WITH CHECK (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

CREATE POLICY prontuarios_delete_dono
  ON public.prontuarios_lgpd FOR DELETE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono']));

-- 8. Políticas: cobrancas_pix
CREATE POLICY cobrancas_select_membro
  ON public.cobrancas_pix FOR SELECT TO authenticated
  USING (public.eh_membro_org(org_id));

CREATE POLICY cobrancas_insert_dono_gestor
  ON public.cobrancas_pix FOR INSERT TO authenticated
  WITH CHECK (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

CREATE POLICY cobrancas_update_dono_gestor
  ON public.cobrancas_pix FOR UPDATE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']))
  WITH CHECK (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));

-- 9. Políticas: leads_publicos (INSERT público com campos obrigatórios; leitura só para membros da org)
CREATE POLICY leads_publicos_insert_anon
  ON public.leads_publicos FOR INSERT TO anon
  WITH CHECK (
    org_id IS NOT NULL
    AND length(trim(nome)) >= 2
    AND length(trim(whatsapp)) >= 10
  );

CREATE POLICY leads_publicos_select_membro
  ON public.leads_publicos FOR SELECT TO authenticated
  USING (public.eh_membro_org(org_id));

CREATE POLICY leads_publicos_delete_dono_gestor
  ON public.leads_publicos FOR DELETE TO authenticated
  USING (public.tem_papel_org(org_id, ARRAY['dono', 'gestor']));
