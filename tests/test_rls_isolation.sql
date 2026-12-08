-- =============================================================================
-- test_rls_isolation.sql
-- Suíte real de isolamento multi-tenant, RBAC, views security_invoker e anon
-- Falha imediatamente com RAISE EXCEPTION diante de qualquer vazamento!
-- =============================================================================

\set ON_ERROR_STOP on

BEGIN;

-- ---------------------------------------------------------------------------
-- 1. Seed sintético de 2 organizações independentes (Org A e Org B)
-- ---------------------------------------------------------------------------
INSERT INTO public.organizacoes (id, nome, slug) VALUES
  ('11111111-1111-4111-8111-111111111111', 'Clínica Modelo Paulista', 'clinica-paulista'),
  ('22222222-2222-4222-8222-222222222222', 'Clínica Modelo Carioca',  'clinica-carioca');

-- Usuários sintéticos:
-- dono_a      = aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1 (dono da Org A)
-- atendente_a = aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2 (atendente da Org A)
-- dono_b      = bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1 (dono da Org B)
-- intruso     = cccccccc-cccc-4ccc-8ccc-ccccccccccc1 (logado sem nenhuma org)
INSERT INTO public.membros_organizacao (org_id, user_id, papel, ativo) VALUES
  ('11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', 'dono', true),
  ('11111111-1111-4111-8111-111111111111', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', 'atendente', true),
  ('22222222-2222-4222-8222-222222222222', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1', 'dono', true);

INSERT INTO public.clientes (id, org_id, nome, email, telefone) VALUES
  ('11111111-aaaa-4111-8111-000000000001', '11111111-1111-4111-8111-111111111111', 'Paciente Alfa', 'alfa@exemplo.invalid', '5511900000001'),
  ('22222222-bbbb-4222-8222-000000000001', '22222222-2222-4222-8222-222222222222', 'Paciente Beta', 'beta@exemplo.invalid', '5521900000002');

INSERT INTO public.atendimentos (org_id, cliente_id, status, resumo) VALUES
  ('11111111-1111-4111-8111-111111111111', '11111111-aaaa-4111-8111-000000000001', 'aberto', 'Avaliação inicial A'),
  ('22222222-2222-4222-8222-222222222222', '22222222-bbbb-4222-8222-000000000001', 'aberto', 'Avaliação inicial B');

INSERT INTO public.prontuarios_lgpd (org_id, cliente_id, anotacao_clinica) VALUES
  ('11111111-1111-4111-8111-111111111111', '11111111-aaaa-4111-8111-000000000001', 'Prontuário sensível sintético A'),
  ('22222222-2222-4222-8222-222222222222', '22222222-bbbb-4222-8222-000000000001', 'Prontuário sensível sintético B');

INSERT INTO public.cobrancas_pix (org_id, cliente_id, valor_centavos, status) VALUES
  ('11111111-1111-4111-8111-111111111111', '11111111-aaaa-4111-8111-000000000001', 25000, 'pago'),
  ('22222222-2222-4222-8222-222222222222', '22222222-bbbb-4222-8222-000000000001', 49000, 'pago');

-- ---------------------------------------------------------------------------
-- 2. Auditoria estrutural: 0 tabelas abertas, 0 views sem security_invoker
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  v_open_tables INTEGER;
  v_bad_views INTEGER;
  v_using_true INTEGER;
BEGIN
  SELECT COUNT(*) INTO v_open_tables
  FROM pg_tables
  WHERE schemaname = 'public' AND rowsecurity = false;

  IF v_open_tables > 0 THEN
    RAISE EXCEPTION 'FALHA AUDITORIA: % tabela(s) em public com RLS desligado', v_open_tables;
  END IF;

  SELECT COUNT(*) INTO v_bad_views
  FROM pg_class c
  JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public'
    AND c.relkind = 'v'
    AND NOT ('security_invoker=true' = ANY(coalesce(c.reloptions, ARRAY[]::text[])));

  IF v_bad_views > 0 THEN
    RAISE EXCEPTION 'FALHA AUDITORIA: % view(s) sem security_invoker=true', v_bad_views;
  END IF;

  SELECT COUNT(*) INTO v_using_true
  FROM pg_policies
  WHERE schemaname = 'public'
    AND cmd IN ('SELECT', 'UPDATE', 'DELETE', 'ALL')
    AND lower(coalesce(qual, '')) IN ('true', '(true)');

  IF v_using_true > 0 THEN
    RAISE EXCEPTION 'FALHA AUDITORIA: % policy(ies) com USING(true)', v_using_true;
  END IF;

  RAISE NOTICE '[PASS] Auditoria estrutural: 0 tabelas abertas, 0 views vulneráveis, 0 USING(true)';
END
$$;

-- ---------------------------------------------------------------------------
-- 3. Teste ROLE anon: bloqueada em leitura privada; liberada só p/ INSERT lead
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  v_blocked BOOLEAN := false;
BEGIN
  SET LOCAL ROLE anon;

  -- Tentativa de ler clientes como anon deve falhar com insufficient_privilege
  BEGIN
    PERFORM COUNT(*) FROM public.clientes;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := true;
  END;

  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FALHA ANON: role anon conseguiu ler public.clientes';
  END IF;

  -- Tentativa de ler leads_publicos como anon deve falhar
  v_blocked := false;
  BEGIN
    PERFORM COUNT(*) FROM public.leads_publicos;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := true;
  END;

  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FALHA ANON: role anon conseguiu ler public.leads_publicos';
  END IF;

  -- Tentativa de ler view resumo_clientes_org como anon deve falhar
  v_blocked := false;
  BEGIN
    PERFORM COUNT(*) FROM public.resumo_clientes_org;
  EXCEPTION WHEN insufficient_privilege THEN
    v_blocked := true;
  END;

  IF NOT v_blocked THEN
    RAISE EXCEPTION 'FALHA ANON: role anon conseguiu ler view resumo_clientes_org';
  END IF;

  -- Formulário público: INSERT válido em leads_publicos DEVE funcionar
  INSERT INTO public.leads_publicos (org_id, nome, whatsapp, mensagem)
  VALUES ('11111111-1111-4111-8111-111111111111', 'Visitante Teste', '5511999990000', 'Quero orçamento');

  RESET ROLE;
  RAISE NOTICE '[PASS] Role anon: leitura privada bloqueada, INSERT público em leads_publicos permitido';
END
$$;

-- ---------------------------------------------------------------------------
-- 4. Teste Tenant A (dono_a): lê 100% da Org A e 0 linhas da Org B
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  v_count INTEGER;
  v_leak INTEGER;
  v_view_total BIGINT;
  v_updated INTEGER;
  v_insert_blocked BOOLEAN := false;
BEGIN
  PERFORM set_config('request.jwt.claim.sub', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1', true);
  SET LOCAL ROLE authenticated;

  SELECT COUNT(*) INTO v_count FROM public.clientes;
  SELECT COUNT(*) INTO v_leak FROM public.clientes WHERE org_id = '22222222-2222-4222-8222-222222222222';
  IF v_count <> 1 OR v_leak <> 0 THEN
    RAISE EXCEPTION 'FALHA ISOLAMENTO DONO A (clientes): total=%, leak_org_b=%', v_count, v_leak;
  END IF;

  SELECT COUNT(*) INTO v_count FROM public.prontuarios_lgpd;
  SELECT COUNT(*) INTO v_leak FROM public.prontuarios_lgpd WHERE org_id = '22222222-2222-4222-8222-222222222222';
  IF v_count <> 1 OR v_leak <> 0 THEN
    RAISE EXCEPTION 'FALHA ISOLAMENTO DONO A (prontuarios_lgpd): total=%, leak_org_b=%', v_count, v_leak;
  END IF;

  -- View com security_invoker deve somar apenas os R$ 250,00 (25000 centavos) da Org A
  SELECT COALESCE(SUM(total_centavos), 0) INTO v_view_total FROM public.resumo_cobrancas_org;
  IF v_view_total <> 25000 THEN
    RAISE EXCEPTION 'FALHA VIEW SECURITY_INVOKER DONO A: esperado 25000, obtido %', v_view_total;
  END IF;

  -- Tentativa de UPDATE cross-tenant deve afetar 0 linhas
  UPDATE public.clientes SET nome = 'Invadido' WHERE org_id = '22222222-2222-4222-8222-222222222222';
  GET DIAGNOSTICS v_updated = ROW_COUNT;
  IF v_updated <> 0 THEN
    RAISE EXCEPTION 'FALHA CROSS-TENANT UPDATE: dono_a alterou % linhas da Org B', v_updated;
  END IF;

  -- Tentativa de INSERT cross-tenant deve falhar na policy WITH CHECK
  BEGIN
    INSERT INTO public.clientes (org_id, nome)
    VALUES ('22222222-2222-4222-8222-222222222222', 'Cliente Injetado');
  EXCEPTION WHEN insufficient_privilege THEN
    v_insert_blocked := true;
  END;

  IF NOT v_insert_blocked THEN
    RAISE EXCEPTION 'FALHA CROSS-TENANT INSERT: dono_a inseriu linha na Org B';
  END IF;

  RESET ROLE;
  RAISE NOTICE '[PASS] Tenant A (dono_a): 0 vazamentos em tabelas e views, escrita cross-tenant bloqueada';
END
$$;

-- ---------------------------------------------------------------------------
-- 5. Teste RBAC (atendente_a): lê clientes da Org A, bloqueado em prontuarios_lgpd e DELETE
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  v_clientes INTEGER;
  v_prontuarios INTEGER;
  v_deleted INTEGER;
  v_membro_blocked BOOLEAN := false;
BEGIN
  PERFORM set_config('request.jwt.claim.sub', 'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa2', true);
  SET LOCAL ROLE authenticated;

  SELECT COUNT(*) INTO v_clientes FROM public.clientes;
  IF v_clientes <> 1 THEN
    RAISE EXCEPTION 'FALHA RBAC ATENDENTE: esperado 1 cliente da Org A, obtido %', v_clientes;
  END IF;

  -- Atendente NÃO pode ler prontuarios_lgpd (restrito a dono/gestor)
  SELECT COUNT(*) INTO v_prontuarios FROM public.prontuarios_lgpd;
  IF v_prontuarios <> 0 THEN
    RAISE EXCEPTION 'FALHA RBAC LGPD: atendente leu % prontuário(s) sensível(is)', v_prontuarios;
  END IF;

  -- Atendente NÃO pode apagar cliente (DELETE restrito a dono/gestor)
  DELETE FROM public.clientes WHERE id = '11111111-aaaa-4111-8111-000000000001';
  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  IF v_deleted <> 0 THEN
    RAISE EXCEPTION 'FALHA RBAC DELETE: atendente apagou % cliente(s)', v_deleted;
  END IF;

  -- Atendente NÃO pode se promover ou adicionar membros
  BEGIN
    INSERT INTO public.membros_organizacao (org_id, user_id, papel)
    VALUES ('11111111-1111-4111-8111-111111111111', 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1', 'dono');
  EXCEPTION WHEN insufficient_privilege THEN
    v_membro_blocked := true;
  END;

  IF NOT v_membro_blocked THEN
    RAISE EXCEPTION 'FALHA RBAC ESCALADA: atendente conseguiu inserir membro';
  END IF;

  RESET ROLE;
  RAISE NOTICE '[PASS] RBAC (atendente_a): lê clientes, bloqueado em prontuarios_lgpd, DELETE e escalada';
END
$$;

-- ---------------------------------------------------------------------------
-- 6. Teste Tenant B (dono_b) e usuário autenticado sem organização (intruso)
-- ---------------------------------------------------------------------------
DO $$
DECLARE
  v_count_b INTEGER;
  v_leak_a INTEGER;
  v_intruso_count INTEGER;
BEGIN
  PERFORM set_config('request.jwt.claim.sub', 'bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1', true);
  SET LOCAL ROLE authenticated;

  SELECT COUNT(*) INTO v_count_b FROM public.clientes;
  SELECT COUNT(*) INTO v_leak_a FROM public.clientes WHERE org_id = '11111111-1111-4111-8111-111111111111';
  IF v_count_b <> 1 OR v_leak_a <> 0 THEN
    RAISE EXCEPTION 'FALHA ISOLAMENTO DONO B: total=%, leak_org_a=%', v_count_b, v_leak_a;
  END IF;

  RESET ROLE;

  PERFORM set_config('request.jwt.claim.sub', 'cccccccc-cccc-4ccc-8ccc-ccccccccccc1', true);
  SET LOCAL ROLE authenticated;

  SELECT
    (SELECT COUNT(*) FROM public.organizacoes) +
    (SELECT COUNT(*) FROM public.clientes) +
    (SELECT COUNT(*) FROM public.atendimentos) +
    (SELECT COUNT(*) FROM public.prontuarios_lgpd) +
    (SELECT COUNT(*) FROM public.cobrancas_pix) +
    (SELECT COUNT(*) FROM public.leads_publicos)
  INTO v_intruso_count;

  IF v_intruso_count <> 0 THEN
    RAISE EXCEPTION 'FALHA INTRUSO AUTENTICADO: leu % linhas sem pertencer a nenhuma org', v_intruso_count;
  END IF;

  RESET ROLE;
  RAISE NOTICE '[PASS] Tenant B e intruso autenticado: isolamento total verificado (0 linhas vazadas)';
END
$$;

ROLLBACK;
