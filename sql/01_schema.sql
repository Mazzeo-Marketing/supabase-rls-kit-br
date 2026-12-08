-- =============================================================================
-- 01_schema.sql
-- Schema multi-tenant com RBAC (dono, gestor, atendente) e separação LGPD
-- Compatível com Supabase e PostgreSQL 16+
-- =============================================================================

CREATE TABLE IF NOT EXISTS public.organizacoes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  nome TEXT NOT NULL,
  slug TEXT NOT NULL UNIQUE,
  cnpj TEXT,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.membros_organizacao (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizacoes(id) ON DELETE CASCADE,
  user_id UUID NOT NULL,
  papel TEXT NOT NULL CHECK (papel IN ('dono', 'gestor', 'atendente')),
  ativo BOOLEAN NOT NULL DEFAULT true,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (org_id, user_id)
);

CREATE TABLE IF NOT EXISTS public.clientes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizacoes(id) ON DELETE CASCADE,
  nome TEXT NOT NULL,
  email TEXT,
  telefone TEXT,
  origem TEXT DEFAULT 'organico',
  criado_por UUID,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.atendimentos (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizacoes(id) ON DELETE CASCADE,
  cliente_id UUID NOT NULL REFERENCES public.clientes(id) ON DELETE CASCADE,
  responsavel_user_id UUID,
  status TEXT NOT NULL DEFAULT 'aberto' CHECK (status IN ('aberto', 'em_andamento', 'concluido', 'cancelado')),
  resumo TEXT,
  agendado_para TIMESTAMPTZ,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Dados pessoais sensíveis (Art. 5º, II da LGPD): acesso restrito a dono e gestor
CREATE TABLE IF NOT EXISTS public.prontuarios_lgpd (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizacoes(id) ON DELETE CASCADE,
  cliente_id UUID NOT NULL REFERENCES public.clientes(id) ON DELETE CASCADE,
  anotacao_clinica TEXT NOT NULL,
  consentimento_registrado_em TIMESTAMPTZ NOT NULL DEFAULT now(),
  atualizado_por UUID,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Cobranças Pix / Boleto com valores sempre em centavos inteiros
CREATE TABLE IF NOT EXISTS public.cobrancas_pix (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizacoes(id) ON DELETE CASCADE,
  cliente_id UUID NOT NULL REFERENCES public.clientes(id) ON DELETE CASCADE,
  valor_centavos INTEGER NOT NULL CHECK (valor_centavos > 0),
  status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente', 'pago', 'vencido', 'estornado')),
  referencia_externa TEXT,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Formulário público de captação (anon pode inserir, mas nunca ler)
CREATE TABLE IF NOT EXISTS public.leads_publicos (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  org_id UUID NOT NULL REFERENCES public.organizacoes(id) ON DELETE CASCADE,
  nome TEXT NOT NULL,
  whatsapp TEXT NOT NULL,
  mensagem TEXT,
  criado_em TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Índices obrigatórios para evitar sequential scan sob policies RLS
CREATE INDEX IF NOT EXISTS idx_membros_org_user ON public.membros_organizacao (user_id, org_id) WHERE ativo = true;
CREATE INDEX IF NOT EXISTS idx_membros_org_papel ON public.membros_organizacao (org_id, user_id, papel) WHERE ativo = true;
CREATE INDEX IF NOT EXISTS idx_clientes_org ON public.clientes (org_id);
CREATE INDEX IF NOT EXISTS idx_atendimentos_org ON public.atendimentos (org_id);
CREATE INDEX IF NOT EXISTS idx_prontuarios_org ON public.prontuarios_lgpd (org_id);
CREATE INDEX IF NOT EXISTS idx_cobrancas_org ON public.cobrancas_pix (org_id);
CREATE INDEX IF NOT EXISTS idx_leads_publicos_org ON public.leads_publicos (org_id);
