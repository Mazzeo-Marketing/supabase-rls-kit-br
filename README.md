# Supabase RLS Kit Brasil

Kit SQL multi-tenant (`org_id` + RBAC `dono`, `gestor`, `atendente`) com auditoria de tabelas abertas, políticas para dados sensíveis sob a LGPD, buckets privados no Storage, views `security_invoker = true` e **suíte real de testes de vazamento em PostgreSQL 16**.

Feito para quem constrói SaaS, CRMs e sistemas para clínicas ou empresas no Brasil usando Supabase e Next.js — e quer provar com teste automatizado que o Cliente A lê exatamente **0 linhas** do Cliente B e que a chave pública `anon` não baixa nenhuma tabela privada.

## Como funciona o isolamento no banco

```mermaid
flowchart TD
  U["Usuário logado (JWT Supabase)"] --> A["(select auth.uid())"]
  A --> M["public.membros_organizacao (org_id, user_id, papel, ativo)"]
  M -->|"eh_membro_org(org_id)"| T1["clientes / atendimentos / cobrancas_pix / leads_publicos"]
  M -->|"tem_papel_org(org_id, ['dono','gestor'])"| T2["prontuarios_lgpd + DELETE + Storage sensível"]
  T1 --> V["Views WITH (security_invoker = true)"]
  X["Role anon (chave pública)"] -.->|"Bloqueada via REVOKE"| T1
  X -->|"Somente INSERT validado"| L["leads_publicos"]
```

## Estrutura do kit

| Arquivo | O que entrega |
| --- | --- |
| [`sql/00_audit_check_open_tables.sql`](sql/00_audit_check_open_tables.sql) | Auditoria imediata de tabelas com RLS desligado, tabelas sem policy, policies `USING (true)` e views sem `security_invoker = true` |
| [`sql/01_schema.sql`](sql/01_schema.sql) | Tabelas multi-tenant (`organizacoes`, `membros_organizacao`, `clientes`, `atendimentos`, `prontuarios_lgpd`, `cobrancas_pix`, `leads_publicos`) com índices para RLS |
| [`sql/02_rls_helpers.sql`](sql/02_rls_helpers.sql) | Funções `SECURITY DEFINER` com `SET search_path = ''` (`minhas_organizacoes`, `eh_membro_org`, `tem_papel_org`) |
| [`sql/03_policies.sql`](sql/03_policies.sql) | `ENABLE` + `FORCE ROW LEVEL SECURITY`, `REVOKE ALL` de `anon` em dados privados e policies RBAC granulares |
| [`sql/04_views_security_invoker.sql`](sql/04_views_security_invoker.sql) | Views analíticas com `WITH (security_invoker = true)` que herdam o RLS do chamador |
| [`sql/05_storage_policies.sql`](sql/05_storage_policies.sql) | Políticas multi-tenant para buckets privados (`documentos-clientes` e `prontuarios-clinicos`) no Supabase Storage |
| [`examples/nextjs-ssr-supabase-server.ts`](examples/nextjs-ssr-supabase-server.ts) | Cliente SSR para Next.js App Router com `@supabase/ssr` e cookies (sem vazar `service_role`) |
| [`tests/test_rls_isolation.sql`](tests/test_rls_isolation.sql) | Suíte executável em PostgreSQL 16 testando Tenant A vs Tenant B, RBAC (`atendente`), intruso logado e `anon` |

## Como rodar a auditoria no seu Supabase hoje

1. Abra o **SQL Editor** do seu projeto Supabase.
2. Execute [`sql/00_audit_check_open_tables.sql`](sql/00_audit_check_open_tables.sql).
3. Qualquer linha retornada nas 4 consultas indica exposição real que precisa de ajuste imediato.

## Como rodar os testes reais em PostgreSQL 16

```bash
# Lint estático das regras de SQL e segurança
node scripts/validar-sql.mjs

# Suíte completa em PostgreSQL 16 (Docker ou instância local)
docker run --rm -d --name pg16-rls-test \
  -e POSTGRES_PASSWORD=rls_test_password \
  -e POSTGRES_DB=rls_kit_test \
  -p 5432:5432 postgres:16-alpine

DATABASE_URL="postgres://postgres:rls_test_password@127.0.0.1:5432/rls_kit_test" \
  bash scripts/rodar-testes-pg16.sh
```

A suíte valida automaticamente:
- **Auditoria estrutural:** 0 tabelas abertas, 0 views sem `security_invoker`, 0 `USING (true)`.
- **Role `anon`:** bloqueada para ler `clientes`, `leads_publicos` e views; liberada apenas para `INSERT` válido no formulário `leads_publicos`.
- **Tenant A (`dono_a`) vs Tenant B (`dono_b`):** cada um lê exatamente `0` linhas do outro em tabelas e views, com `INSERT`/`UPDATE` cross-tenant rejeitados.
- **RBAC (`atendente_a`):** lê `clientes` da própria organização, mas lê `0` linhas de `prontuarios_lgpd`, não consegue apagar clientes nem escalar privilégio em `membros_organizacao`.
- **Usuário autenticado sem organização:** lê `0` linhas em todo o banco.

## Guias completos em português

- [RLS no Supabase: como blindar dados e cumprir a LGPD](https://blog.mazyos.com.br/supabase/rls)
- [Autenticação no Supabase com Next.js](https://blog.mazyos.com.br/supabase/autenticacao)
- [Guia completo do Supabase](https://blog.mazyos.com.br/supabase)
- [Supabase MCP no Claude Code](https://blog.mazyos.com.br/supabase/mcp)
- [Integração Next.js + Supabase + Asaas](https://blog.mazyos.com.br/integracoes/nextjs-supabase-asaas)
- [Integração Next.js + Supabase + Clerk](https://blog.mazyos.com.br/integracoes/nextjs-supabase-clerk)
- [OAuth e JWT explicados na prática](https://blog.mazyos.com.br/glossario/oauth-jwt)

## Outros repositórios desta série

- [`claude-md-brasil`](https://github.com/Mazzeo-Marketing/claude-md-brasil) — kits PT-BR de `CLAUDE.md`, `AGENTS.md` e `.cursor/rules`
- [`n8n-whatsapp-templates-br`](https://github.com/Mazzeo-Marketing/n8n-whatsapp-templates-br) — workflows JSON de n8n para WhatsApp, Pix Asaas e Chatwoot
- [`awesome-mcp-ptbr`](https://github.com/Mazzeo-Marketing/awesome-mcp-ptbr) — catálogo curado em PT-BR de servidores MCP testados

## Licença

MIT — consulte [`LICENSE`](LICENSE).
