-- =============================================================================
-- 05_storage_policies.sql
-- Políticas multi-tenant para Supabase Storage (storage.objects)
-- Convenção obrigatória de caminho: <org_id>/<arquivo>
-- =============================================================================

-- Criar buckets privados (executar no SQL Editor do Supabase)
INSERT INTO storage.buckets (id, name, public)
VALUES
  ('documentos-clientes', 'documentos-clientes', false),
  ('prontuarios-clinicos', 'prontuarios-clinicos', false)
ON CONFLICT (id) DO NOTHING;

-- Bucket documentos-clientes: qualquer membro ativo da organização lê e envia
CREATE POLICY storage_docs_select_membro
  ON storage.objects FOR SELECT TO authenticated
  USING (
    bucket_id = 'documentos-clientes'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.eh_membro_org(((storage.foldername(name))[1])::uuid)
  );

CREATE POLICY storage_docs_insert_membro
  ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'documentos-clientes'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.eh_membro_org(((storage.foldername(name))[1])::uuid)
  );

CREATE POLICY storage_docs_delete_dono_gestor
  ON storage.objects FOR DELETE TO authenticated
  USING (
    bucket_id = 'documentos-clientes'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.tem_papel_org(((storage.foldername(name))[1])::uuid, ARRAY['dono', 'gestor'])
  );

-- Bucket prontuarios-clinicos (LGPD sensível): restrito a dono e gestor
CREATE POLICY storage_prontuarios_select_dono_gestor
  ON storage.objects FOR SELECT TO authenticated
  USING (
    bucket_id = 'prontuarios-clinicos'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.tem_papel_org(((storage.foldername(name))[1])::uuid, ARRAY['dono', 'gestor'])
  );

CREATE POLICY storage_prontuarios_insert_dono_gestor
  ON storage.objects FOR INSERT TO authenticated
  WITH CHECK (
    bucket_id = 'prontuarios-clinicos'
    AND (storage.foldername(name))[1] ~* '^[0-9a-f-]{36}$'
    AND public.tem_papel_org(((storage.foldername(name))[1])::uuid, ARRAY['dono', 'gestor'])
  );
