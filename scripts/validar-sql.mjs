#!/usr/bin/env node
import { readFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const CHECK_URLS = process.argv.includes("--check-urls");
const errors = [];

const schemaSql = readFileSync(join(ROOT, "sql/01_schema.sql"), "utf8");
const helpersSql = readFileSync(join(ROOT, "sql/02_rls_helpers.sql"), "utf8");
const policiesSql = readFileSync(join(ROOT, "sql/03_policies.sql"), "utf8");
const viewsSql = readFileSync(join(ROOT, "sql/04_views_security_invoker.sql"), "utf8");
const storageSql = readFileSync(join(ROOT, "sql/05_storage_policies.sql"), "utf8");
const readme = readFileSync(join(ROOT, "README.md"), "utf8");

// 1. Every table created in 01_schema.sql MUST have ENABLE + FORCE RLS in 03_policies.sql
const tables = [...schemaSql.matchAll(/CREATE TABLE IF NOT EXISTS public\.([a-z0-9_]+)/gi)].map((m) => m[1]);
if (tables.length < 6) {
  errors.push(`Esperado ao menos 6 tabelas em sql/01_schema.sql, encontradas ${tables.length}`);
}

for (const table of tables) {
  const enableRe = new RegExp(`ALTER TABLE public\\.${table}\\s+ENABLE ROW LEVEL SECURITY`, "i");
  const forceRe = new RegExp(`ALTER TABLE public\\.${table}\\s+FORCE ROW LEVEL SECURITY`, "i");
  if (!enableRe.test(policiesSql)) {
    errors.push(`Tabela public.${table} sem ENABLE ROW LEVEL SECURITY em sql/03_policies.sql`);
  }
  if (!forceRe.test(policiesSql)) {
    errors.push(`Tabela public.${table} sem FORCE ROW LEVEL SECURITY em sql/03_policies.sql`);
  }
}

// 2. Every SECURITY DEFINER function MUST pin SET search_path = ''
const fnBlocks = helpersSql.split(/CREATE OR REPLACE FUNCTION/i).slice(1);
if (fnBlocks.length < 3) {
  errors.push("Esperado ao menos 3 funções auxiliares em sql/02_rls_helpers.sql");
}
for (const block of fnBlocks) {
  if (/SECURITY DEFINER/i.test(block) && !/SET search_path\s*=\s*''/i.test(block)) {
    errors.push("Função SECURITY DEFINER sem 'SET search_path = ''' em sql/02_rls_helpers.sql");
  }
}

// 3. Every VIEW MUST declare WITH (security_invoker = true)
const viewBlocks = viewsSql.split(/CREATE OR REPLACE VIEW/i).slice(1);
if (viewBlocks.length < 2) {
  errors.push("Esperado ao menos 2 views em sql/04_views_security_invoker.sql");
}
for (const block of viewBlocks) {
  if (!/WITH\s*\(\s*security_invoker\s*=\s*true\s*\)/i.test(block)) {
    errors.push("View sem WITH (security_invoker = true) em sql/04_views_security_invoker.sql");
  }
}

// 4. Forbid USING (true) in policies/storage SQL
for (const [name, sql] of [["sql/03_policies.sql", policiesSql], ["sql/05_storage_policies.sql", storageSql]]) {
  if (/USING\s*\(\s*true\s*\)/i.test(sql)) {
    errors.push(`${name}: proibido USING (true) em políticas de segurança`);
  }
}

// 5. Verify canonical blog URLs
const blogUrls = new Set();
for (const m of readme.matchAll(/https:\/\/blog\.mazyos\.com\.br[^\s)"'`<>]*/g)) {
  blogUrls.add(m[0].replace(/[.,;:]+$/, ""));
}
if (blogUrls.size === 0) {
  errors.push("README.md sem links canônicos para blog.mazyos.com.br");
}

if (CHECK_URLS) {
  for (const url of [...blogUrls].sort()) {
    try {
      const res = await fetch(url, { method: "HEAD", redirect: "manual" });
      const status = res.status === 405 ? (await fetch(url, { redirect: "manual" })).status : res.status;
      if (status !== 200) {
        errors.push(`URL retornou HTTP ${status} (esperado 200): ${url}`);
      }
    } catch (err) {
      errors.push(`Falha ao validar URL ${url}: ${err.message}`);
    }
  }
}

if (errors.length > 0) {
  console.error("Falhas na validação de supabase-rls-kit-br:");
  for (const e of errors) console.error(` - ${e}`);
  process.exit(1);
}

console.log(
  `OK: ${tables.length} tabelas com ENABLE+FORCE RLS, ${fnBlocks.length} helpers SECURITY DEFINER com search_path travado, ${viewBlocks.length} views security_invoker=true e ${blogUrls.size} links blog.mazyos.com.br${CHECK_URLS ? " (todos HTTP 200)" : ""}.`
);
