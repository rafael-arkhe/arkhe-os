#!/usr/bin/env node
/**
 * Validador de CI para catálogos i18n do Arkhe OS (pt-BR padrão + en-US).
 * Sem dependências externas (apenas módulos nativos do Node.js).
 *
 * Contrato de resolução do catálogo canônico (`resolveCatalogDirs`):
 * - `--catalog-dir <dir>` ou variável de ambiente `ARKHE_L10N_LOCALES_DIR`
 *   (se informados e ausentes, falha imediata com rc=1 sem fallback silencioso).
 * - Sem override explícito, busca determinística na ordem:
 *   1. `.i18n-kit/kernel/arkhe-l10n/locales` (job `ptbr-localization` em `.github/workflows/ci.yml`)
 *   2. `../arkhe-chain/kernel/arkhe-l10n/locales` (desenvolvimento local, `AGENTS.md`)
 * - Se nenhum existir, encerra fail-closed (rc=1) listando os caminhos esperados
 *   e as opções `--catalog-dir` / `ARKHE_L10N_LOCALES_DIR`.
 *
 * Chaves opcionais protegidas por `arkhe_l10n::contains_key("...")` no mesmo
 * arquivo são tratadas como opcionais com fallback verificado em runtime.
 */

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, "..", "..");

export const DEFAULT_CATALOG_CANDIDATES = [
  ".i18n-kit/kernel/arkhe-l10n/locales",
  "../arkhe-chain/kernel/arkhe-l10n/locales",
];

const SOURCE_DIRS = [
  "crates/arkhe-os-core/src",
  "crates/arkhe-os-verify/src",
  "crates/arkhe-ai-mcp/src",
  "crates/arkhe-cli-tui/src",
];

const FORBIDDEN_PT_PT_TERMS = {
  consola: "console",
  consolas: "consoles",
  paragem: "parada",
  paragens: "paradas",
  "ecrã": "tela",
  "ecrãs": "telas",
  registo: "registro",
  registos: "registros",
  artefacto: "artefato",
  artefactos: "artefatos",
  ficheiro: "arquivo",
  ficheiros: "arquivos",
  utilizador: "usuário",
  utilizadores: "usuários",
  "secção": "seção",
  "secções": "seções",
  "acção": "ação",
  "acções": "ações",
  "actualização": "atualização",
  "actualizações": "atualizações",
  actualizar: "atualizar",
  "canónico": "canônico",
  "canónica": "canônica",
  "monotónico": "monotônico",
  "monotónica": "monotônica",
  descodificado: "decodificado",
  descodificados: "decodificados",
  "de facto": "de fato",
  controlo: "controle",
  controlos: "controles",
  registado: "registrado",
  registada: "registrada",
};

function escapeRegex(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function extractPlaceholders(str) {
  const matches = str.match(/\{[a-zA-Z0-9_]+\}/g) || [];
  return [...new Set(matches)].sort();
}

function collectSourceFiles(dirPath, out = []) {
  if (!fs.existsSync(dirPath)) return out;
  for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
    const full = path.join(dirPath, entry.name);
    if (entry.isDirectory()) {
      collectSourceFiles(full, out);
    } else if (entry.isFile() && /\.(rs|ts|tsx|js|mjs|py)$/i.test(entry.name)) {
      out.push(full);
    }
  }
  return out;
}

function extractGuardedKeys(source) {
  const guarded = new Set();
  const re = /\barkhe_l10n::contains_key\(\s*"([^"]+)"\s*\)/g;
  let m;
  while ((m = re.exec(source)) !== null) {
    guarded.add(m[1]);
  }
  return guarded;
}

export function extractReferencedKeys(source) {
  const guarded = extractGuardedKeys(source);
  const keys = new Set();
  const patterns = [
    /\barkhe_l10n::(?:t|t_fmt)\(\s*"([^"]+)"/g,
    /\barkhe_l10n::(?:t_for|t_fmt_for)\(\s*[^,]+,\s*"([^"]+)"/g,
    /\bt_for\(\s*[^,]+,\s*"([^"]+)"/g,
    /\bt_fmt\(\s*"([^"]+)"/g,
  ];
  for (const re of patterns) {
    let m;
    while ((m = re.exec(source)) !== null) {
      if (!guarded.has(m[1])) {
        keys.add(m[1]);
      }
    }
  }
  return keys;
}

function parseCatalogDirArg(argv) {
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--catalog-dir") {
      const next = argv[i + 1];
      if (!next || next.startsWith("--")) {
        return {
          provided: true,
          value: null,
          error: "Flag --catalog-dir requires a directory path argument.",
        };
      }
      return { provided: true, value: next, error: null };
    }
    if (arg.startsWith("--catalog-dir=")) {
      const value = arg.slice("--catalog-dir=".length);
      if (!value) {
        return {
          provided: true,
          value: null,
          error: "Flag --catalog-dir requires a non-empty directory path argument.",
        };
      }
      return { provided: true, value, error: null };
    }
  }
  return { provided: false, value: null, error: null };
}

function isExistingDir(dirPath) {
  try {
    return fs.statSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

export function resolveCatalogDirs({
  argv = process.argv.slice(2),
  env = process.env,
  repoRoot = REPO_ROOT,
  cwd = process.cwd(),
} = {}) {
  const cliArg = parseCatalogDirArg(argv);
  if (cliArg.error) {
    return { dirs: [], errors: [cliArg.error] };
  }

  if (cliArg.provided) {
    const resolved = path.resolve(cwd, cliArg.value);
    if (!isExistingDir(resolved)) {
      return {
        dirs: [],
        errors: [
          `Catalog directory specified via --catalog-dir does not exist: ${cliArg.value} (resolved: ${resolved})`,
        ],
      };
    }
    return { dirs: [resolved], errors: [] };
  }

  const envValue = typeof env?.ARKHE_L10N_LOCALES_DIR === "string"
    ? env.ARKHE_L10N_LOCALES_DIR.trim()
    : "";
  if (envValue) {
    const resolved = path.resolve(cwd, envValue);
    if (!isExistingDir(resolved)) {
      return {
        dirs: [],
        errors: [
          `Catalog directory specified via ARKHE_L10N_LOCALES_DIR does not exist: ${envValue} (resolved: ${resolved})`,
        ],
      };
    }
    return { dirs: [resolved], errors: [] };
  }

  for (const relDir of DEFAULT_CATALOG_CANDIDATES) {
    const resolved = path.resolve(repoRoot, relDir);
    if (isExistingDir(resolved)) {
      return { dirs: [resolved], errors: [] };
    }
  }

  const expectedList = DEFAULT_CATALOG_CANDIDATES.join(", ");
  return {
    dirs: [],
    errors: [
      `Canonical i18n catalog directory not found. Expected one of: ${expectedList}; or specify explicitly via --catalog-dir <dir> or ARKHE_L10N_LOCALES_DIR.`,
    ],
  };
}

export function runCheck({
  argv = process.argv.slice(2),
  env = process.env,
  repoRoot = REPO_ROOT,
  cwd = process.cwd(),
  sourceDirs = SOURCE_DIRS,
} = {}) {
  const { dirs, errors } = resolveCatalogDirs({ argv, env, repoRoot, cwd });
  if (dirs.length === 0) {
    return { errors, keyCount: 0 };
  }
  const allKeys = new Set();

  for (const catalogDir of dirs) {
    const label = path.relative(repoRoot, catalogDir) || catalogDir;
    const ptPath = path.join(catalogDir, "pt-BR.json");
    const enPath = path.join(catalogDir, "en-US.json");

    if (!fs.existsSync(ptPath)) {
      errors.push(`Missing pt-BR catalog: ${label}/pt-BR.json`);
      continue;
    }
    if (!fs.existsSync(enPath)) {
      errors.push(`Missing en-US catalog: ${label}/en-US.json`);
      continue;
    }

    const pt = JSON.parse(fs.readFileSync(ptPath, "utf8"));
    const en = JSON.parse(fs.readFileSync(enPath, "utf8"));

    const ptKeys = Object.keys(pt).sort();
    const enKeys = Object.keys(en).sort();

    for (const k of ptKeys) {
      allKeys.add(k);
      if (!(k in en)) {
        errors.push(`[${label}] Key "${k}" present in pt-BR.json but missing in en-US.json`);
      }
    }
    for (const k of enKeys) {
      if (!(k in pt)) {
        errors.push(`[${label}] Key "${k}" present in en-US.json but missing in pt-BR.json`);
      }
    }

    for (const k of ptKeys) {
      if (!(k in en)) continue;
      if (typeof pt[k] !== "string" || pt[k].trim() === "") {
        errors.push(`[${label}] Empty pt-BR value for "${k}"`);
      }
      if (typeof en[k] !== "string" || en[k].trim() === "") {
        errors.push(`[${label}] Empty en-US value for "${k}"`);
      }

      const ptPh = extractPlaceholders(pt[k]);
      const enPh = extractPlaceholders(en[k]);
      if (JSON.stringify(ptPh) !== JSON.stringify(enPh)) {
        errors.push(
          `[${label}] Placeholder mismatch for "${k}": pt-BR=${JSON.stringify(ptPh)} vs en-US=${JSON.stringify(enPh)}`
        );
      }

      for (const [term, replacement] of Object.entries(FORBIDDEN_PT_PT_TERMS)) {
        const re = new RegExp(`(?<![\\p{L}\\p{N}_])${escapeRegex(term)}(?![\\p{L}\\p{N}_])`, "iu");
        const m = re.exec(pt[k]);
        if (m) {
          errors.push(
            `[${label}] Forbidden pt-PT term "${m[0]}" in pt-BR key "${k}"; use "${replacement}"`
          );
        }
      }
    }
  }

  for (const relDir of sourceDirs) {
    for (const filePath of collectSourceFiles(path.join(repoRoot, relDir))) {
      const content = fs.readFileSync(filePath, "utf8");
      for (const key of extractReferencedKeys(content)) {
        if (!allKeys.has(key)) {
          errors.push(
            `[${path.relative(repoRoot, filePath)}] Referenced i18n key "${key}" does not exist in catalogs`
          );
        }
      }
    }
  }

  return { errors, keyCount: allKeys.size };
}

function main() {
  const { errors, keyCount } = runCheck();

  if (errors.length > 0) {
    console.error(`i18n catalog check FAILED with ${errors.length} error(s):`);
    for (const err of errors) {
      console.error(`  - ${err}`);
    }
    process.exit(1);
  }

  console.log(
    `i18n catalog check PASSED: ${keyCount} key(s) verified with 100% pt-BR/en-US parity and 0 pt-PT terms.`
  );
}

const isDirectRun =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(__filename);
if (isDirectRun) {
  main();
}
