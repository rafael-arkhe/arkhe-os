import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import {
  DEFAULT_CATALOG_CANDIDATES,
  extractReferencedKeys,
  resolveCatalogDirs,
  runCheck,
} from "./check_i18n_catalogs.mjs";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SCRIPT_PATH = path.join(__dirname, "check_i18n_catalogs.mjs");

function makeTempDir(prefix = "arkhe-i18n-test-") {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function writeJson(filePath, data) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, JSON.stringify(data, null, 2), "utf8");
}

function writeCatalog(dirPath, ptBr, enUs) {
  writeJson(path.join(dirPath, "pt-BR.json"), ptBr);
  writeJson(path.join(dirPath, "en-US.json"), enUs);
}

function writeSource(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, content, "utf8");
}

test("(a) aprova catálogo válido com 100% de paridade pt-BR/en-US via --catalog-dir e ARKHE_L10N_LOCALES_DIR", (t) => {
  const tmp = makeTempDir();
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoRoot = path.join(tmp, "arkhe-os");
  const catalogDir = path.join(tmp, "custom-locales");
  writeCatalog(
    catalogDir,
    {
      "tui.screen.dashboard": "Painel {name}",
      "tui.screen.gates": "Portões",
    },
    {
      "tui.screen.dashboard": "Dashboard {name}",
      "tui.screen.gates": "Gates",
    }
  );
  writeSource(
    path.join(repoRoot, "crates/arkhe-cli-tui/src/app.rs"),
    `
      let a = arkhe_l10n::t_fmt("tui.screen.dashboard", &[("name", "OS")]);
      let b = arkhe_l10n::t_for(locale, "tui.screen.gates");
    `
  );

  const byFlag = runCheck({
    argv: ["--catalog-dir", catalogDir],
    env: {},
    repoRoot,
    cwd: repoRoot,
    sourceDirs: ["crates/arkhe-cli-tui/src"],
  });
  assert.deepEqual(byFlag.errors, []);
  assert.equal(byFlag.keyCount, 2);

  const byEnv = runCheck({
    argv: [],
    env: { ARKHE_L10N_LOCALES_DIR: catalogDir },
    repoRoot,
    cwd: repoRoot,
    sourceDirs: ["crates/arkhe-cli-tui/src"],
  });
  assert.deepEqual(byEnv.errors, []);
  assert.equal(byEnv.keyCount, 2);
});

test("(a) resolução determinística prioriza .i18n-kit/kernel/arkhe-l10n/locales sobre ../arkhe-chain/kernel/arkhe-l10n/locales", (t) => {
  const tmp = makeTempDir();
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoRoot = path.join(tmp, "arkhe-os");
  const ciCatalog = path.join(repoRoot, ".i18n-kit/kernel/arkhe-l10n/locales");
  const localCatalog = path.join(tmp, "arkhe-chain/kernel/arkhe-l10n/locales");

  writeCatalog(localCatalog, { "k.local": "Local" }, { "k.local": "Local" });
  const onlyLocal = resolveCatalogDirs({ argv: [], env: {}, repoRoot, cwd: repoRoot });
  assert.deepEqual(onlyLocal.errors, []);
  assert.deepEqual(onlyLocal.dirs, [localCatalog]);

  writeCatalog(ciCatalog, { "k.ci": "CI" }, { "k.ci": "CI" });
  const both = resolveCatalogDirs({ argv: [], env: {}, repoRoot, cwd: repoRoot });
  assert.deepEqual(both.errors, []);
  assert.deepEqual(both.dirs, [ciCatalog]);
  assert.deepEqual(DEFAULT_CATALOG_CANDIDATES, [
    ".i18n-kit/kernel/arkhe-l10n/locales",
    "../arkhe-chain/kernel/arkhe-l10n/locales",
  ]);
});

test("(b) falha fail-closed (rc=1) quando diretório do catálogo não existe sem fallback silencioso", (t) => {
  const tmp = makeTempDir();
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoRoot = path.join(tmp, "arkhe-os");
  const validDefault = path.join(repoRoot, ".i18n-kit/kernel/arkhe-l10n/locales");
  writeCatalog(validDefault, { "k.ok": "Ok" }, { "k.ok": "Ok" });

  const missingDir = path.join(tmp, "nao-existe");

  const flagResult = resolveCatalogDirs({
    argv: ["--catalog-dir", missingDir],
    env: {},
    repoRoot,
    cwd: repoRoot,
  });
  assert.equal(flagResult.dirs.length, 0);
  assert.ok(flagResult.errors.length > 0);
  assert.match(flagResult.errors[0], /--catalog-dir/);

  const envResult = resolveCatalogDirs({
    argv: [],
    env: { ARKHE_L10N_LOCALES_DIR: missingDir },
    repoRoot,
    cwd: repoRoot,
  });
  assert.equal(envResult.dirs.length, 0);
  assert.ok(envResult.errors.length > 0);
  assert.match(envResult.errors[0], /ARKHE_L10N_LOCALES_DIR/);

  const emptyRoot = path.join(tmp, "isolated-os");
  fs.mkdirSync(emptyRoot, { recursive: true });
  const noDefault = resolveCatalogDirs({
    argv: [],
    env: {},
    repoRoot: emptyRoot,
    cwd: emptyRoot,
  });
  assert.equal(noDefault.dirs.length, 0);
  assert.ok(noDefault.errors.length > 0);
  assert.match(noDefault.errors[0], /\.i18n-kit\/kernel\/arkhe-l10n\/locales/);
  assert.match(noDefault.errors[0], /\.\.\/arkhe-chain\/kernel\/arkhe-l10n\/locales/);
  assert.match(noDefault.errors[0], /--catalog-dir/);
  assert.match(noDefault.errors[0], /ARKHE_L10N_LOCALES_DIR/);

  const cliProc = spawnSync(process.execPath, [SCRIPT_PATH, "--catalog-dir", missingDir], {
    encoding: "utf8",
  });
  assert.equal(cliProc.status, 1);
  assert.match(cliProc.stderr, /--catalog-dir/);
});

test("(c) falha (rc=1) quando termo pt-PT proibido ou chave faltante sem contains_key é introduzido", (t) => {
  const tmp = makeTempDir();
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const repoRoot = path.join(tmp, "arkhe-os");
  const catalogDir = path.join(tmp, "locales");
  const forbiddenTerm = "fich" + "eiro";
  writeCatalog(
    catalogDir,
    { "tui.file.label": `Abrir ${forbiddenTerm}` },
    { "tui.file.label": "Open file" }
  );
  writeSource(
    path.join(repoRoot, "crates/arkhe-cli-tui/src/app.rs"),
    `
      let ok = arkhe_l10n::t("tui.file.label");
      let missing = arkhe_l10n::t_for(locale, "tui.unguarded.missing");
    `
  );

  const result = runCheck({
    argv: ["--catalog-dir", catalogDir],
    env: {},
    repoRoot,
    cwd: repoRoot,
    sourceDirs: ["crates/arkhe-cli-tui/src"],
  });

  assert.ok(
    result.errors.some((e) => e.includes("Forbidden pt-PT term") && e.includes("tui.file.label")),
    `Esperava erro de termo pt-PT, obtido: ${JSON.stringify(result.errors)}`
  );
  assert.ok(
    result.errors.some((e) => e.includes('Referenced i18n key "tui.unguarded.missing"')),
    `Esperava erro de chave ausente sem guarda, obtido: ${JSON.stringify(result.errors)}`
  );
});

test("(d) aceita chaves opcionais protegidas por arkhe_l10n::contains_key(...) e rejeita chamadas diretas sem guarda", (t) => {
  const tmp = makeTempDir();
  t.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

  const source = `
    fn title_for(locale: arkhe_l10n::Locale) -> &'static str {
      let a = arkhe_l10n::t_for(locale, "tui.screen.dashboard");
      if arkhe_l10n::contains_key("tui.screen.artifacts") {
        return arkhe_l10n::t_for(locale, "tui.screen.artifacts");
      }
      if arkhe_l10n::contains_key("tui.screen.governance") {
        return arkhe_l10n::t_for(locale, "tui.screen.governance");
      }
      a
    }
  `;

  const requiredKeys = extractReferencedKeys(source);
  assert.equal(requiredKeys.has("tui.screen.dashboard"), true);
  assert.equal(requiredKeys.has("tui.screen.artifacts"), false);
  assert.equal(requiredKeys.has("tui.screen.governance"), false);

  const repoRoot = path.join(tmp, "arkhe-os");
  const catalogDir = path.join(tmp, "locales");
  writeCatalog(
    catalogDir,
    { "tui.screen.dashboard": "Painel" },
    { "tui.screen.dashboard": "Dashboard" }
  );
  writeSource(path.join(repoRoot, "crates/arkhe-cli-tui/src/app.rs"), source);

  const okResult = runCheck({
    argv: ["--catalog-dir", catalogDir],
    env: {},
    repoRoot,
    cwd: repoRoot,
    sourceDirs: ["crates/arkhe-cli-tui/src"],
  });
  assert.deepEqual(okResult.errors, []);
});
