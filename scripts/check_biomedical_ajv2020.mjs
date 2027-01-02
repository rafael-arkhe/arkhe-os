#!/usr/bin/env node
/**
 * Harness de interoperabilidade cruzada Ajv2020 (Gate G3) para os contratos biomédicos Arkhe.
 *
 * Executa em modo estrito e 100% offline (sem qualquer requisição de rede):
 * 1. Carrega e registra os 4 schemas Draft 2020-12 canônicos do disco:
 *    - AOS-PROVENANCE-001.schema.json
 *    - AOS-AUTH-001.schema.json
 *    - ARKHE-BIOMEDICAL-COU-001.schema.json
 *    - ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json
 * 2. Valida todos os 9 fixtures de docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json
 *    verificando paridade 100% com Python jsonschema (Draft202012Validator).
 * 3. Valida vetores positivos e negativos cobrindo explicitamente os 5 recursos
 *    normativos do Gate G3: unevaluatedProperties, $ref, if/then, contains e formats.
 */

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DRAFT_2020_12_URI = "https://json-schema.org/draft/2020-12/schema";
const PROVENANCE_ID = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json";
const AUTH_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json";
const COU_ID = "https://arkhe.computer/schemas/context-of-use-record-v0.2.schema.json";
const DB_ID =
  "https://arkhe.computer/schemas/biomedical/v1/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json";

const SCHEMA_SPECS = [
  {
    name: "AOS-PROVENANCE-001",
    relPath: "docs/contracts/AOS-PROVENANCE-001.schema.json",
    expectedId: PROVENANCE_ID,
  },
  {
    name: "AOS-AUTH-001",
    relPath: "docs/contracts/AOS-AUTH-001.schema.json",
    expectedId: AUTH_ID,
  },
  {
    name: "ARKHE-BIOMEDICAL-COU-001",
    relPath: "docs/contracts/ARKHE-BIOMEDICAL-COU-001.schema.json",
    expectedId: COU_ID,
  },
  {
    name: "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
    relPath: "docs/contracts/ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001.schema.json",
    expectedId: DB_ID,
  },
];

// Paridade exata de Camada 1 com Python jsonschema (Draft202012Validator)
const EXPECTED_THREAT_FIXTURE_L1_VALIDITY = {
  "DD-POS-001": true,
  "DD-NEG-001": false, // Isola ausência do código universal DNP-06 em L1/L2 (PR #854)
  "DD-NEG-002": false,
  "CT-POS-001": true,
  "CT-NEG-001": false,
  "CT-NEG-002": false,
  "DB-POS-001": true,
  "DB-NEG-001": false,
  "DB-NEG-002": false,
};

function parseArgs(argv) {
  let repoRoot = path.resolve(__dirname, "..");
  let emitJson = false;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--json") {
      emitJson = true;
    } else if (arg === "--repo-root" && i + 1 < argv.length) {
      repoRoot = path.resolve(argv[i + 1]);
      i += 1;
    } else {
      throw new Error(`ARGUMENTO_DESCONHECIDO: ${arg}`);
    }
  }
  return { repoRoot, emitJson };
}

function loadAjvModules() {
  const require = createRequire(import.meta.url);
  const Ajv2020Module = require("ajv/dist/2020");
  const addFormatsModule = require("ajv-formats");
  const Ajv2020 = Ajv2020Module.default ?? Ajv2020Module;
  const addFormats = addFormatsModule.default ?? addFormatsModule;
  return { Ajv2020, addFormats };
}

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

function buildValidDhtEnvelope() {
  const digestA = "sha256:" + "a".repeat(64);
  const digestB = "sha256:" + "b".repeat(64);
  const digestC = "blake3:" + "c".repeat(64);
  const digestD = "sha256:" + "d".repeat(64);
  return {
    schema_version: "arkhe.biomedical.digital_biomarkers.v0.1",
    contract_id: "ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001",
    architecture_ref: "ARKHE-DIGITAL-BIOMARKERS-ARCHITECTURE-v0.1",
    record_id: "db-env-dht-2026-0001",
    record_kind: "DHT_ACQUISITION_RECORD",
    biomarker_object_stage: "SENSOR_OBSERVATION",
    maturity_level: "B1",
    epistemic_locks: {
      V3_SCOPE: "DIGITAL_BIOMARKERS_ONLY",
      REAL_PARTICIPANT_DATA: "NOT_ACQUIRED",
      INDEPENDENT_SCIENTIFIC_REVIEW: "PENDING_SUBMISSION",
    },
    record: {
      record_type: "DHT_ACQUISITION_RECORD",
      acquisition_id: "dht-acq-2026-0001",
      c14n_profile: "AOS-JSON-C14N-1",
      metadata_groups: {
        sensor_hardware: {
          device_model: "arkhe-dht-ppg-bench-v1",
          hardware_revision: "rev-1.0",
          sensor_modality: "PPG",
          manufacturer_id: "arkhe-reference-bench",
          calibration_certificate_digest: digestA,
        },
        firmware_and_software: {
          firmware_version: "fw-1.2.0",
          sdk_version: "sdk-2.0.1",
          os_version: "aos-linux-6.12",
          acquisition_app_version: "acq-0.1.0",
          software_build_digest: digestB,
        },
        sampling_and_timing: {
          nominal_sampling_rate_millihertz: 100000,
          observed_sampling_rate_millihertz: 99980,
          clock_sync_protocol: "NTP_V4",
          max_clock_drift_milliseconds: 4,
          utc_anchored: true,
        },
        wear_and_placement: {
          anatomical_site: "NON_DOMINANT_WRIST",
          attachment_method: "calibrated-silicone-strap-v1",
          orientation_frame: "ISO-8855-WRIST-NED",
          wear_compliance_mode: "SUPERVISED_BENCH",
        },
        signal_quality_and_completeness: {
          wear_time_ratio: {
            metric_semantics: "WEAR_TIME_OVER_SCHEDULED_WINDOW",
            numerator_seconds: 82800,
            denominator_seconds: 86400,
            ratio_ppm: 958333,
          },
          received_data_ratio: {
            metric_semantics: "VALID_RECEIVED_SAMPLES_OVER_EXPECTED_SAMPLES",
            received_samples: 7900000,
            expected_samples: 8640000,
            ratio_ppm: 914351,
          },
          wear_time_and_received_data_distinct: true,
          artifact_rate_ppm: 12500,
          quality_flag: "PASS",
          primary_analysis_eligible: true,
          excluded_from_primary_analysis: false,
        },
        preprocessing_and_filtering: {
          pipeline_id: "arkhe-ppg-preproc-v1",
          pipeline_version: "0.1.0",
          filter_spec_digest: digestC,
          resampling_policy: "NONE_NATIVE_GRID",
          missing_data_imputation_policy: "NONE_FAIL_CLOSED",
        },
        environment_and_context: {
          acquisition_setting: "IN_SILICO_SYNTHETIC_BENCH",
          activity_context: "RESTING_BENCH_SIMULATION",
          ambient_interference_flags: [],
          battery_state_class: "NOMINAL",
        },
        participant_cohort_scope: {
          cohort_id: "synthetic-bench-cohort-001",
          synthetic_or_reference_only: true,
          real_participant_data_status: "NOT_ACQUIRED",
          deidentification_profile: "SYNTHETIC_NO_PII_PHI",
        },
        protocol_and_cou: {
          protocol_id: "arkhe-db-proto-001",
          protocol_version: "0.1.0",
          context_of_use_id: "COU-RESEARCH-SYNTHETIC-HRV-001",
          declared_object_stage: "SENSOR_OBSERVATION",
        },
        calibration_and_reference: {
          reference_standard_id: "IEC-60601-BENCH-REF-SIM",
          calibration_status: "VERIFIED_WITHIN_TOLERANCE",
          last_calibration_utc: "2026-12-29T12:00:00.000000000Z",
          reference_comparator_type: "SYNTHETIC_WAVEFORM_GENERATOR",
        },
        data_integrity_and_provenance: {
          raw_payload_digest: digestD,
          provenance_ref: "aos-prov-2026-0001",
          capture_started_at_utc: "2026-12-30T00:00:00.000000000Z",
          capture_ended_at_utc: "2026-12-31T00:00:00.000000000Z",
        },
        governance_and_consent_boundary: {
          v3_scope: "DIGITAL_BIOMARKERS_ONLY",
          independent_scientific_review_status: "PENDING_SUBMISSION",
          consent_scope_verified: true,
          regulatory_boundary_acknowledged: true,
        },
      },
    },
    recorded_at_utc: "2026-12-31T01:00:00.123456789Z",
    immutable_contract_refs: {
      auth_contract_id: AUTH_ID,
      effect_contract_id: "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
      recovery_contract_id: "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
      provenance_contract_id: PROVENANCE_ID,
    },
  };
}

function main() {
  const { repoRoot, emitJson } = parseArgs(process.argv.slice(2));
  const { Ajv2020, addFormats } = loadAjvModules();

  const ajv = new Ajv2020({
    strict: true,
    strictTypes: false,
    strictRequired: false,
    allErrors: true,
    validateFormats: true,
    loadSchema: async (uri) => {
      throw new Error(`SCHEMA_RESOLUTION_FAILED: busca remota proibida (${uri})`);
    },
  });
  ajv.addKeyword("x-aos-contract");
  ajv.addKeyword("x-arkhe-contract");
  addFormats(ajv);

  const violations = [];
  const registeredSchemas = [];

  for (const spec of SCHEMA_SPECS) {
    const absPath = path.join(repoRoot, spec.relPath);
    if (!fs.existsSync(absPath)) {
      violations.push({
        code: "SCHEMA_RESOLUTION_FAILED",
        message: `schema ausente em disco: ${spec.relPath}`,
      });
      continue;
    }
    const schema = JSON.parse(fs.readFileSync(absPath, "utf8"));
    if (schema.$schema !== DRAFT_2020_12_URI) {
      violations.push({
        code: "SCHEMA_RESOLUTION_FAILED",
        message: `${spec.name}: $schema divergente (${schema.$schema})`,
      });
    }
    if (schema.$id !== spec.expectedId) {
      violations.push({
        code: "SCHEMA_RESOLUTION_FAILED",
        message: `${spec.name}: $id divergente (${schema.$id})`,
      });
    }
    ajv.addSchema(schema);
    registeredSchemas.push(spec.name);
  }

  // Compila todos os 4 schemas em modo estrito offline
  const validators = {};
  for (const spec of SCHEMA_SPECS) {
    const validateFn = ajv.getSchema(spec.expectedId);
    if (typeof validateFn !== "function") {
      violations.push({
        code: "SCHEMA_COMPILATION_FAILED",
        message: `falha ao compilar schema registrado: ${spec.name}`,
      });
    } else {
      validators[spec.name] = validateFn;
    }
  }

  const validateCou = validators["ARKHE-BIOMEDICAL-COU-001"];
  const validateDb = validators["ARKHE-BIOMEDICAL-DIGITAL-BIOMARKERS-001"];

  // 1. Paridade dos 9 fixtures em ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json
  const threatFixturesPath = path.join(
    repoRoot,
    "docs/contracts/ARKHE-BIOMEDICAL-THREAT-FIXTURES-v0.1.json"
  );
  const threatFixtures = JSON.parse(fs.readFileSync(threatFixturesPath, "utf8"));
  const fixtureParityResults = {};
  let ddPosPayload = null;
  let dbPosPayload = null;

  for (const entry of threatFixtures.fixtures) {
    const fid = entry.fixture_id;
    const payload = entry.cou_payload;
    if (fid === "DD-POS-001") ddPosPayload = payload;
    if (fid === "DB-POS-001") dbPosPayload = payload;
    const actualValid = Boolean(validateCou(payload));
    const expectedValid = EXPECTED_THREAT_FIXTURE_L1_VALIDITY[fid];
    fixtureParityResults[fid] = { actual: actualValid, expected: expectedValid };
    if (expectedValid === undefined) {
      violations.push({
        code: "PARITY_UNEXPECTED_FIXTURE",
        message: `fixture não mapeado em paridade G3: ${fid}`,
      });
    } else if (actualValid !== expectedValid) {
      violations.push({
        code: "G3_PARITY_MISMATCH",
        message: `fixture ${fid}: esperado L1_valid=${expectedValid}, obtido=${actualValid}`,
      });
    }
  }

  // 2. Vetores explícitos de paridade Gate G3: unevaluatedProperties, $ref, if/then, contains, formats
  const featureVectors = [];
  const runCase = (id, feature, validateFn, payload, expectedValid) => {
    const actualValid = Boolean(validateFn(payload));
    const passed = actualValid === expectedValid;
    featureVectors.push({ id, feature, expectedValid, actualValid, passed });
    if (!passed) {
      violations.push({
        code: "G3_FEATURE_PARITY_MISMATCH",
        message: `vetor ${id} (${feature}): esperado=${expectedValid}, obtido=${actualValid}`,
      });
    }
  };

  if (ddPosPayload && dbPosPayload) {
    // unevaluatedProperties (raiz e objeto aninhado)
    const extraRoot = deepClone(ddPosPayload);
    extraRoot.unexpected_shadow_field = "forbidden";
    runCase("G3-UNEVAL-01", "unevaluatedProperties", validateCou, extraRoot, false);

    const extraNested = deepClone(ddPosPayload);
    extraNested.validation_profile.extra_nested_flag = true;
    runCase("G3-UNEVAL-02", "unevaluatedProperties", validateCou, extraNested, false);

    // $ref offline (AOS-PROVENANCE-001#/$defs/PrefixedDigest e AOS-AUTH-001)
    const badDigestRef = deepClone(ddPosPayload);
    badDigestRef.cou_digest = "md5:1234";
    runCase("G3-REF-01", "$ref", validateCou, badDigestRef, false);

    const badAuthSigRef = deepClone(ddPosPayload);
    badAuthSigRef.signature_refs[0].decision_signature.algorithm = "RSA-2048";
    runCase("G3-REF-02", "$ref", validateCou, badAuthSigRef, false);

    // if/then (V3_SCOPE em DRUG_DISCOVERY)
    const badV3InDd = deepClone(ddPosPayload);
    badV3InDd.validation_profile.primary_framework = "DiMe_V3";
    runCase("G3-IFTHEN-01", "if/then", validateCou, badV3InDd, false);

    // if/then (BR-I03/BR-I11: achieved_evidence_level=B6 com is_synthetic=true proibido)
    const syntheticAchievedB6 = deepClone(ddPosPayload);
    syntheticAchievedB6.evidence_assessment.achieved_evidence_level = "B6";
    runCase("G3-IFTHEN-02", "if/then", validateCou, syntheticAchievedB6, false);

    // if/then (BR-I03/BR-I11: maturity_stage=B3 com evidence_origin=SYNTHETIC proibido)
    const b3SyntheticOrigin = deepClone(dbPosPayload);
    b3SyntheticOrigin.intended_use.maturity_stage = "B3";
    b3SyntheticOrigin.evidence_assessment.achieved_evidence_level = "B3";
    b3SyntheticOrigin.data_sources[0].is_synthetic = false;
    b3SyntheticOrigin.data_sources[0].source_type = "EHR_DEIDENTIFIED";
    b3SyntheticOrigin.dnp_derivation_inputs.evidence_origin = "SYNTHETIC";
    if (!b3SyntheticOrigin.does_not_prove.includes("DNP-05")) {
      b3SyntheticOrigin.does_not_prove.push("DNP-05");
    }
    runCase("G3-IFTHEN-03", "if/then", validateCou, b3SyntheticOrigin, false);

    // if/then (BR-I03/BR-I11: maturity_stage=B3 com evidence_origin=MIXED_SYNTHETIC_AND_REAL proibido)
    const b3MixedOrigin = deepClone(b3SyntheticOrigin);
    b3MixedOrigin.dnp_derivation_inputs.evidence_origin = "MIXED_SYNTHETIC_AND_REAL";
    runCase("G3-IFTHEN-04", "if/then", validateCou, b3MixedOrigin, false);

    // contains (DNP-06 obrigatório universalmente)
    const missingDnp06 = deepClone(ddPosPayload);
    missingDnp06.does_not_prove = missingDnp06.does_not_prove.filter((c) => c !== "DNP-06");
    runCase("G3-CONTAINS-01", "contains", validateCou, missingDnp06, false);

    // contains + if/then (DNP-05 obrigatório para origem SYNTHETIC)
    const missingDnp05 = deepClone(ddPosPayload);
    missingDnp05.does_not_prove = missingDnp05.does_not_prove.filter((c) => c !== "DNP-05");
    runCase("G3-CONTAINS-02", "contains", validateCou, missingDnp05, false);

    // contains + if/then (DNP-03 obrigatório para DIGITAL_BIOMARKERS + DIAGNOSTIC)
    const missingDnp03Diag = deepClone(dbPosPayload);
    missingDnp03Diag.dnp_derivation_inputs.claim_type = "DIAGNOSTIC";
    missingDnp03Diag.does_not_prove = missingDnp03Diag.does_not_prove.filter(
      (c) => c !== "DNP-03"
    );
    runCase("G3-CONTAINS-03", "contains", validateCou, missingDnp03Diag, false);

    // Paridade Gate G3 contra quebra de linha final (\n) em campos com pattern ^...$
    const trailingNewlineCouId = deepClone(ddPosPayload);
    trailingNewlineCouId.cou_id = `${trailingNewlineCouId.cou_id}\n`;
    runCase("G3-NEWLINE-01", "formats", validateCou, trailingNewlineCouId, false);

    const trailingNewlineCouDigest = deepClone(ddPosPayload);
    trailingNewlineCouDigest.cou_digest = `${trailingNewlineCouDigest.cou_digest}\n`;
    runCase("G3-NEWLINE-02", "formats", validateCou, trailingNewlineCouDigest, false);

    const trailingNewlineCouCreatedAt = deepClone(ddPosPayload);
    trailingNewlineCouCreatedAt.created_at = `${trailingNewlineCouCreatedAt.created_at}\n`;
    runCase("G3-NEWLINE-04", "formats", validateCou, trailingNewlineCouCreatedAt, false);
  }

  // Digital Biomarkers: positivo + if/then + formats (date-time válido, malformado e 2026-02-31)
  const dhtPos = buildValidDhtEnvelope();
  runCase("G3-DB-POS-01", "formats", validateDb, dhtPos, true);

  const dhtQualityFail = deepClone(dhtPos);
  dhtQualityFail.record.metadata_groups.signal_quality_and_completeness.quality_flag = "FAIL";
  dhtQualityFail.record.metadata_groups.signal_quality_and_completeness.primary_analysis_eligible =
    true;
  runCase("G3-DB-IFTHEN-01", "if/then", validateDb, dhtQualityFail, false);

  const dhtB3NoBias = deepClone(dhtPos);
  dhtB3NoBias.maturity_level = "B3";
  runCase("G3-DB-IFTHEN-02", "if/then", validateDb, dhtB3NoBias, false);

  const dhtBadFormat = deepClone(dhtPos);
  dhtBadFormat.recorded_at_utc = "not-a-timestamp";
  runCase("G3-FORMATS-01", "formats", validateDb, dhtBadFormat, false);

  const dhtFeb31 = deepClone(dhtPos);
  dhtFeb31.recorded_at_utc = "2026-02-31T01:00:00.000000000Z";
  runCase("G3-FORMATS-02", "formats", validateDb, dhtFeb31, false);

  const dhtTrailingNewlineRecordId = deepClone(dhtPos);
  dhtTrailingNewlineRecordId.record_id = `${dhtTrailingNewlineRecordId.record_id}\n`;
  runCase("G3-NEWLINE-03", "formats", validateDb, dhtTrailingNewlineRecordId, false);

  const dhtTrailingNewlineRecordedAt = deepClone(dhtPos);
  dhtTrailingNewlineRecordedAt.recorded_at_utc = `${dhtTrailingNewlineRecordedAt.recorded_at_utc}\n`;
  runCase("G3-NEWLINE-05", "formats", validateDb, dhtTrailingNewlineRecordedAt, false);

  const dhtTrailingNewlineDigest = deepClone(dhtPos);
  dhtTrailingNewlineDigest.record.metadata_groups.data_integrity_and_provenance.raw_payload_digest = `${dhtTrailingNewlineDigest.record.metadata_groups.data_integrity_and_provenance.raw_payload_digest}\n`;
  runCase("G3-NEWLINE-06", "formats", validateDb, dhtTrailingNewlineDigest, false);

  const passed = violations.length === 0;
  const report = {
    gate: "G3_AJV2020_CROSS_LIBRARY_PARITY",
    passed,
    status: passed ? "PASS_G3_PARITY" : "INDETERMINATE",
    offline_only: true,
    registered_schemas: registeredSchemas,
    threat_fixtures_checked: Object.keys(fixtureParityResults).length,
    feature_vectors_checked: featureVectors.length,
    features_covered: ["unevaluatedProperties", "$ref", "if/then", "contains", "formats"],
    violations,
  };

  if (emitJson) {
    process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  } else {
    process.stdout.write(
      `ARKHE-BIOMEDICAL-AJV2020 (Gate G3): ${report.status} ` +
        `(schemas=${registeredSchemas.length}, fixtures=${report.threat_fixtures_checked}, ` +
        `vectors=${report.feature_vectors_checked})\n`
    );
    for (const v of violations) {
      process.stderr.write(`  - [${v.code}] ${v.message}\n`);
    }
  }

  process.exit(passed ? 0 : 1);
}

try {
  main();
} catch (err) {
  process.stderr.write(`FAIL_CLOSED (INDETERMINATE): ${err?.message ?? String(err)}\n`);
  process.exit(1);
}
