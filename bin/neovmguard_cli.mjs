#!/usr/bin/env node
// NeoVMGuard-MCP v1.0.0 CLI - Pre-Import Hardcoded Companion SHA-256 Pin Gate & Fail-Closed Interface.

import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const STAGE_ROOT = path.resolve(__dirname, "..");

// Hardcoded pre-import SHA-256 pins verified with O_NOFOLLOW & POSIX non-WW BEFORE importing any companion module.
export const COMPANION_SHA256_PINS = Object.freeze({
  "lib/neovm_crypto.mjs": "80542ee48d92365109985a0bdb9c248e3c9d2fc91cd611ad5b80cf3b6d1d55f0",
  "lib/neovm_engine.mjs": "7e81d07280d8101e6b81b024eec41529114acede1289f207c7096278361f8ba6",
  "lib/neovm_fixtures.mjs": "3e3de9c43648062985604d9f1db0a4bda82cb959945e1cd331a77d18d3bbeec7",
  "lib/neovm_stage_integrity.mjs": "5a440f92f5a5210d66baf2bc59a4adb1afbb952ee6b1c305ed828197ccf3c9c0"
});

const PRE_IMPORT_FORBIDDEN_ENV = [
  "VAST_API_KEY",
  "VASTAI_API_KEY",
  "VAST_API_TOKEN",
  "RUNPOD_API_KEY",
  "LAMBDA_API_KEY",
  "LAMBDA_LABS_API_KEY",
  "PAPERSPACE_API_KEY",
  "COREWEAVE_API_KEY",
  "PRIME_INTELLECT_API_KEY",
  "TENSORDOCK_API_KEY",
  "FLUIDSTACK_API_KEY",
  "GENESIS_CLOUD_API_KEY",
  "SFCOMPUTE_API_KEY",
  "MODAL_TOKEN_ID",
  "MODAL_TOKEN_SECRET"
];

function preImportHashNoFollow(filePath) {
  const lst = fs.lstatSync(filePath);
  if (lst.isSymbolicLink() || !lst.isFile()) {
    throw new Error(`SECURITY_ERROR:COMPANION_SYMLINK_OR_NON_FILE:${filePath}`);
  }
  if (process.platform !== "win32" && (lst.mode & 0o002) !== 0) {
    throw new Error(`SECURITY_ERROR:COMPANION_WORLD_WRITABLE:${filePath}`);
  }
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
  const fd = fs.openSync(filePath, flags);
  try {
    return crypto.createHash("sha256").update(fs.readFileSync(fd)).digest("hex");
  } finally {
    fs.closeSync(fd);
  }
}

function verifyPreImportCompanions() {
  for (const [rel, expected] of Object.entries(COMPANION_SHA256_PINS)) {
    const actual = preImportHashNoFollow(path.join(STAGE_ROOT, rel));
    if (actual !== expected) {
      throw new Error(`SECURITY_ERROR:COMPANION_PIN_MISMATCH:${rel}`);
    }
  }
}

function checkPreImportEnv() {
  for (const key of PRE_IMPORT_FORBIDDEN_ENV) {
    if (process.env[key] !== undefined && String(process.env[key]).trim() !== "") {
      throw new Error(`SECURITY_ERROR:FORBIDDEN_ENV_PRESENT:${key}`);
    }
  }
}

function parseArgs(argv) {
  const knownFlags = new Set([
    "--version",
    "--self-test",
    "--verify-stage",
    "--audit-code",
    "--verify-nef",
    "--verify-witness",
    "--verify-oracle",
    "--decode-address",
    "--sarif",
    "--out-json"
  ]);
  const opts = {
    version: false,
    selfTest: false,
    verifyStage: false,
    auditCode: null,
    verifyNef: null,
    verifyWitness: null,
    verifyOracle: null,
    decodeAddress: null,
    sarif: false,
    outJson: null
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (!knownFlags.has(a)) {
      throw new Error(`SECURITY_ERROR:UNKNOWN_OR_FORBIDDEN_FLAG:${a}`);
    }
    if (a === "--version") opts.version = true;
    else if (a === "--self-test") opts.selfTest = true;
    else if (a === "--verify-stage") opts.verifyStage = true;
    else if (a === "--sarif") opts.sarif = true;
    else if (a === "--audit-code") {
      opts.auditCode = argv[++i];
      if (!opts.auditCode) throw new Error("SECURITY_ERROR:MISSING_VALUE:--audit-code");
    } else if (a === "--verify-nef") {
      opts.verifyNef = argv[++i];
      if (!opts.verifyNef) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-nef");
    } else if (a === "--verify-witness") {
      opts.verifyWitness = argv[++i];
      if (!opts.verifyWitness) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-witness");
    } else if (a === "--verify-oracle") {
      opts.verifyOracle = argv[++i];
      if (!opts.verifyOracle) throw new Error("SECURITY_ERROR:MISSING_VALUE:--verify-oracle");
    } else if (a === "--decode-address") {
      opts.decodeAddress = argv[++i];
      if (!opts.decodeAddress) throw new Error("SECURITY_ERROR:MISSING_VALUE:--decode-address");
    } else if (a === "--out-json") {
      opts.outJson = argv[++i];
      if (!opts.outJson) throw new Error("SECURITY_ERROR:MISSING_VALUE:--out-json");
    }
  }
  return opts;
}

async function main() {
  const argv = process.argv.slice(2);
  if (argv.length === 0) {
    process.stderr.write(
      "HOLD: provide --version, --self-test, --verify-stage, --audit-code <file>, --verify-nef <json>, --verify-witness <json>, --verify-oracle <json>, or --decode-address <addr>\n"
    );
    return 3;
  }

  let opts;
  try {
    checkPreImportEnv();
    opts = parseArgs(argv);
    verifyPreImportCompanions();
  } catch (err) {
    process.stderr.write(`${err.message}\n`);
    return 2;
  }

  const integrity = await import("../lib/neovm_stage_integrity.mjs");
  const neoCrypto = await import("../lib/neovm_crypto.mjs");
  const neoEngine = await import("../lib/neovm_engine.mjs");
  const fixtures = await import("../lib/neovm_fixtures.mjs");

  let safeOutJson = null;
  if (opts.outJson !== null) {
    try {
      safeOutJson = integrity.validateSafeOutJsonPath(opts.outJson, STAGE_ROOT);
    } catch (err) {
      process.stderr.write(`${err.message}\n`);
      return 2;
    }
  }

  const emit = (payload) => {
    const serialized = JSON.stringify(payload, null, 2) + "\n";
    if (safeOutJson) {
      fs.mkdirSync(path.dirname(safeOutJson), { recursive: true });
      fs.writeFileSync(safeOutJson, serialized, "utf8");
    }
    process.stdout.write(serialized);
  };

  if (opts.version) {
    emit({ ok: true, tool: "neovmguard-mcp", version: "1.0.0", license: "MIT" });
    return 0;
  }

  if (opts.verifyStage) {
    const res = integrity.verifyStageIntegrity(STAGE_ROOT);
    emit(res);
    return res.ok ? 0 : 1;
  }

  if (opts.selfTest) {
    const rmdOk = fixtures.RIPEMD160_OFFICIAL_VECTORS.every(
      (v) => neoCrypto.ripemd160Hex(v.input) === v.expected
    );
    const addrOk = neoCrypto.decodeNeoAddress(fixtures.SYNTH_NEO_N3_ADDRESS);
    const nefOk = neoEngine.verifyNefAndManifest(fixtures.NEF_COMPLIANT_BUNDLE);
    const nefBad = neoEngine.verifyNefAndManifest(fixtures.NEF_BROKEN_BUNDLE);
    const witOk = neoEngine.verifyWitnessAndTransaction(fixtures.WITNESS_COMPLIANT_BUNDLE);
    const witBad = neoEngine.verifyWitnessAndTransaction(fixtures.WITNESS_BROKEN_BUNDLE);
    const oraOk = neoEngine.verifyOracleAndNep17(fixtures.ORACLE_COMPLIANT_BUNDLE);
    const oraBad = neoEngine.verifyOracleAndNep17(fixtures.ORACLE_BROKEN_BUNDLE);
    const vuln = neoEngine.auditNeoContractSource(fixtures.VULNERABLE_NEO_CONTRACT, "vulnerable_neo_contract.cs");
    const hard = neoEngine.auditNeoContractSource(fixtures.HARDENED_NEO_CONTRACT, "hardened_neo_contract.cs");
    const trap = neoEngine.auditNeoContractSource(fixtures.COMMENT_TRAP_NEO_CONTRACT, "comment_trap.cs");

    const ok =
      rmdOk &&
      addrOk.valid === true &&
      addrOk.version === 0x35 &&
      addrOk.script_hash_uint160 === fixtures.SYNTH_ACCOUNT_UINT160 &&
      neoCrypto.computeInteropHashHex("System.Crypto.CheckSig") === "56e7b327" &&
      neoCrypto.computeInteropHashHex("System.Runtime.CheckWitness") === "f827ec8c" &&
      neoCrypto.computeInteropHashHex("System.Contract.Call") === "627d5b52" &&
      nefOk.passed === true &&
      nefOk.score === 100 &&
      nefBad.passed === false &&
      nefBad.finding_count === 6 &&
      nefBad.score === 0 &&
      witOk.passed === true &&
      witOk.score === 100 &&
      witBad.passed === false &&
      witBad.finding_count === 6 &&
      witBad.score === 0 &&
      oraOk.passed === true &&
      oraOk.score === 100 &&
      oraBad.passed === false &&
      oraBad.finding_count === 6 &&
      oraBad.score === 0 &&
      vuln.finding_count === 16 &&
      vuln.score === 0 &&
      hard.finding_count === 0 &&
      hard.score === 100 &&
      trap.finding_count === 0 &&
      trap.score === 100;

    emit({
      ok,
      companion_pins_verified: Object.keys(COMPANION_SHA256_PINS).length,
      rules_total: neoEngine.ALL_RULES.length,
      ripemd160_vectors_ok: rmdOk,
      neo_address_version_hex: "0x35",
      synth_neo_address: fixtures.SYNTH_NEO_N3_ADDRESS,
      nef_compliant_merkle_root: nefOk.merkle_root_sha256,
      nef_broken_findings: nefBad.finding_count,
      witness_compliant_merkle_root: witOk.merkle_root_sha256,
      witness_broken_findings: witBad.finding_count,
      oracle_compliant_merkle_root: oraOk.merkle_root_sha256,
      oracle_broken_findings: oraBad.finding_count,
      code_vulnerable_findings: vuln.finding_count,
      code_hardened_findings: hard.finding_count,
      comment_trap_findings: trap.finding_count
    });
    return ok ? 0 : 1;
  }

  if (opts.auditCode) {
    const abs = path.resolve(opts.auditCode);
    const src = fs.readFileSync(abs, "utf8");
    const report = neoEngine.auditNeoContractSource(src, path.basename(abs));
    emit(opts.sarif ? neoEngine.toSarif(report) : report);
    return 0;
  }

  if (opts.verifyNef) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyNef), "utf8"));
    emit(neoEngine.verifyNefAndManifest(raw.compliant ? raw.compliant : raw));
    return 0;
  }

  if (opts.verifyWitness) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyWitness), "utf8"));
    emit(neoEngine.verifyWitnessAndTransaction(raw.compliant ? raw.compliant : raw));
    return 0;
  }

  if (opts.verifyOracle) {
    const raw = JSON.parse(fs.readFileSync(path.resolve(opts.verifyOracle), "utf8"));
    emit(neoEngine.verifyOracleAndNep17(raw.compliant ? raw.compliant : raw));
    return 0;
  }

  if (opts.decodeAddress) {
    emit(neoCrypto.decodeNeoAddress(opts.decodeAddress));
    return 0;
  }

  process.stderr.write("HOLD: no action flag specified\n");
  return 3;
}

main().then((code) => {
  process.exitCode = code;
});
